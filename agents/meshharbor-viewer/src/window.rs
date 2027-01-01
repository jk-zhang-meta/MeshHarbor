// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Native OS window & framebuffer presentation host.
//!
//! - On **macOS & Windows** (and Linux with `--features native-window-gtk`): uses
//!   `tao` + `softbuffer` (both already in workspace `Cargo.lock`).
//! - On **Linux default**: uses pure-Rust `x11rb` (already in workspace `Cargo.lock`,
//!   zero GTK/libX11 C `-dev` headers) so X11 / XWayland displays present natively
//!   while headless Linux builds compile cleanly everywhere.
//! - Wires full physical-key-to-HID keyboard dispatch, independent left/right
//!   modifier key tracking, and local escape hotkey (`Ctrl+Alt+Shift+Q`) in BOTH
//!   backends.
//! - Submits ALL input through the session's single-owner ordered input actor (zero
//!   lock-split reordering, zero per-event `tokio::spawn`) and coordinates teardown
//!   through the single bounded shutdown coordinator (`<= 350 ms`).
//! - Integrates the serialized OS [`ClipboardBridge`] + generation-fenced
//!   [`ClipboardWatcherGuard`] for bidirectional clipboard sync with normalized
//!   SHA-256 echo suppression and backpressure coalescing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

use meshharbor_rc_viewer_core::clipboard::{
    ClipboardBridge, ClipboardOutboundEvent, ClipboardWatcherGuard, SessionClipboardSender,
    SystemClipboardBridge, clipboard_sha256,
};
use meshharbor_rc_viewer_core::datachannels::{
    ControlOutMsg, CursorMsg, HostInputCaps, InputMsg, LosslessTileBatch, MouseButton,
    ResolutionMode,
};
use meshharbor_rc_viewer_core::decode::{DecodedVideoFrame, GpuDecodeContext};
use meshharbor_rc_viewer_core::input_state::{MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT};
use meshharbor_rc_viewer_core::session::{
    SHUTDOWN_TOTAL_DEADLINE, ViewerEvent, ViewerEventReceiver, ViewerSessionHandle, ViewerState,
    start_viewer_session_with_options,
};
use meshharbor_rc_viewer_core::{
    Permissions, PresenterRenderOutcome, PresenterStepOutcome, ScalingMode,
    VideoPresenter as CoreVideoPresenter,
};
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::hotkey_grab::HotkeyGrabController;
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(target_os = "linux", feature = "native-window-gtk")
))]
use crate::hotkey_grab::HotkeyGrabEvent;
use crate::hud::actions::{
    AsyncFilePicker, FileTransferManager, HudAction, SessionFileTransferSink, apply_hud_action,
};
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(target_os = "linux", feature = "native-window-gtk")
))]
use crate::hud::layout::HudThemeMode;
use crate::hud::{HudController, composite_hud_over_xrgb};
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(target_os = "linux", feature = "native-window-gtk")
))]
use crate::ime_adapter::{ImeCommitSource, ImeEvent};
use crate::ime_adapter::{
    InputRouter, InputRouterAction, InputSource, PlatformImeAdapter, action_to_direct_input_msg,
};
use crate::ipc::{
    STDOUT_FINAL_FLUSH_TIMEOUT, StdoutEmitter, ValidatedViewerLaunch, ViewerStdoutEvent,
    classify_decoder_tier, is_codec_setup_compat_error,
};
use crate::presenter::{
    PlatformSurfaceHandles, RgbaCompositor, SessionResettablePresenter, ViewportMapping,
    try_create_platform_gpu_session_presenter,
};

use meshharbor_rc_viewer_core::datachannels::normalize_clipboard_lf;
use meshharbor_rc_viewer_core::ViewerError;

const LOCAL_CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Bounded exponential backoff retries for transient remote OS clipboard `write_text`
/// failures before executing terminal recovery (R7-P1-01).
const REMOTE_WRITE_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(40),
    Duration::from_millis(100),
    Duration::from_millis(200),
];
const WINDOW_SHUTDOWN_WAIT: Duration = SHUTDOWN_TOTAL_DEADLINE;
/// End-to-end exit budget (`<= 450 ms`, strictly inside the `500 ms` parent-death SLA)
/// covering cancellation observation, live blocking X11 operations, bounded session
/// shutdown, terminal lifecycle drain, final stdout flush, and optional X11 cleanup
/// (R6-P1-09, R7-P1-02).
const PARENT_DEATH_EXIT_BUDGET: Duration = Duration::from_millis(450);
/// Bounded per-tick event budgets preventing sustained video bursts from starving
/// native window keyboard, redraw, or cancellation responsiveness.
const MAX_LIFECYCLE_EVENTS_PER_TICK: usize = 32;
const MAX_MEDIA_EVENTS_PER_TICK: usize = 4;

/// Return the MeshHarbor modifier bit (`MOD_CTRL`..`MOD_META`) for a USB HID
/// Usage Page 0x07 modifier key code (`224..=231`), or `0` for non-modifiers.
#[inline]
pub fn hid_modifier_bit(hid: u32) -> u8 {
    match hid {
        224 | 228 => MOD_CTRL,
        225 | 229 => MOD_SHIFT,
        226 | 230 => MOD_ALT,
        227 | 231 => MOD_META,
        _ => 0,
    }
}

/// Physical left/right modifier key tracker preventing lossy modifier clearing when
/// one side (e.g. Left Ctrl) is released while its opposite-side counterpart (Right Ctrl)
/// remains pressed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ModifierKeyTracker {
    /// Bit `hid - 224` (`0..=7`) for each physical HID modifier key (`224..=231`).
    physical_bits: u8,
    /// Fallback OS modifier mask bits observed as already held before our window saw
    /// their physical key-press (e.g., modifier pressed prior to window focus).
    external_os_mods: u8,
}

impl ModifierKeyTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.physical_bits = 0;
        self.external_os_mods = 0;
    }

    /// Derive the combined 4-bit wire modifier mask (`MOD_CTRL | MOD_SHIFT | MOD_ALT | MOD_META`).
    #[inline]
    pub fn mask(&self) -> u8 {
        let mut out = self.external_os_mods;
        if (self.physical_bits & ((1 << 0) | (1 << 4))) != 0 {
            out |= MOD_CTRL;
        }
        if (self.physical_bits & ((1 << 1) | (1 << 5))) != 0 {
            out |= MOD_SHIFT;
        }
        if (self.physical_bits & ((1 << 2) | (1 << 6))) != 0 {
            out |= MOD_ALT;
        }
        if (self.physical_bits & ((1 << 3) | (1 << 7))) != 0 {
            out |= MOD_META;
        }
        out
    }

    #[inline]
    fn physical_has_class(&self, mod_bit: u8) -> bool {
        match mod_bit {
            MOD_CTRL => (self.physical_bits & ((1 << 0) | (1 << 4))) != 0,
            MOD_SHIFT => (self.physical_bits & ((1 << 1) | (1 << 5))) != 0,
            MOD_ALT => (self.physical_bits & ((1 << 2) | (1 << 6))) != 0,
            MOD_META => (self.physical_bits & ((1 << 3) | (1 << 7))) != 0,
            _ => false,
        }
    }

    #[inline]
    fn clear_physical_class(&mut self, mod_bit: u8) {
        match mod_bit {
            MOD_CTRL => self.physical_bits &= !((1 << 0) | (1 << 4)),
            MOD_SHIFT => self.physical_bits &= !((1 << 1) | (1 << 5)),
            MOD_ALT => self.physical_bits &= !((1 << 2) | (1 << 6)),
            MOD_META => self.physical_bits &= !((1 << 3) | (1 << 7)),
            _ => {}
        }
    }

    /// Record a physical HID key press/release and return the updated combined mask.
    pub fn on_key(&mut self, hid: u32, down: bool) -> u8 {
        if (224..=231).contains(&hid) {
            let side_bit = 1u8 << (hid - 224);
            let class_bit = hid_modifier_bit(hid);
            if down {
                self.physical_bits |= side_bit;
                self.external_os_mods &= !class_bit;
            } else {
                self.physical_bits &= !side_bit;
                if !self.physical_has_class(class_bit) {
                    self.external_os_mods &= !class_bit;
                }
            }
        }
        self.mask()
    }

    /// Reconcile against an OS-reported modifier bitmask (post-event state, e.g. `tao`
    /// `ModifiersChanged`), clearing released classes without clobbering independent
    /// physical side tracking while a class remains active.
    #[allow(dead_code)]
    pub fn sync_os_modifiers(&mut self, os_mask: u8) {
        for bit in [MOD_CTRL, MOD_SHIFT, MOD_ALT, MOD_META] {
            if (os_mask & bit) == 0 {
                self.clear_physical_class(bit);
                self.external_os_mods &= !bit;
            } else if !self.physical_has_class(bit) {
                self.external_os_mods |= bit;
            }
        }
    }

    /// Reconcile against X11's pre-event `KeyButMask` (`k.state` reflects modifiers
    /// *before* the current KeyPress/KeyRelease): skips re-adding the modifier class
    /// of a key currently being released so single-key release clears accurately.
    #[allow(dead_code)]
    pub fn sync_x11_pre_event_state(&mut self, os_mask: u8, released_hid: Option<u32>) {
        let skip_class = released_hid.map(hid_modifier_bit).unwrap_or(0);
        for bit in [MOD_CTRL, MOD_SHIFT, MOD_ALT, MOD_META] {
            if bit == skip_class {
                continue;
            }
            if (os_mask & bit) == 0 {
                self.clear_physical_class(bit);
                self.external_os_mods &= !bit;
            } else if !self.physical_has_class(bit) {
                self.external_os_mods |= bit;
            }
        }
    }
}

/// Map a Linux X11/XWayland evdev keycode (`evdev + 8`) to a USB HID Usage Page 0x07
/// key code matching `meshharbor_rc_viewer_core::input_state` and `meshharbord`.
#[allow(dead_code)]
pub fn x11_keycode_to_hid(x11_keycode: u8) -> Option<u32> {
    let evdev = x11_keycode.checked_sub(8)?;
    match evdev {
        1 => Some(41),  // KEY_ESC
        2 => Some(30),  // KEY_1
        3 => Some(31),  // KEY_2
        4 => Some(32),  // KEY_3
        5 => Some(33),  // KEY_4
        6 => Some(34),  // KEY_5
        7 => Some(35),  // KEY_6
        8 => Some(36),  // KEY_7
        9 => Some(37),  // KEY_8
        10 => Some(38), // KEY_9
        11 => Some(39), // KEY_0
        12 => Some(45), // KEY_MINUS
        13 => Some(46), // KEY_EQUAL
        14 => Some(42), // KEY_BACKSPACE
        15 => Some(43), // KEY_TAB
        16 => Some(20), // KEY_Q
        17 => Some(26), // KEY_W
        18 => Some(8),  // KEY_E
        19 => Some(21), // KEY_R
        20 => Some(23), // KEY_T
        21 => Some(28), // KEY_Y
        22 => Some(24), // KEY_U
        23 => Some(12), // KEY_I
        24 => Some(18), // KEY_O
        25 => Some(19), // KEY_P
        26 => Some(47), // KEY_LEFTBRACE
        27 => Some(48), // KEY_RIGHTBRACE
        28 => Some(40), // KEY_ENTER
        29 => Some(224), // KEY_LEFTCTRL
        30 => Some(4),  // KEY_A
        31 => Some(22), // KEY_S
        32 => Some(7),  // KEY_D
        33 => Some(9),  // KEY_F
        34 => Some(10), // KEY_G
        35 => Some(11), // KEY_H
        36 => Some(13), // KEY_J
        37 => Some(14), // KEY_K
        38 => Some(15), // KEY_L
        39 => Some(51), // KEY_SEMICOLON
        40 => Some(52), // KEY_APOSTROPHE
        41 => Some(53), // KEY_GRAVE
        42 => Some(225), // KEY_LEFTSHIFT
        43 => Some(49), // KEY_BACKSLASH
        44 => Some(29), // KEY_Z
        45 => Some(27), // KEY_X
        46 => Some(6),  // KEY_C
        47 => Some(25), // KEY_V
        48 => Some(5),  // KEY_B
        49 => Some(17), // KEY_N
        50 => Some(16), // KEY_M
        51 => Some(54), // KEY_COMMA
        52 => Some(55), // KEY_DOT
        53 => Some(56), // KEY_SLASH
        54 => Some(229), // KEY_RIGHTSHIFT
        55 => Some(85), // KEY_KPASTERISK
        56 => Some(226), // KEY_LEFTALT
        57 => Some(44), // KEY_SPACE
        58 => Some(57), // KEY_CAPSLOCK
        59 => Some(58), // KEY_F1
        60 => Some(59), // KEY_F2
        61 => Some(60), // KEY_F3
        62 => Some(61), // KEY_F4
        63 => Some(62), // KEY_F5
        64 => Some(63), // KEY_F6
        65 => Some(64), // KEY_F7
        66 => Some(65), // KEY_F8
        67 => Some(66), // KEY_F9
        68 => Some(67), // KEY_F10
        69 => Some(83), // KEY_NUMLOCK
        70 => Some(71), // KEY_SCROLLLOCK
        71 => Some(95), // KEY_KP7
        72 => Some(96), // KEY_KP8
        73 => Some(97), // KEY_KP9
        74 => Some(86), // KEY_KPMINUS
        75 => Some(92), // KEY_KP4
        76 => Some(93), // KEY_KP5
        77 => Some(94), // KEY_KP6
        78 => Some(87), // KEY_KPPLUS
        79 => Some(89), // KEY_KP1
        80 => Some(90), // KEY_KP2
        81 => Some(91), // KEY_KP3
        82 => Some(98), // KEY_KP0
        83 => Some(99), // KEY_KPDOT
        86 => Some(100), // KEY_102ND
        87 => Some(68), // KEY_F11
        88 => Some(69), // KEY_F12
        96 => Some(88), // KEY_KPENTER
        97 => Some(228), // KEY_RIGHTCTRL
        98 => Some(84), // KEY_KPSLASH
        99 => Some(70), // KEY_SYSRQ / PrintScreen
        100 => Some(230), // KEY_RIGHTALT
        102 => Some(74), // KEY_HOME
        103 => Some(82), // KEY_UP
        104 => Some(75), // KEY_PAGEUP
        105 => Some(80), // KEY_LEFT
        106 => Some(79), // KEY_RIGHT
        107 => Some(77), // KEY_END
        108 => Some(81), // KEY_DOWN
        109 => Some(78), // KEY_PAGEDOWN
        110 => Some(73), // KEY_INSERT
        111 => Some(76), // KEY_DELETE
        119 => Some(72), // KEY_PAUSE
        125 => Some(227), // KEY_LEFTMETA
        126 => Some(231), // KEY_RIGHTMETA
        127 => Some(101), // KEY_COMPOSE / ContextMenu
        _ => None,
    }
}

/// Queued inbound remote clipboard write with bounded retry backoff state (R7-P1-01).
struct PendingRemoteWrite {
    norm: String,
    digest: String,
    target_seq: u64,
    /// Number of failed attempts already executed for this remote write (`0` = fresh).
    retries_done: usize,
    /// Earliest instant at which the next attempt may execute (`None` = immediately).
    retry_after: Option<Instant>,
}

/// Fast in-memory clipboard sync state — NEVER held across blocking OS clipboard calls!
struct ClipboardWorkerState {
    /// Digest of the most recent content either successfully written from remote OR
    /// successfully queued onto the session's outbound clipboard channel.
    applied_digest: Option<String>,
    /// Latest locally observed copy waiting to be queued `(text, digest, session_epoch)`
    /// (retained & coalesced across `TrySendError::Full` backpressure so watcher never
    /// exits permanently or loses updates, while clearing on A->B->A or remote epoch advance!).
    pending_local: Option<(String, String, u64)>,
    /// Latest remote text waiting to be written (or retried after transient OS failure)
    /// by the dedicated worker (R6-P1-08, R7-P1-01).
    pending_remote_write: Option<PendingRemoteWrite>,
    /// Monotonic count of inbound `ClipboardText` events handed to `apply_remote_text`
    /// (clamped to `sender.remote_clipboard_pending_seq()`), ensuring coalesced remote
    /// updates advance `remote_clipboard_applied_seq` to the exact applied seq (R6-P1-08).
    received_remote_seq: u64,
    /// Monotonic generation bumped on every remote write request so an in-flight local
    /// OS read that raced with a remote write is safely discarded instead of echoing!
    remote_epoch: u64,
    /// Set when terminal remote-write recovery could not read a reliable OS clipboard snapshot;
    /// the next successful local OS poll captures that snapshot into `applied_digest` without
    /// broadcasting it, suppressing stale pre-remote text across transient read failures (R8-P1-01).
    needs_recovery_baseline: bool,
    busy: bool,
    stop: bool,
}

/// Bidirectional OS clipboard helper shared by both `tao` and `x11rb` native backends.
///
/// Serializes all potentially blocking OS clipboard bridge calls (`read_text` /
/// `write_text`) on ONE dedicated background worker thread WITHOUT holding the shared
/// state mutex across platform IPC calls (P2 #19), while preserving:
/// 1. Strict serialization between OS reads and OS writes (zero stale-read echo races);
/// 2. `applied_digest` committed ONLY AFTER `bridge.write_text` or `try_send_checked` succeeds,
///    with rollback support on terminal connected-session delivery failure (R3-P1-10);
/// 3. Shared remote-apply barrier (`remote_clipboard_pending_seq` vs `remote_clipboard_applied_seq`)
///    skipping local OS polling while a coordinator remote update has not yet been written to the
///    OS clipboard (R6-P1-08), with bounded exponential-backoff retries on transient OS write
///    failure and safe terminal recovery so local sync is never permanently disabled (R7-P1-01);
/// 4. Channel `Full` backpressure coalescing & retries;
/// 5. Generation-fenced [`ClipboardWatcherGuard`] preventing retiring sessions from
///    deactivating a newer replacement session.
pub struct WindowClipboardSync {
    state: Arc<StdMutex<ClipboardWorkerState>>,
    cvar: Arc<Condvar>,
    sender: SessionClipboardSender,
    supported: bool,
    permitted: Arc<AtomicBool>,
    watcher_guard: Arc<ClipboardWatcherGuard>,
    watcher_gen: u64,
    stop_token: CancellationToken,
}

impl WindowClipboardSync {
    pub fn start(
        bridge: Arc<dyn ClipboardBridge>,
        sender: SessionClipboardSender,
        watcher_guard: Arc<ClipboardWatcherGuard>,
        initially_permitted: bool,
        cancel: CancellationToken,
        rt_handle: &tokio::runtime::Handle,
    ) -> Self {
        let supported = bridge.is_supported();
        let state = Arc::new(StdMutex::new(ClipboardWorkerState {
            applied_digest: None,
            pending_local: None,
            pending_remote_write: None,
            received_remote_seq: 0,
            remote_epoch: 0,
            needs_recovery_baseline: false,
            busy: false,
            stop: false,
        }));
        let cvar = Arc::new(Condvar::new());
        let permitted = Arc::new(AtomicBool::new(initially_permitted));
        let watcher_gen = watcher_guard.acquire();
        let stop_token = cancel.child_token();

        if supported {
            let state_bg = state.clone();
            let cvar_bg = cvar.clone();
            let sender_bg = sender.clone();
            let perm_flag = permitted.clone();
            let guard_bg = watcher_guard.clone();
            let c = stop_token.clone();

            // Wake the worker condvar immediately on parent cancel or drop so backoff
            // sleeps abort without waiting for the next poll slice (R7-P1-01).
            let c_wake = stop_token.clone();
            let st_wake = state.clone();
            let cv_wake = cvar.clone();
            rt_handle.spawn(async move {
                c_wake.cancelled().await;
                let _g = st_wake.lock().unwrap_or_else(|e| e.into_inner());
                cv_wake.notify_all();
            });

            let _ = std::thread::Builder::new()
                .name("mh-viewer-clipboard".to_string())
                .spawn(move || {
                    // Snapshot initial OS clipboard text OUTSIDE any lock so startup never
                    // holds the state mutex across platform clipboard IPC (skipped if a
                    // remote apply is already pending — R6-P1-08).
                    if !sender_bg.remote_apply_pending()
                        && let Ok(Some(initial_text)) = bridge.read_text()
                    {
                        let norm = normalize_clipboard_lf(&initial_text);
                        let initial_digest = clipboard_sha256(norm.as_bytes());
                        let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        if st.applied_digest.is_none()
                            && st.pending_remote_write.is_none()
                            && !sender_bg.remote_apply_pending()
                        {
                            st.applied_digest = Some(initial_digest);
                        }
                    }

                    let mut seq: u64 = 1;
                    let mut next_poll = Instant::now() + LOCAL_CLIPBOARD_POLL_INTERVAL;
                    loop {
                        if c.is_cancelled() || !guard_bg.is_owner(watcher_gen) {
                            break;
                        }

                        // Step 1: Check for due remote write OR wait until retry backoff / next poll.
                        let (maybe_remote, should_stop, do_poll, poll_epoch) = {
                            let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                            st.busy = false;
                            cvar_bg.notify_all();

                            loop {
                                if st.stop || c.is_cancelled() || !guard_bg.is_owner(watcher_gen) {
                                    break (None, true, false, st.remote_epoch);
                                }
                                let now = Instant::now();
                                let next_wake = if let Some(ref rem_item) = st.pending_remote_write {
                                    match rem_item.retry_after {
                                        None => {
                                            let taken = st.pending_remote_write.take().unwrap();
                                            st.busy = true;
                                            break (Some(taken), false, false, st.remote_epoch);
                                        }
                                        Some(at) if now >= at => {
                                            let taken = st.pending_remote_write.take().unwrap();
                                            st.busy = true;
                                            break (Some(taken), false, false, st.remote_epoch);
                                        }
                                        Some(at) => at,
                                    }
                                } else {
                                    if now >= next_poll {
                                        next_poll = now + LOCAL_CLIPBOARD_POLL_INTERVAL;
                                        // R6-P1-08: While the coordinator has a pending remote
                                        // clipboard update not yet written to the OS clipboard
                                        // (`pending_seq > applied_seq`), SKIP polling local OS
                                        // clipboard so stale pre-apply OS contents can NEVER be
                                        // stamped with the newly advanced `clipboard_epoch`!
                                        if sender_bg.remote_apply_pending() {
                                            st.pending_local = None;
                                            continue;
                                        }
                                        st.busy = true;
                                        break (None, false, true, st.remote_epoch);
                                    }
                                    next_poll
                                };
                                let wait_for = next_wake
                                    .saturating_duration_since(now)
                                    .min(Duration::from_millis(50));
                                let (next_st, _) = cvar_bg
                                    .wait_timeout(st, wait_for)
                                    .unwrap_or_else(|e| e.into_inner());
                                st = next_st;
                            }
                        };

                        if should_stop {
                            break;
                        }

                        // Step 2: Apply remote clipboard write OUTSIDE the state mutex!
                        if let Some(mut rem_item) = maybe_remote {
                            if !perm_flag.load(Ordering::Acquire) {
                                let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                                if st.pending_remote_write.is_none() {
                                    st.pending_local = None;
                                }
                                sender_bg.mark_remote_applied_up_to(rem_item.target_seq);
                                continue;
                            }
                            let write_res = bridge.write_text(&rem_item.norm);
                            match write_res {
                                Ok(()) => {
                                    let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                                    // Commit applied_digest ONLY if no newer remote write superseded us,
                                    // and advance `remote_clipboard_applied_seq` ONLY AFTER the OS
                                    // clipboard write succeeded (R6-P1-08, R7-P1-01)!
                                    if st.pending_remote_write.is_none() {
                                        st.applied_digest = Some(rem_item.digest);
                                        st.pending_local = None;
                                        st.needs_recovery_baseline = false;
                                    }
                                    sender_bg.mark_remote_applied_up_to(rem_item.target_seq);
                                }
                                Err(ViewerError::ClipboardUnsupported(msg)) => {
                                    debug!(
                                        %msg,
                                        "OS clipboard bridge unsupported during write_text; clearing barrier and stopping watcher"
                                    );
                                    let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                                    st.pending_remote_write = None;
                                    st.pending_local = None;
                                    sender_bg.mark_remote_applied_up_to(rem_item.target_seq);
                                    break;
                                }
                                Err(e) => {
                                    // R7-P1-01: Never discard a failed remote write and leave
                                    // `applied_seq < pending_seq` permanently stuck! Requeue with
                                    // bounded exponential backoff (40 ms -> 100 ms -> 200 ms),
                                    // immediately superseding with any newer incoming remote write
                                    // and aborting immediately on cancel.
                                    let target_seq = rem_item.target_seq;
                                    let terminal_exhausted = {
                                        let mut st =
                                            state_bg.lock().unwrap_or_else(|e| e.into_inner());
                                        if st.stop
                                            || c.is_cancelled()
                                            || !guard_bg.is_owner(watcher_gen)
                                        {
                                            false
                                        } else if st.pending_remote_write.is_some() {
                                            debug!(
                                                %e,
                                                "OS clipboard write_text failed; superseded by newer remote write"
                                            );
                                            false
                                        } else if let Some(&backoff) =
                                            REMOTE_WRITE_RETRY_BACKOFFS.get(rem_item.retries_done)
                                        {
                                            rem_item.retries_done += 1;
                                            rem_item.retry_after = Some(Instant::now() + backoff);
                                            debug!(
                                                %e,
                                                retry = rem_item.retries_done,
                                                backoff_ms = backoff.as_millis() as u64,
                                                "OS clipboard write_text failed; scheduling bounded backoff retry"
                                            );
                                            st.pending_remote_write = Some(rem_item);
                                            false
                                        } else {
                                            debug!(
                                                %e,
                                                attempts = rem_item.retries_done + 1,
                                                "OS clipboard write_text exhausted retries; running terminal recovery"
                                            );
                                            true
                                        }
                                    };

                                    if terminal_exhausted {
                                        // Terminal recovery OUTSIDE state mutex: snapshot current
                                        // OS clipboard digest (if readable) into `applied_digest`
                                        // so stale pre-remote OS contents are NEVER broadcast back
                                        // over the host's newer clipboard, then advance
                                        // `applied_seq` so subsequent genuine NEW local copies
                                        // synchronize normally!
                                        let (current_os_digest, snapshot_reliable, unsupported) =
                                            match bridge.read_text() {
                                                Ok(Some(raw)) => {
                                                    let norm = normalize_clipboard_lf(&raw);
                                                    if norm.is_empty() {
                                                        (None, true, false)
                                                    } else {
                                                        (
                                                            Some(clipboard_sha256(norm.as_bytes())),
                                                            true,
                                                            false,
                                                        )
                                                    }
                                                }
                                                Ok(None) => (None, true, false),
                                                Err(ViewerError::ClipboardUnsupported(msg)) => {
                                                    debug!(
                                                        %msg,
                                                        "OS clipboard bridge unsupported during terminal recovery; stopping watcher"
                                                    );
                                                    (None, false, true)
                                                }
                                                Err(read_err) => {
                                                    debug!(
                                                        %read_err,
                                                        "OS clipboard read_text failed during terminal recovery; deferring baseline capture"
                                                    );
                                                    (None, false, false)
                                                }
                                            };

                                        let mut st =
                                            state_bg.lock().unwrap_or_else(|e| e.into_inner());
                                        if st.pending_remote_write.is_none()
                                            && !st.stop
                                            && !c.is_cancelled()
                                            && guard_bg.is_owner(watcher_gen)
                                        {
                                            if snapshot_reliable {
                                                st.applied_digest = current_os_digest;
                                                st.needs_recovery_baseline = false;
                                            } else {
                                                // R8-P1-01: Never clear suppression on transient
                                                // read failure — capture the next reliable OS
                                                // snapshot as baseline without broadcasting it!
                                                st.needs_recovery_baseline = true;
                                            }
                                            st.pending_local = None;
                                            sender_bg.mark_remote_applied_up_to(target_seq);
                                        }
                                        if unsupported {
                                            break;
                                        }
                                    }
                                }
                            }
                            continue;
                        }

                        // Step 3: Poll local OS clipboard OUTSIDE the state mutex!
                        if do_poll && perm_flag.load(Ordering::Acquire) {
                            let poll_clip_epoch = sender_bg.clipboard_epoch();
                            // R6-P1-08: Re-check remote-apply barrier AFTER reading `clipboard_epoch`
                            // (Acquire paired with coordinator's Release `begin_remote_apply()` ->
                            // `advance_remote_epoch()`) so a newly bumped epoch with unapplied
                            // remote text is always caught before calling `read_text()`!
                            if sender_bg.remote_apply_pending() {
                                let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                                st.pending_local = None;
                                continue;
                            }
                            let read_res = bridge.read_text();
                            let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                            // Discard read if a remote write arrived concurrently or is still pending
                            // so we never echo stale OS text back to the host (R5-P1-09, R6-P1-08).
                            if st.remote_epoch != poll_epoch
                                || st.pending_remote_write.is_some()
                                || sender_bg.remote_apply_pending()
                                || sender_bg.clipboard_epoch() != poll_clip_epoch
                            {
                                st.pending_local = None;
                                continue;
                            }
                            match read_res {
                                Ok(Some(raw)) => {
                                    let norm = normalize_clipboard_lf(&raw);
                                    if st.needs_recovery_baseline {
                                        // R8-P1-01: First reliable OS clipboard read after a
                                        // terminal write failure with transient read error —
                                        // absorb as baseline without broadcasting stale text!
                                        st.applied_digest = if norm.is_empty() {
                                            None
                                        } else {
                                            Some(clipboard_sha256(norm.as_bytes()))
                                        };
                                        st.needs_recovery_baseline = false;
                                        st.pending_local = None;
                                    } else if !norm.is_empty() {
                                        let digest = clipboard_sha256(norm.as_bytes());
                                        if st.applied_digest.as_deref() == Some(digest.as_str()) {
                                            // R5-P1-10: Local OS clipboard returned to already-applied
                                            // `A` while an unsent `B` sat in `pending_local` under
                                            // backpressure -> ALWAYS clear `pending_local` so
                                            // obsolete `B` can NEVER flush later and overwrite `A`!
                                            st.pending_local = None;
                                        } else if st
                                            .pending_local
                                            .as_ref()
                                            .map(|(_, d, _)| d.as_str())
                                            != Some(digest.as_str())
                                        {
                                            st.pending_local =
                                                Some((norm, digest, poll_clip_epoch));
                                        }
                                    }
                                }
                                Ok(None) => {
                                    if st.needs_recovery_baseline {
                                        st.applied_digest = None;
                                        st.needs_recovery_baseline = false;
                                        st.pending_local = None;
                                    }
                                }
                                Err(ViewerError::ClipboardUnsupported(msg)) => {
                                    debug!(%msg, "OS clipboard bridge unsupported; stopping local watcher");
                                    break;
                                }
                                Err(e) => {
                                    debug!(%e, "OS clipboard read_text error");
                                }
                            }

                            if let Some((text, digest, ev_epoch)) = st.pending_local.clone() {
                                if sender_bg.remote_apply_pending()
                                    || sender_bg.clipboard_epoch() != ev_epoch
                                {
                                    // Superseded by a newer remote clipboard update (R5-P1-09, R6-P1-08).
                                    st.pending_local = None;
                                } else {
                                    let id = format!("local-{}-{seq}", sender_bg.session_conn_id);
                                    match sender_bg.try_send_checked_at_epoch(
                                        ClipboardOutboundEvent::WriteText { id, text },
                                        ev_epoch,
                                    ) {
                                        Ok(()) => {
                                            seq = seq.wrapping_add(1);
                                            st.applied_digest = Some(digest);
                                            st.pending_local = None;
                                        }
                                        Err(TrySendError::Full(_)) => {
                                            // Backpressure: retain latest `pending_local` & retry next tick!
                                        }
                                        Err(TrySendError::Closed(_)) => {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    {
                        let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        st.busy = false;
                        cvar_bg.notify_all();
                    }
                    guard_bg.release(watcher_gen);
                });
        }

        Self {
            state,
            cvar,
            sender,
            supported,
            permitted,
            watcher_guard,
            watcher_gen,
            stop_token,
        }
    }

    pub fn set_permitted(&self, allowed: bool) {
        self.permitted.store(allowed, Ordering::Release);
    }

    /// Enqueue inbound remote clipboard text to the dedicated serialized OS clipboard
    /// worker without blocking the UI thread or holding a mutex across platform IPC!
    ///
    /// Tracks the monotonic remote-apply barrier sequence so `remote_clipboard_applied_seq`
    /// advances ONLY AFTER the OS clipboard write finishes or completes terminal recovery
    /// (R6-P1-08, R7-P1-01).
    pub fn apply_remote_text(&self, text: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let pending_now = self.sender.remote_clipboard_pending_seq();
        if st.received_remote_seq < pending_now {
            st.received_remote_seq += 1;
        }
        let target_seq = st.received_remote_seq;
        if !self.permitted.load(Ordering::Acquire) || !self.supported {
            st.pending_remote_write = None;
            st.pending_local = None;
            self.sender.mark_remote_applied_up_to(target_seq);
            self.cvar.notify_all();
            return;
        }
        let norm = normalize_clipboard_lf(text);
        let digest = clipboard_sha256(norm.as_bytes());
        st.remote_epoch = st.remote_epoch.wrapping_add(1);
        st.pending_remote_write = Some(PendingRemoteWrite {
            norm,
            digest,
            target_seq,
            retries_done: 0,
            retry_after: None,
        });
        st.pending_local = None;
        self.cvar.notify_all();
    }

    /// Roll back `applied_digest` after terminal connected-session clipboard delivery
    /// failure (R3-P1-10) so unchanged local OS clipboard text is never permanently suppressed.
    pub fn rollback_failed_local_digest(&self, failed_digest: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.applied_digest.as_deref() == Some(failed_digest) {
            st.applied_digest = None;
            self.cvar.notify_all();
        }
    }

    #[cfg(test)]
    fn wait_idle(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while st.busy || st.pending_remote_write.is_some() {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next_st, wait_res) = self
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next_st;
            if wait_res.timed_out() {
                break;
            }
        }
    }
}

impl Drop for WindowClipboardSync {
    fn drop(&mut self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.stop = true;
        }
        self.stop_token.cancel();
        self.cvar.notify_all();
        self.watcher_guard.release(self.watcher_gen);
    }
}

fn ewma_present_ms(slot: &mut Option<f64>, elapsed: Duration) {
    let sample = (elapsed.as_secs_f64() * 1000.0).min(60_000.0);
    *slot = Some(match *slot {
        Some(prev) => prev * 0.75 + sample * 0.25,
        None => sample,
    });
}

/// Outcome of draining one bounded batch of viewer events on the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EventDrainOutcome {
    Continue,
    /// Session ended cleanly (`ViewerState::Closed` with a clean exit detail or channel
    /// disconnect without error) -> window must finalize bounded shutdown and exit.
    Terminate,
    /// Session failed with a fatal handshake, codec, zone, consent, or transport error ->
    /// keep the interactive native window open showing the Sequoia error card (with Retry
    /// and Close controls) instead of silently flash-exiting.
    FatalError { code: String, message: String },
}

/// Classify a terminal `ViewerState::Closed { detail }` string as either a clean exit
/// (`None`) or a user-visible session failure (`Some((code, human_message))`).
fn classify_closed_detail_as_error(detail: &str) -> Option<(String, String)> {
    let norm = detail.trim();
    let lower = norm.to_ascii_lowercase();
    if lower.is_empty()
        || matches!(
            lower.as_str(),
            "cancelled"
                | "session_ended"
                | "disconnected"
                | "viewer_closed"
                | "exited"
                | "parent_eof"
                | "window_destroyed"
                | "user_closed"
                | "user_closed_error"
                | "normal"
                | "host_ended"
                | "host_disconnect"
                | "terminated"
                | "ended"
                | "replaced"
        )
    {
        return None;
    }
    let message = match lower.as_str() {
        "no_common_codec" | "unsupported_codec" => {
            "The host and viewer could not agree on a video codec.".to_string()
        }
        "zone_requires_mesh_controller" | "zone_blocked" => {
            "This device is in a restricted network zone that blocked direct connection."
                .to_string()
        }
        "user_denied" | "consent_denied" => {
            "The remote host declined the remote control request.".to_string()
        }
        "consent_timeout" => {
            "The remote host did not respond to the remote control request in time.".to_string()
        }
        "no_prompt_surface" => {
            "No desktop session was available on the host to approve the request.".to_string()
        }
        "agent_offline" => "The remote device is currently offline.".to_string(),
        "permission_denied" => {
            "You do not have permission to start this remote control session.".to_string()
        }
        "signaling_closed" => {
            "Connection to the signaling server was closed unexpectedly.".to_string()
        }
        "error" => "The remote host terminated the session with an error.".to_string(),
        _ => format!("Remote control session ended unexpectedly ({norm})."),
    };
    Some((norm.to_string(), message))
}

/// Tracks the earliest instant at which parent-death cancellation was observed (or
/// normal exit began) so EVERY shutdown stage shares ONE absolute `exit_deadline`
/// (`anchor + PARENT_DEATH_EXIT_BUDGET`, `<= 450 ms`) — even when cancellation fires
/// mid-tick or during a stalled live X11 operation (R7-P1-02).
struct ExitDeadlineTracker {
    observed_at: Arc<StdMutex<Option<Instant>>>,
    watcher: tokio::task::JoinHandle<()>,
}

impl ExitDeadlineTracker {
    fn start(cancel: &CancellationToken, rt_handle: &tokio::runtime::Handle) -> Self {
        let initial = if cancel.is_cancelled() {
            Some(Instant::now())
        } else {
            None
        };
        let observed_at = Arc::new(StdMutex::new(initial));
        let slot = observed_at.clone();
        let c = cancel.clone();
        let watcher = rt_handle.spawn(async move {
            c.cancelled().await;
            let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
            if g.is_none() {
                *g = Some(Instant::now());
            }
        });
        Self {
            observed_at,
            watcher,
        }
    }

    /// Return the shared absolute `exit_deadline = anchor + PARENT_DEATH_EXIT_BUDGET`,
    /// anchoring `now` if exit started without prior external cancellation.
    fn exit_deadline(&self) -> Instant {
        let mut g = self.observed_at.lock().unwrap_or_else(|e| e.into_inner());
        let anchor = *g.get_or_insert_with(Instant::now);
        anchor + PARENT_DEATH_EXIT_BUDGET
    }
}

impl Drop for ExitDeadlineTracker {
    fn drop(&mut self) {
        self.watcher.abort();
    }
}

/// Compute the bounded `shutdown_and_wait` budget from a shared absolute `exit_deadline`,
/// strictly reserving `STDOUT_FINAL_FLUSH_TIMEOUT` (100 ms) for terminal lifecycle drain
/// and confirmed stdout `Closed` flush (R7-P1-02).
fn compute_shutdown_wait_budget(exit_deadline: Instant) -> Duration {
    exit_deadline
        .saturating_duration_since(Instant::now())
        .saturating_sub(STDOUT_FINAL_FLUSH_TIMEOUT)
        .min(WINDOW_SHUTDOWN_WAIT)
}

/// Compute the terminal lifecycle drain deadline from a shared absolute `exit_deadline`:
/// reserves the full `STDOUT_FINAL_FLUSH_TIMEOUT` (100 ms) whenever more than 100 ms
/// remains, or caps scanning to a tiny bounded slice (`<= min(remaining / 4, 15 ms)`)
/// inside the final 100 ms so huge backlogs never blow past `exit_deadline` while
/// preserving stdout flush headroom (R7-P1-02).
fn compute_lifecycle_drain_deadline(exit_deadline: Instant) -> Instant {
    let now = Instant::now();
    let remaining = exit_deadline.saturating_duration_since(now);
    if remaining > STDOUT_FINAL_FLUSH_TIMEOUT {
        exit_deadline - STDOUT_FINAL_FLUSH_TIMEOUT
    } else {
        now + (remaining / 4).min(Duration::from_millis(15))
    }
}

struct LifecycleDrainSummary {
    saw_shutdown_error_event: bool,
    saw_shutdown_error_closed: bool,
}

/// Drain remaining queued lifecycle events strictly bounded by `drain_deadline` (R7-P1-02):
/// - Caps direct non-terminal `State` / overflow `Error` emission and coalesces `Stats`
///   so even a massive pre-exit backlog (e.g., 50,000 queued events) scans in single-digit
///   milliseconds without saturating JSON serialization or stdout flushing;
/// - Checks `drain_deadline` periodically so the drain loop NEVER outruns `exit_deadline`;
/// - Retains and emits genuine `Error` and terminal `ViewerState::Closed` events in order
///   (in `shutdown_error_mode`, suppresses ordinary non-`shutdown_error` `Closed` events so
///   a shutdown failure is never disguised as an ordinary exit).
fn drain_lifecycle_events_until(
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
    drain_deadline: Instant,
    shutdown_error_mode: bool,
) -> LifecycleDrainSummary {
    const DEADLINE_CHECK_STRIDE: usize = 256;
    const MAX_DIRECT_NON_TERMINAL_STATES: usize = 16;
    const MAX_DIRECT_ERRORS: usize = 16;

    let mut summary = LifecycleDrainSummary {
        saw_shutdown_error_event: false,
        saw_shutdown_error_closed: false,
    };
    let mut latest_stats: Option<meshharbor_rc_viewer_core::session::ViewerStatsSnapshot> = None;
    let mut latest_non_terminal_state: Option<(ViewerState, String)> = None;
    let mut non_terminal_states_emitted: usize = 0;
    let mut errors_emitted: usize = 0;
    let mut latest_overflow_error: Option<(String, String)> = None;
    let mut retained_shutdown_error: Option<(String, String)> = None;
    let mut terminal_closed: Option<String> = None;
    let mut latest_clipboard_text: Option<String> = None;
    let mut latest_clipboard_sync_failed: Option<String> = None;
    let mut latest_clipboard_permitted: Option<bool> = None;
    let mut drained: usize = 0;

    loop {
        if drained.is_multiple_of(DEADLINE_CHECK_STRIDE) && Instant::now() >= drain_deadline {
            break;
        }
        drained = drained.saturating_add(1);
        match event_rx.try_recv_lifecycle() {
            Ok(ViewerEvent::State { state, detail }) => {
                if state == ViewerState::Closed {
                    if shutdown_error_mode {
                        if detail.starts_with("shutdown_error") {
                            summary.saw_shutdown_error_closed = true;
                            terminal_closed = Some(detail);
                        }
                    } else {
                        terminal_closed = Some(detail);
                    }
                } else if non_terminal_states_emitted < MAX_DIRECT_NON_TERMINAL_STATES {
                    non_terminal_states_emitted += 1;
                    emitter.emit(&ViewerStdoutEvent::state(state, detail));
                } else {
                    latest_non_terminal_state = Some((state, detail));
                }
            }
            Ok(ViewerEvent::Stats(s)) => {
                latest_stats = Some(s);
            }
            Ok(ViewerEvent::Error { code, message }) => {
                let is_shutdown_err = code == "shutdown_error";
                if is_shutdown_err {
                    summary.saw_shutdown_error_event = true;
                }
                if errors_emitted < MAX_DIRECT_ERRORS {
                    if let Some((st_state, st_detail)) = latest_non_terminal_state.take() {
                        emitter.emit(&ViewerStdoutEvent::state(st_state, st_detail));
                    }
                    errors_emitted += 1;
                    emitter.emit(&ViewerStdoutEvent::error(code, message));
                } else if is_shutdown_err {
                    retained_shutdown_error = Some((code, message));
                } else {
                    latest_overflow_error = Some((code, message));
                }
            }
            Ok(ViewerEvent::ClipboardText(text)) => {
                latest_clipboard_text = Some(text);
            }
            Ok(ViewerEvent::ClipboardSyncFailed { failed_digest }) => {
                latest_clipboard_sync_failed = Some(failed_digest);
            }
            Ok(ViewerEvent::PermissionsChanged(perms)) => {
                latest_clipboard_permitted = Some(perms.contains(Permissions::CLIPBOARD));
            }
            Ok(_) => {}
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
        }
    }

    if let Some(cs) = clipboard_sync {
        if let Some(allowed) = latest_clipboard_permitted {
            cs.set_permitted(allowed);
        }
        if let Some(failed_digest) = latest_clipboard_sync_failed {
            cs.rollback_failed_local_digest(&failed_digest);
        }
        if let Some(text) = latest_clipboard_text {
            cs.apply_remote_text(&text);
        }
    }
    if let Some(stats) = latest_stats {
        emitter.emit(&ViewerStdoutEvent::from_stats_with_present(&stats, present_ms));
    }
    if let Some((state, detail)) = latest_non_terminal_state {
        emitter.emit(&ViewerStdoutEvent::state(state, detail));
    }
    if let Some((code, message)) = latest_overflow_error {
        emitter.emit(&ViewerStdoutEvent::error(code, message));
    }
    if let Some((code, message)) = retained_shutdown_error {
        emitter.emit(&ViewerStdoutEvent::error(code, message));
    }
    if let Some(detail) = terminal_closed {
        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, detail));
    }
    summary
}

/// Drain remaining queued lifecycle events bounded by the non-flush portion of
/// `PARENT_DEATH_EXIT_BUDGET`, preserving genuine `Error` and `ViewerState::Closed`
/// reasons even behind large pre-exit backlogs (R4-P1-15, R7-P1-02).
#[cfg(test)]
pub fn drain_all_lifecycle_events(
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
) {
    let drain_deadline =
        Instant::now() + PARENT_DEATH_EXIT_BUDGET.saturating_sub(STDOUT_FINAL_FLUSH_TIMEOUT);
    let _ = drain_lifecycle_events_until(
        event_rx,
        emitter,
        clipboard_sync,
        present_ms,
        drain_deadline,
        false,
    );
}

/// Complete final lifecycle drain within `exit_deadline` (reserving stdout flush headroom),
/// emit fallback `Closed` ONLY if no genuine `Closed` event was produced by the session
/// coordinator, and synchronously confirm stdout flush within the remaining budget before
/// returning or exiting (R4-P1-15, R5-P1-13, R7-P1-02).
pub fn drain_and_flush_terminal_events_with_deadline(
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
    fallback_detail: &str,
    exit_deadline: Instant,
) -> anyhow::Result<()> {
    let drain_deadline = compute_lifecycle_drain_deadline(exit_deadline);
    let _ = drain_lifecycle_events_until(
        event_rx,
        emitter,
        clipboard_sync,
        present_ms,
        drain_deadline,
        false,
    );
    if !emitter.has_queued_closed() {
        emitter.emit(&ViewerStdoutEvent::state(
            ViewerState::Closed,
            fallback_detail,
        ));
    }
    let flush_budget = exit_deadline
        .saturating_duration_since(Instant::now())
        .min(STDOUT_FINAL_FLUSH_TIMEOUT);
    emitter.finish_and_flush(flush_budget)?;
    if !emitter.has_emitted_closed() {
        anyhow::bail!("terminal Closed stdout event was not confirmed flushed");
    }
    Ok(())
}

/// Complete final lifecycle drain, emit fallback `Closed` ONLY if no genuine `Closed`
/// event was produced by the session coordinator, and synchronously confirm stdout flush
/// within `PARENT_DEATH_EXIT_BUDGET` BEFORE returning or exiting (R4-P1-15, R5-P1-13, R7-P1-02).
#[cfg(test)]
pub fn drain_and_flush_terminal_events(
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
    fallback_detail: &str,
) -> anyhow::Result<()> {
    drain_and_flush_terminal_events_with_deadline(
        event_rx,
        emitter,
        clipboard_sync,
        present_ms,
        fallback_detail,
        Instant::now() + PARENT_DEATH_EXIT_BUDGET,
    )
}

/// Propagate `shutdown_and_wait()` `Result<()>`, emit a non-ordinary `"shutdown_error: ..."`
/// closure reason & error event on shutdown failure, drain remaining lifecycle events strictly
/// within `exit_deadline`, and perform ONE bounded stdout flush confirming delivery of terminal
/// `Closed` within the remaining budget before `exit_deadline` (R5-P1-12/13, R7-P1-02).
pub fn finalize_viewer_shutdown_with_deadline(
    shutdown_res: meshharbor_rc_viewer_core::Result<()>,
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
    fallback_detail: &str,
    exit_deadline: Instant,
) -> anyhow::Result<()> {
    match shutdown_res {
        Ok(()) => drain_and_flush_terminal_events_with_deadline(
            event_rx,
            emitter,
            clipboard_sync,
            present_ms,
            fallback_detail,
            exit_deadline,
        ),
        Err(shutdown_err) => {
            // Drain remaining lifecycle events strictly bounded by `exit_deadline` while
            // suppressing any ordinary (non-shutdown_error) Closed event so a shutdown
            // failure is NEVER disguised as an ordinary exit!
            let drain_deadline = compute_lifecycle_drain_deadline(exit_deadline);
            let summary = drain_lifecycle_events_until(
                event_rx,
                emitter,
                clipboard_sync,
                present_ms,
                drain_deadline,
                true,
            );
            if !summary.saw_shutdown_error_event {
                emitter.emit(&ViewerStdoutEvent::error(
                    "shutdown_error",
                    shutdown_err.to_string(),
                ));
            }
            if !summary.saw_shutdown_error_closed && !emitter.has_queued_closed() {
                emitter.emit(&ViewerStdoutEvent::state(
                    ViewerState::Closed,
                    format!("shutdown_error: {shutdown_err}"),
                ));
            }
            let flush_budget = exit_deadline
                .saturating_duration_since(Instant::now())
                .min(STDOUT_FINAL_FLUSH_TIMEOUT);
            let _ = emitter.finish_and_flush(flush_budget);
            Err(anyhow::anyhow!("viewer shutdown failed: {shutdown_err}"))
        }
    }
}

/// Propagate `shutdown_and_wait()` `Result<()>` and finalize terminal lifecycle drain +
/// confirmed stdout flush within the remaining post-shutdown budget (`STDOUT_FINAL_FLUSH_TIMEOUT`,
/// `<= 100 ms`, keeping `350 ms shutdown + <= 100 ms finalize <= 450 ms`) (R5-P1-12/13, R7-P1-02).
#[allow(dead_code)]
pub fn finalize_viewer_shutdown(
    shutdown_res: meshharbor_rc_viewer_core::Result<()>,
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
    fallback_detail: &str,
) -> anyhow::Result<()> {
    finalize_viewer_shutdown_with_deadline(
        shutdown_res,
        event_rx,
        emitter,
        clipboard_sync,
        present_ms,
        fallback_detail,
        Instant::now() + STDOUT_FINAL_FLUSH_TIMEOUT,
    )
}

/// Execute bounded session shutdown + terminal lifecycle drain + confirmed stdout flush
/// strictly inside one shared absolute `exit_deadline` (R7-P1-02).
#[allow(clippy::too_many_arguments)]
fn run_shutdown_and_finalize_within_deadline(
    session_handle: &ViewerSessionHandle,
    rt_handle: &tokio::runtime::Handle,
    event_rx: &mut ViewerEventReceiver,
    emitter: &StdoutEmitter,
    clipboard_sync: Option<&WindowClipboardSync>,
    present_ms: Option<f64>,
    fallback_detail: &str,
    exit_deadline: Instant,
) -> anyhow::Result<()> {
    let shutdown_budget = compute_shutdown_wait_budget(exit_deadline);
    let shutdown_res = rt_handle.block_on(session_handle.shutdown_and_wait(shutdown_budget));
    finalize_viewer_shutdown_with_deadline(
        shutdown_res,
        event_rx,
        emitter,
        clipboard_sync,
        present_ms,
        fallback_detail,
        exit_deadline,
    )
}

/// Active presentation surface: platform-native zero-copy GPU presenter (when available)
/// with seamless automatic fallback to software [`RgbaCompositor`] (`softbuffer` / `x11rb`).
enum ActivePresenter {
    Gpu(Box<dyn SessionResettablePresenter>),
    Software(RgbaCompositor),
}

impl ActivePresenter {
    fn from_handles(handles: PlatformSurfaceHandles) -> Self {
        #[cfg(target_os = "windows")]
        tracing::trace!(
            hwnd = handles.hwnd,
            w = handles.physical_w,
            h = handles.physical_h,
            scale = handles.scale_factor,
            "probing Windows GPU presenter"
        );
        #[cfg(target_os = "macos")]
        tracing::trace!(
            ns_view = handles.ns_view,
            w = handles.physical_w,
            h = handles.physical_h,
            scale = handles.scale_factor,
            "probing macOS GPU presenter"
        );
        #[cfg(target_os = "linux")]
        tracing::trace!(
            x11_display = handles.x11_display,
            x11_window = handles.x11_window,
            w = handles.physical_w,
            h = handles.physical_h,
            scale = handles.scale_factor,
            "probing Linux GPU presenter"
        );
        match try_create_platform_gpu_session_presenter(handles) {
            Ok(gpu) => Self::Gpu(gpu),
            Err(reason) => {
                debug!(%reason, "using software fallback presenter");
                Self::Software(RgbaCompositor::new())
            }
        }
    }

    fn is_gpu(&self) -> bool {
        matches!(self, Self::Gpu(_))
    }

    fn gpu_decode_context(&self) -> GpuDecodeContext {
        match self {
            Self::Gpu(gpu) => gpu.gpu_decode_context(),
            Self::Software(_) => GpuDecodeContext::None,
        }
    }

    fn dimensions(&self) -> (u32, u32) {
        match self {
            Self::Gpu(gpu) => {
                let s = gpu.summary();
                (s.width, s.height)
            }
            Self::Software(sw) => sw.dimensions(),
        }
    }

    fn zero_copy_frames(&self) -> u64 {
        match self {
            Self::Gpu(gpu) => gpu.summary().zero_copy_frames,
            Self::Software(_) => 0,
        }
    }

    fn frames_presented(&self) -> u64 {
        match self {
            Self::Gpu(gpu) => gpu.summary().frames_presented,
            Self::Software(sw) => sw.summary().frames_presented,
        }
    }

    fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
        match self {
            Self::Gpu(gpu) => gpu.present_frame(frame),
            // P1-8: Propagate software presenter outcomes verbatim (never swallow GPU-backing
            // errors or stale-generation drops into `Accepted`!).
            Self::Software(sw) => sw.present_frame(frame),
        }
    }

    fn apply_lossless_tiles(&mut self, batch: &LosslessTileBatch) {
        match self {
            Self::Gpu(gpu) => gpu.apply_lossless_tiles(batch),
            Self::Software(sw) => sw.apply_lossless_tiles(batch),
        }
    }

    fn update_cursor(&mut self, msg: CursorMsg) {
        match self {
            Self::Gpu(gpu) => gpu.update_cursor(msg),
            Self::Software(sw) => sw.update_cursor(msg),
        }
    }

    fn set_scaling_mode(&mut self, mode: ScalingMode) {
        match self {
            Self::Gpu(gpu) => gpu.set_scaling_mode(mode),
            Self::Software(sw) => sw.set_scaling_mode(mode),
        }
    }

    fn resize(&mut self, physical_w: u32, physical_h: u32, scale_factor: f64) {
        match self {
            Self::Gpu(gpu) => gpu.resize(physical_w, physical_h, scale_factor),
            Self::Software(sw) => sw.resize(physical_w, physical_h, scale_factor),
        }
    }

    /// Reset all per-session media state (`stream_gen`, staged framebuffer, pending tiles,
    /// cursor overlay) before installing a replacement session after Retry (`P1-7`).
    fn reset_for_new_session(&mut self) {
        match self {
            Self::Gpu(gpu) => gpu.reset_for_new_session(),
            Self::Software(sw) => sw.reset_for_new_session(),
        }
    }

    fn switch_to_software(&mut self) {
        if self.is_gpu() {
            *self = Self::Software(RgbaCompositor::new());
        }
    }
}

/// Run decoder capability probing (`bind_gpu_context`) inside `tokio::task::spawn_blocking`
/// so a slow or stalled platform decoder/driver (e.g. Windows MF HEVC or Linux VA-API)
/// NEVER blocks the native UI event loop and remains instantaneously cancelable on
/// Close, `Esc`, or parent stdin EOF (`P1-R2-2`).
async fn bind_gpu_context_cancelable<F>(
    mut launch: ValidatedViewerLaunch,
    gpu_ctx: GpuDecodeContext,
    parent_cancel: &CancellationToken,
    attempt_cancel: &CancellationToken,
    rt_handle: &tokio::runtime::Handle,
    bind_fn: F,
) -> std::result::Result<ValidatedViewerLaunch, ViewerError>
where
    F: FnOnce(&mut ValidatedViewerLaunch, GpuDecodeContext) + Send + 'static,
{
    if parent_cancel.is_cancelled() || attempt_cancel.is_cancelled() {
        return Err(ViewerError::Cancelled);
    }
    let handle = rt_handle.spawn_blocking(move || {
        bind_fn(&mut launch, gpu_ctx);
        launch
    });
    tokio::select! {
        biased;
        _ = parent_cancel.cancelled() => Err(ViewerError::Cancelled),
        _ = attempt_cancel.cancelled() => Err(ViewerError::Cancelled),
        res = handle => res.map_err(|e| {
            ViewerError::InvalidConfig(format!("decoder capability probe failed: {e}"))
        }),
    }
}

/// Prepare a single-shot H.264 RTP compatibility launch on the UI thread WITHOUT
/// performing synchronous decoder probing (`P1-R2-2`): rebinds ONLY the lightweight
/// live `presenter.gpu_decode_context()` handle and applies `downgrade_to_h264_rtp_compat()`.
fn prepare_h264_compat_launch_for_presenter(
    mut base_launch: ValidatedViewerLaunch,
    presenter: &ActivePresenter,
) -> Option<ValidatedViewerLaunch> {
    base_launch.set_gpu_context_only(presenter.gpu_decode_context());
    base_launch.downgrade_to_h264_rtp_compat().then_some(base_launch)
}

/// Ordered bounded direct-input sender forwarding `MouseWheel`, `KeyText`, and `MouseRel`
/// through ONE lightweight Tokio task (zero per-event `tokio::spawn`, strict FIFO order).
struct DirectInputSender {
    tx: tokio::sync::mpsc::Sender<InputMsg>,
}

impl DirectInputSender {
    fn spawn(
        session_handle: Arc<ViewerSessionHandle>,
        cancel: CancellationToken,
        rt_handle: &tokio::runtime::Handle,
    ) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<InputMsg>(64);
        rt_handle.spawn(async move {
            loop {
                let next = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    m = rx.recv() => match m {
                        Some(msg) => msg,
                        None => break,
                    }
                };
                let _ = session_handle.send_input(&next).await;
            }
        });
        Self { tx }
    }

    fn try_send(&self, msg: InputMsg) {
        let _ = self.tx.try_send(msg);
    }
}

/// Interval-aware zero-copy activity tracker so falling back from VRAM zero-copy to
/// RAM copies mid-session accurately transitions telemetry from `VramHw` to `RamHw`
/// while static desktops (0 new frames in interval) retain the latest active state.
#[derive(Default)]
struct ZeroCopyIntervalTracker {
    last_zero_copy_frames: u64,
    last_presented_frames: u64,
    last_active: bool,
}

impl ZeroCopyIntervalTracker {
    fn sample(&mut self, presenter: &ActivePresenter) -> (u64, bool) {
        let zc_now = presenter.zero_copy_frames();
        let frames_now = presenter.frames_presented();
        let active = if !presenter.is_gpu() {
            false
        } else if frames_now > self.last_presented_frames {
            zc_now > self.last_zero_copy_frames
        } else {
            self.last_active && zc_now > 0
        };
        self.last_zero_copy_frames = zc_now;
        self.last_presented_frames = frames_now;
        self.last_active = active;
        (zc_now, active)
    }
}

/// Dispatch all [`InputRouterAction`]s produced by [`InputRouter`] to the session handle,
/// ordered direct-input forwarder, hotkey grabber, and HUD controller.
///
/// `on_window_unlock(full_escape)`:
/// - `true` (`EscapeTriggered`): release cursor grab, restore cursor, clear pointer-lock
///   request, and exit fullscreen;
/// - `false` (`ToggleHudFocus` acquiring capture): release native cursor grab and restore
///   cursor visibility so the user can interact with the HUD immediately!
#[allow(clippy::too_many_arguments)]
fn dispatch_router_actions(
    actions: Vec<InputRouterAction>,
    session_handle: &Arc<ViewerSessionHandle>,
    direct_input: &DirectInputSender,
    router: &mut InputRouter,
    hotkey_grab: &mut HotkeyGrabController,
    hud: &mut HudController,
    dirty: &mut bool,
    last_cursor_norm: (f32, f32),
    active_mon: u8,
    mut on_window_unlock: impl FnMut(bool),
) {
    let now = Instant::now();
    for action in actions {
        match action {
            InputRouterAction::SendKey {
                hid_code,
                down,
                mods,
            } => {
                session_handle.notify_key_event(hid_code, down, mods);
            }
            InputRouterAction::SendMouseMove { x, y, mon } => {
                session_handle.notify_mouse_move(x, y, mon);
            }
            InputRouterAction::SendMouseButton {
                btn,
                down,
                x,
                y,
                mon,
            } => {
                session_handle.notify_mouse_button(btn, down, x, y, mon);
            }
            ref direct @ (InputRouterAction::SendText { .. }
            | InputRouterAction::SendMouseRel { .. }
            | InputRouterAction::SendMouseWheel { .. }) => {
                if let Some(msg) = action_to_direct_input_msg(direct) {
                    direct_input.try_send(msg);
                }
            }
            InputRouterAction::ReleaseAll { keys, buttons } => {
                for btn in buttons {
                    session_handle.notify_mouse_button(
                        btn,
                        false,
                        last_cursor_norm.0,
                        last_cursor_norm.1,
                        active_mon,
                    );
                }
                for code in keys {
                    session_handle.notify_key_event(code, false, 0);
                }
            }
            InputRouterAction::EscapeTriggered => {
                hotkey_grab.force_disable_on_escape();
                hud.update_hotkey_grab(false);
                hud.show_hint("Input & shortcut capture released".to_string(), now);
                on_window_unlock(true);
                *dirty = true;
            }
            InputRouterAction::ToggleHudFocus => {
                let focused = hud.toggle_keyboard_focus(now);
                let rel = router.set_hud_capture(focused, focused);
                hotkey_grab.set_hud_capturing(router.is_hud_capturing());
                if focused {
                    // Always release native cursor grab & show cursor when HUD takes focus,
                    // even when zero mouse buttons/keys are currently held!
                    on_window_unlock(false);
                }
                for r in rel {
                    if let InputRouterAction::ReleaseAll { keys, buttons } = r {
                        for btn in buttons {
                            session_handle.notify_mouse_button(
                                btn,
                                false,
                                last_cursor_norm.0,
                                last_cursor_norm.1,
                                active_mon,
                            );
                        }
                        for code in keys {
                            session_handle.notify_key_event(code, false, 0);
                        }
                    }
                }
                *dirty = true;
            }
        }
    }
}

/// Outcome of starting a session without a native GUI event loop (displayless X11 CI /
/// non-desktop fallback targets).
#[cfg(any(
    all(target_os = "linux", not(feature = "native-window-gtk")),
    not(any(target_os = "macos", target_os = "windows", target_os = "linux"))
))]
enum SessionStartOutcome {
    Started {
        handle: Arc<ViewerSessionHandle>,
        event_rx: ViewerEventReceiver,
    },
    /// Parent stdin EOF / explicit Shutdown arrived before startup finished.
    Cancelled,
    /// Handshake/signaling/decoder startup failed.
    Failed { code: String, message: String },
}

/// Active per-attempt session bundle owned by the native window loop (`None` while
/// initially connecting asynchronously or displaying the centered Sequoia fatal-error
/// card waiting for Retry or Close).
struct ActiveWindowSession {
    handle: Arc<ViewerSessionHandle>,
    event_rx: ViewerEventReceiver,
    session_cancel: CancellationToken,
    clipboard_sync: WindowClipboardSync,
    direct_input: DirectInputSender,
    file_transfers: FileTransferManager,
    launch: Box<ValidatedViewerLaunch>,
    connected_init_sent: bool,
}

/// Return `true` if a physical key event should immediately cancel an in-flight initial
/// session startup and close the viewer window (`Esc` = HID usage 41 pressed) (`P1-R3-1`).
#[inline]
fn is_initial_startup_cancel_key(hid_code: u32, down: bool) -> bool {
    down && hid_code == 41
}

/// Connect the viewer session without a native event loop (used ONLY for displayless X11 CI
/// `NoDisplay` and non-desktop fallback targets; both interactive native backends route
/// initial startup asynchronously through [`PendingSessionAttempt::spawn_rebind`]).
#[cfg(any(
    all(target_os = "linux", not(feature = "native-window-gtk")),
    not(any(target_os = "macos", target_os = "windows", target_os = "linux"))
))]
fn start_session_without_window(
    launch: ValidatedViewerLaunch,
    session_slot: &Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
    emitter: &StdoutEmitter,
    parent_cancel: &CancellationToken,
    rt_handle: &tokio::runtime::Handle,
) -> std::result::Result<SessionStartOutcome, anyhow::Error> {
    let session_cancel = parent_cancel.child_token();
    let res = rt_handle.block_on(async {
        // P1-R3-1: Run live decoder capability probing off-thread AFTER parent-death
        // watcher is installed so stalled decoder drivers remain cancelable (< 500 ms)!
        let bound_launch = bind_gpu_context_cancelable(
            launch,
            GpuDecodeContext::None,
            parent_cancel,
            &session_cancel,
            rt_handle,
            ValidatedViewerLaunch::bind_gpu_context,
        )
        .await?;
        tokio::select! {
            biased;
            _ = parent_cancel.cancelled() => Err(ViewerError::Cancelled),
            r = start_viewer_session_with_options(
                bound_launch.config.clone(),
                bound_launch.options.clone(),
                bound_launch.escape_hotkey.clone(),
                None,
                session_cancel.clone(),
            ) => r,
        }
    });
    match res {
        Ok((handle, event_rx)) => {
            let handle = Arc::new(handle);
            *session_slot.lock() = Some(handle.clone());
            Ok(SessionStartOutcome::Started { handle, event_rx })
        }
        Err(ViewerError::Cancelled) if parent_cancel.is_cancelled() => {
            emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "parent_eof"));
            emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT)?;
            if !emitter.has_emitted_closed() {
                anyhow::bail!("terminal Closed stdout event was not confirmed flushed");
            }
            Ok(SessionStartOutcome::Cancelled)
        }
        Err(e) => {
            let code = match &e {
                ViewerError::Signaling(_) => "signaling_error",
                ViewerError::Transport(_) => "transport_error",
                ViewerError::Timeout(_) => "connect_timeout",
                ViewerError::InvalidConfig(_) => "invalid_config",
                _ => "session_start_failed",
            }
            .to_string();
            let message = e.to_string();
            emitter.emit(&ViewerStdoutEvent::error(&code, &message));
            Ok(SessionStartOutcome::Failed { code, message })
        }
    }
}

/// Outcome delivered asynchronously by [`PendingSessionAttempt`] once a non-blocking
/// session Retry / compatibility fallback finishes on the Tokio runtime (`P1-6`).
enum AsyncSessionAttemptResult<S = ActiveWindowSession> {
    Started(S),
    /// Parent stdin EOF / explicit Shutdown arrived before startup finished.
    ParentCancelled,
    /// This specific attempt was locally cancelled (e.g. Close or Esc pressed while retrying).
    AttemptCancelled,
    /// Handshake/signaling/decoder startup failed — display error card with Retry & Close.
    Failed {
        code: String,
        message: String,
        attempted_launch: Option<Box<ValidatedViewerLaunch>>,
    },
}

/// Strict single in-flight asynchronous session startup / Retry guard (`P1-6`).
///
/// Executes decoder capability probing (`spawn_blocking`) and
/// `start_viewer_session_with_options(...)` on the Tokio runtime without EVER calling
/// `block_on()` or probing codecs on the native UI event loop thread so repaint, Close,
/// `Esc`, and parent-EOF cancellation remain 100% instantaneously responsive (`P1-R2-2`).
///
/// Ownership invariant (`P1-R2-1`):
/// - While in flight or abandoned/failed, `Drop` cancels `attempt_cancel`.
/// - Once `try_poll()` hands off `AsyncSessionAttemptResult::Started(sess)` (transferring
///   `attempt_cancel` into `ActiveWindowSession::session_cancel`), `disarmed` is set `true`
///   so dropping the completed guard NEVER cancels the replacement session!
struct PendingSessionAttempt<S = ActiveWindowSession> {
    attempt_cancel: CancellationToken,
    rx: tokio::sync::oneshot::Receiver<AsyncSessionAttemptResult<S>>,
    disarmed: bool,
}

impl PendingSessionAttempt<ActiveWindowSession> {
    /// Spawn a Retry attempt capturing the live `gpu_ctx` from the UI thread and running
    /// `bind_gpu_context` / decoder capability probing off-thread in `spawn_blocking` (`P1-R2-2`).
    fn spawn_rebind(
        launch_template: ValidatedViewerLaunch,
        gpu_ctx: GpuDecodeContext,
        session_slot: Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
        emitter: StdoutEmitter,
        parent_cancel: CancellationToken,
        rt_handle: tokio::runtime::Handle,
        wake_ui: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self::spawn_with_binder(
            launch_template,
            Some((gpu_ctx, ValidatedViewerLaunch::bind_gpu_context)),
            session_slot,
            emitter,
            parent_cancel,
            rt_handle,
            wake_ui,
        )
    }

    /// Spawn an already-prepared compatibility attempt (e.g. H.264 RTP fallback) without
    /// re-running decoder capability probing (`P1-R2-2`).
    fn spawn_prebound(
        launch: ValidatedViewerLaunch,
        session_slot: Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
        emitter: StdoutEmitter,
        parent_cancel: CancellationToken,
        rt_handle: tokio::runtime::Handle,
        wake_ui: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self::spawn_with_binder::<fn(&mut ValidatedViewerLaunch, GpuDecodeContext)>(
            launch,
            None,
            session_slot,
            emitter,
            parent_cancel,
            rt_handle,
            wake_ui,
        )
    }

    fn spawn_with_binder<F>(
        launch: ValidatedViewerLaunch,
        rebind: Option<(GpuDecodeContext, F)>,
        session_slot: Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
        emitter: StdoutEmitter,
        parent_cancel: CancellationToken,
        rt_handle: tokio::runtime::Handle,
        wake_ui: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self
    where
        F: FnOnce(&mut ValidatedViewerLaunch, GpuDecodeContext) + Send + 'static,
    {
        let attempt_cancel = parent_cancel.child_token();
        let task_cancel = attempt_cancel.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let rt_for_session = rt_handle.clone();
        rt_handle.spawn(async move {
            let bound_res = match rebind {
                Some((gpu_ctx, bind_fn)) => {
                    bind_gpu_context_cancelable(
                        launch,
                        gpu_ctx,
                        &parent_cancel,
                        &task_cancel,
                        &rt_for_session,
                        bind_fn,
                    )
                    .await
                }
                None => Ok(launch),
            };
            let (attempted_launch, res) = match bound_res {
                Ok(bound_launch) => {
                    let start_res = tokio::select! {
                        biased;
                        _ = parent_cancel.cancelled() => Err(ViewerError::Cancelled),
                        _ = task_cancel.cancelled() => Err(ViewerError::Cancelled),
                        r = start_viewer_session_with_options(
                            bound_launch.config.clone(),
                            bound_launch.options.clone(),
                            bound_launch.escape_hotkey.clone(),
                            None,
                            task_cancel.clone(),
                        ) => r,
                    };
                    (Some(Box::new(bound_launch)), start_res)
                }
                Err(e) => (None, Err(e)),
            };
            let outcome = match res {
                Ok((handle, event_rx)) => {
                    if task_cancel.is_cancelled() || parent_cancel.is_cancelled() {
                        handle.cancel();
                        let _ = handle.shutdown_and_wait(Duration::from_millis(150)).await;
                        if parent_cancel.is_cancelled() {
                            AsyncSessionAttemptResult::ParentCancelled
                        } else {
                            AsyncSessionAttemptResult::AttemptCancelled
                        }
                    } else {
                        let handle = Arc::new(handle);
                        *session_slot.lock() = Some(handle.clone());
                        let clipboard_sync =
                            start_clipboard_sync(&handle, &task_cancel, &rt_for_session);
                        let direct_input = DirectInputSender::spawn(
                            handle.clone(),
                            task_cancel.clone(),
                            &rt_for_session,
                        );
                        let file_transfers =
                            FileTransferManager::new(Arc::new(SessionFileTransferSink::new(
                                handle.clone(),
                                rt_for_session.clone(),
                                task_cancel.clone(),
                            )));
                        let bound_launch = attempted_launch
                            .expect("started attempt always carries its bound launch");
                        AsyncSessionAttemptResult::Started(ActiveWindowSession {
                            handle,
                            event_rx,
                            session_cancel: task_cancel,
                            clipboard_sync,
                            direct_input,
                            file_transfers,
                            launch: bound_launch,
                            connected_init_sent: false,
                        })
                    }
                }
                Err(ViewerError::Cancelled) if parent_cancel.is_cancelled() => {
                    AsyncSessionAttemptResult::ParentCancelled
                }
                Err(ViewerError::Cancelled) => AsyncSessionAttemptResult::AttemptCancelled,
                Err(e) => {
                    let code = match &e {
                        ViewerError::Signaling(_) => "signaling_error",
                        ViewerError::Transport(_) => "transport_error",
                        ViewerError::Timeout(_) => "connect_timeout",
                        ViewerError::InvalidConfig(_) => "invalid_config",
                        _ => "session_start_failed",
                    }
                    .to_string();
                    let message = e.to_string();
                    emitter.emit(&ViewerStdoutEvent::error(&code, &message));
                    AsyncSessionAttemptResult::Failed {
                        code,
                        message,
                        attempted_launch,
                    }
                }
            };
            if let Err(AsyncSessionAttemptResult::Started(sess)) = tx.send(outcome) {
                // UI closed/cancelled concurrently while startup completed -> tear down cleanly!
                let ActiveWindowSession {
                    handle,
                    event_rx,
                    session_cancel,
                    clipboard_sync,
                    direct_input,
                    file_transfers,
                    ..
                } = sess;
                session_cancel.cancel();
                *session_slot.lock() = None;
                drop(clipboard_sync);
                drop(direct_input);
                drop(file_transfers);
                drop(event_rx);
                let _ = handle.shutdown_and_wait(Duration::from_millis(150)).await;
            }
            if let Some(wake) = wake_ui {
                wake();
            }
        });
        Self {
            attempt_cancel,
            rx,
            disarmed: false,
        }
    }
}

impl<S> PendingSessionAttempt<S> {
    #[cfg(test)]
    fn from_parts(
        attempt_cancel: CancellationToken,
        rx: tokio::sync::oneshot::Receiver<AsyncSessionAttemptResult<S>>,
    ) -> Self {
        Self {
            attempt_cancel,
            rx,
            disarmed: false,
        }
    }

    fn try_poll(&mut self) -> Option<AsyncSessionAttemptResult<S>> {
        match self.rx.try_recv() {
            Ok(res) => {
                if matches!(res, AsyncSessionAttemptResult::Started(_)) {
                    // Ownership of `attempt_cancel` has now transferred to the replacement
                    // session; disarm `Drop` so clearing `pending_retry` NEVER cancels it (`P1-R2-1`)!
                    self.disarmed = true;
                }
                Some(res)
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => None,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                Some(AsyncSessionAttemptResult::AttemptCancelled)
            }
        }
    }

    fn cancel_now(mut self) {
        self.disarmed = false;
        self.attempt_cancel.cancel();
    }
}

impl<S> Drop for PendingSessionAttempt<S> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.attempt_cancel.cancel();
        }
    }
}

/// Restore focus state, synchronize HUD capture ownership, update permissions/capabilities,
/// and notify the replacement session immediately after a Retry succeeds (`P1-4`).
#[allow(clippy::too_many_arguments)]
fn restore_focus_and_hud_capture_for_replacement_session(
    actual_focused: bool,
    last_cursor_phys: (f32, f32),
    perms: Permissions,
    new_host_caps: HostInputCaps,
    host_input_caps: &mut HostInputCaps,
    hotkey_grab: &mut HotkeyGrabController,
    router: &mut InputRouter,
    hud: &mut HudController,
    notify_session_focus: impl FnOnce(bool),
    now: Instant,
) {
    hud.clear_fatal_error(now);
    *host_input_caps = new_host_caps;
    hotkey_grab.set_input_permission(perms.contains(Permissions::INPUT));
    router.set_host_mouse_rel(new_host_caps.mouse_rel);
    hud.set_permissions(perms);
    hud.set_host_input_caps(new_host_caps);

    // P1-4: Restore actual native focus state on router, hotkey grabber, and replacement session!
    hotkey_grab.set_focused(actual_focused);
    if actual_focused {
        router.on_focus_gained();
    } else {
        let _ = router.on_blur();
    }
    notify_session_focus(actual_focused);

    // Synchronize HUD pointer/keyboard capture after clearing the fatal-error card so
    // stale error-card capture flags never keep remote input muted!
    let ptr_cap = hud.is_capturing_pointer(last_cursor_phys.0, last_cursor_phys.1);
    let kbd_cap = hud.is_capturing_keyboard();
    let _ = router.set_hud_capture(ptr_cap, kbd_cap);
    hotkey_grab.set_hud_capturing(router.is_hud_capturing());
}

/// Tear down a failed session attempt cleanly when transitioning to the interactive Sequoia
/// error card (keeps `parent_cancel` untouched, drops local sync/watchers synchronously,
/// and runs bounded session teardown asynchronously without blocking the UI loop).
fn teardown_failed_session_for_error_card(
    active: ActiveWindowSession,
    session_slot: &Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
    rt_handle: &tokio::runtime::Handle,
) {
    let ActiveWindowSession {
        handle,
        event_rx,
        session_cancel,
        clipboard_sync,
        direct_input,
        file_transfers,
        ..
    } = active;
    session_cancel.cancel();
    *session_slot.lock() = None;
    drop(clipboard_sync);
    drop(direct_input);
    drop(file_transfers);
    drop(event_rx);
    rt_handle.spawn(async move {
        let _ = handle.shutdown_and_wait(Duration::from_millis(200)).await;
    });
}

/// Finalize shutdown within `exit_deadline` whether an active session is running (`Some`)
/// or the user closed the window directly from the Sequoia error card (`None`).
#[allow(clippy::too_many_arguments)]
fn finalize_optional_session_within_deadline(
    active: &mut Option<ActiveWindowSession>,
    session_slot: &Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
    rt_handle: &tokio::runtime::Handle,
    emitter: &StdoutEmitter,
    present_ms: Option<f64>,
    fallback_detail: &str,
    exit_deadline: Instant,
) -> anyhow::Result<()> {
    *session_slot.lock() = None;
    if let Some(mut sess) = active.take() {
        sess.session_cancel.cancel();
        run_shutdown_and_finalize_within_deadline(
            &sess.handle,
            rt_handle,
            &mut sess.event_rx,
            emitter,
            Some(&sess.clipboard_sync),
            present_ms,
            fallback_detail,
            exit_deadline,
        )
    } else {
        if !emitter.has_queued_closed() {
            emitter.emit(&ViewerStdoutEvent::state(
                ViewerState::Closed,
                fallback_detail,
            ));
        }
        let flush_budget = exit_deadline
            .saturating_duration_since(Instant::now())
            .min(STDOUT_FINAL_FLUSH_TIMEOUT);
        emitter.finish_and_flush(flush_budget)?;
        if !emitter.has_emitted_closed() {
            anyhow::bail!("terminal Closed stdout event was not confirmed flushed");
        }
        Ok(())
    }
}

/// Synchronize HUD pointer/keyboard capture flags with [`InputRouter`] and [`HotkeyGrabController`],
/// NEVER discarding any returned `ReleaseAll` actions AND ALWAYS invoking `on_capture_acquired`
/// when pointer capture transitions ON (even if zero buttons are held, so native cursor grabs
/// are always unlocked cleanly!).
#[allow(clippy::too_many_arguments)]
fn sync_hud_capture_and_release(
    ptr_cap: bool,
    kbd_cap: bool,
    router: &mut InputRouter,
    hotkey_grab: &mut HotkeyGrabController,
    session_handle: &Arc<ViewerSessionHandle>,
    direct_input: &DirectInputSender,
    hud: &mut HudController,
    dirty: &mut bool,
    last_cursor_norm: (f32, f32),
    active_mon: u8,
    on_capture_acquired: impl FnOnce(),
) {
    let ptr_acquired = ptr_cap && !router.is_hud_capturing_pointer();
    let rel = router.set_hud_capture(ptr_cap, kbd_cap);
    hotkey_grab.set_hud_capturing(router.is_hud_capturing());
    if ptr_acquired || !rel.is_empty() {
        on_capture_acquired();
    }
    if !rel.is_empty() {
        dispatch_router_actions(
            rel,
            session_handle,
            direct_input,
            router,
            hotkey_grab,
            hud,
            dirty,
            last_cursor_norm,
            active_mon,
            |_| {},
        );
    }
}

/// Process the [`PresenterStepOutcome`] returned by `ActivePresenter::present_frame`:
/// rebind GPU context + request keyframe on `DeviceMismatch`, ignore stale generations,
/// escalate 3 consecutive GPU errors to clean CPU fallback, and recover if a software
/// presenter ever receives an incompatible GPU-backed frame (`P1-8`).
fn handle_present_step_outcome(
    outcome: PresenterStepOutcome,
    presenter: &ActivePresenter,
    session_handle: &ViewerSessionHandle,
    dirty: &mut bool,
    gpu_present_errors: &mut u32,
    gpu_fallback_requested: &mut bool,
) {
    match outcome {
        PresenterStepOutcome::Accepted => {
            *gpu_present_errors = 0;
            *dirty = true;
        }
        PresenterStepOutcome::DroppedStaleGeneration { expected, got } => {
            *gpu_present_errors = 0;
            debug!(expected, got, "dropped stale-generation decoded video frame");
        }
        PresenterStepOutcome::DeviceMismatch { expected, got } => {
            warn!(
                expected,
                got,
                "GPU presenter reported DeviceMismatch; rebinding decoder context & requesting keyframe"
            );
            session_handle.rebind_gpu_context(presenter.gpu_decode_context());
            session_handle.enqueue_control(ControlOutMsg::Keyframe);
        }
        PresenterStepOutcome::Error(err) => {
            *gpu_present_errors = gpu_present_errors.saturating_add(1);
            if presenter.is_gpu() {
                warn!(
                    %err,
                    consecutive = *gpu_present_errors,
                    "GPU presenter present_frame failed"
                );
                if *gpu_present_errors >= 3 {
                    *gpu_fallback_requested = true;
                }
            } else {
                warn!(
                    %err,
                    consecutive = *gpu_present_errors,
                    "software presenter rejected decoded video frame; rebinding decoder to CPU context"
                );
                if (*gpu_present_errors).is_multiple_of(3) || *gpu_present_errors == 1 {
                    session_handle.rebind_gpu_context(GpuDecodeContext::None);
                    session_handle.enqueue_control(ControlOutMsg::Keyframe);
                }
            }
        }
    }
}

/// Update interactive drain terminal state on `ViewerState::Closed`, emitting stdout
/// events appropriately:
/// - Clean close -> emits `ViewerState::Closed` and sets `should_terminate = true`.
/// - Error close (when no prior `ViewerEvent::Error` was seen) -> emits `ViewerStdoutEvent::error`
///   and records `fatal_error` so GUI stays open on the Sequoia error card without premature `Closed`.
/// - Subsequent `Closed` after an already-recorded `fatal_error` -> suppressed until user closes.
fn handle_closed_lifecycle_event(
    detail: String,
    emitter: &StdoutEmitter,
    fatal_error: &mut Option<(String, String)>,
    should_terminate: &mut bool,
) {
    if fatal_error.is_some() {
        return;
    }
    if let Some((err_code, err_msg)) = classify_closed_detail_as_error(&detail) {
        emitter.emit(&ViewerStdoutEvent::error(&err_code, &err_msg));
        *fatal_error = Some((err_code, err_msg));
    } else {
        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, detail));
        *should_terminate = true;
    }
}

/// Drain bounded batches of lifecycle + media events, updating the active GPU/CPU presenter,
/// Sequoia HUD telemetry/displays/privacy, hotkey permissions, and rich stdout stats!
#[allow(clippy::too_many_arguments)]
fn drain_viewer_events_bounded(
    event_rx: &mut ViewerEventReceiver,
    presenter: &mut ActivePresenter,
    hud: &mut HudController,
    hotkey_grab: &mut HotkeyGrabController,
    router: &mut InputRouter,
    host_input_caps: &mut HostInputCaps,
    session_handle: &ViewerSessionHandle,
    dirty: &mut bool,
    present_ms: &mut Option<f64>,
    zc_tracker: &mut ZeroCopyIntervalTracker,
    connected_init_sent: &mut bool,
    gpu_present_errors: &mut u32,
    gpu_fallback_requested: &mut bool,
    pointer_clip_request: &mut Option<bool>,
    emitter: &StdoutEmitter,
    clipboard_sync: &WindowClipboardSync,
) -> EventDrainOutcome {
    let mut should_terminate = false;
    let mut fatal_error: Option<(String, String)> = None;
    let now = Instant::now();
    for _ in 0..MAX_LIFECYCLE_EVENTS_PER_TICK {
        match event_rx.try_recv_lifecycle() {
            Ok(ViewerEvent::State { state, detail }) => {
                if state == ViewerState::Connected {
                    hud.set_stalled(false);
                    if !*connected_init_sent {
                        *connected_init_sent = true;
                        session_handle.list_displays();
                        if hud.state().permissions.contains(Permissions::PRIVACY) {
                            session_handle.request_privacy_status(format!(
                                "priv-init-{}",
                                session_handle.session_id
                            ));
                        }
                    }
                    *dirty = true;
                } else if state == ViewerState::Reconnecting {
                    hud.set_stalled(true);
                    *dirty = true;
                }
                if state == ViewerState::Closed {
                    handle_closed_lifecycle_event(
                        detail,
                        emitter,
                        &mut fatal_error,
                        &mut should_terminate,
                    );
                } else {
                    emitter.emit(&ViewerStdoutEvent::state(state, detail));
                }
            }
            Ok(ViewerEvent::Stats(s)) => {
                let (zc_now, zc_active) = zc_tracker.sample(presenter);
                let tier = classify_decoder_tier(&s.decoder, zc_active);
                let audio_underruns = session_handle.audio_controller().stats().underruns;
                hud.update_stats(&s, hud.state().stalled);
                if hud.is_visible() {
                    *dirty = true;
                }
                emitter.emit(&ViewerStdoutEvent::from_stats_rich(
                    &s,
                    *present_ms,
                    tier,
                    zc_now,
                    audio_underruns,
                ));
            }
            Ok(ViewerEvent::Error { code, message }) => {
                emitter.emit(&ViewerStdoutEvent::error(&code, &message));
                fatal_error = Some((code, message));
            }
            Ok(ViewerEvent::ClipboardText(text)) => {
                clipboard_sync.apply_remote_text(&text);
            }
            Ok(ViewerEvent::ClipboardSyncFailed { failed_digest }) => {
                clipboard_sync.rollback_failed_local_digest(&failed_digest);
            }
            Ok(ViewerEvent::PermissionsChanged(perms)) => {
                clipboard_sync.set_permitted(perms.contains(Permissions::CLIPBOARD));
                hotkey_grab.set_input_permission(perms.contains(Permissions::INPUT));
                hud.set_permissions(perms);
                hud.update_hotkey_grab(hotkey_grab.is_enabled());
                *dirty = true;
            }
            Ok(ViewerEvent::HostInputCapsChanged(caps)) => {
                *host_input_caps = caps;
                router.set_host_mouse_rel(caps.mouse_rel);
                hud.set_host_input_caps(caps);
                *dirty = true;
            }
            Ok(ViewerEvent::PrivacyState(msg)) => {
                hud.update_privacy_state(&msg);
                *dirty = true;
            }
            Ok(ViewerEvent::Displays { active, displays }) => {
                hud.update_displays(active, displays);
                *dirty = true;
            }
            Ok(ViewerEvent::MonitorState {
                ok,
                monitor,
                error,
                ..
            }) => {
                hud.update_monitor_state(ok, monitor, error, now);
                *dirty = true;
            }
            Ok(_) => {}
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => {
                should_terminate = true;
                break;
            }
        }
    }
    if let Some((code, message)) = fatal_error {
        return EventDrainOutcome::FatalError { code, message };
    }
    if should_terminate {
        return EventDrainOutcome::Terminate;
    }

    let mut latest_frame = None;
    for _ in 0..MAX_MEDIA_EVENTS_PER_TICK {
        match event_rx.try_recv_media() {
            Ok(ViewerEvent::Frame(frame)) => {
                // Coalesce back-to-back frames unless lossless tiles intervene.
                latest_frame = Some(frame);
            }
            Ok(ViewerEvent::LosslessTiles(batch)) => {
                if let Some(frame) = latest_frame.take() {
                    let t0 = Instant::now();
                    let outcome = presenter.present_frame(&frame);
                    if !presenter.is_gpu() && outcome == PresenterStepOutcome::Accepted {
                        ewma_present_ms(present_ms, t0.elapsed());
                    }
                    handle_present_step_outcome(
                        outcome,
                        presenter,
                        session_handle,
                        dirty,
                        gpu_present_errors,
                        gpu_fallback_requested,
                    );
                }
                presenter.apply_lossless_tiles(&batch);
                *dirty = true;
            }
            Ok(ViewerEvent::Cursor(c)) => {
                if let CursorMsg::Clip { confined } = c {
                    *pointer_clip_request = Some(confined);
                }
                presenter.update_cursor(c);
                *dirty = true;
            }
            Ok(_) => {}
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
        }
    }
    if let Some(frame) = latest_frame {
        let t0 = Instant::now();
        let outcome = presenter.present_frame(&frame);
        if !presenter.is_gpu() && outcome == PresenterStepOutcome::Accepted {
            ewma_present_ms(present_ms, t0.elapsed());
        }
        handle_present_step_outcome(
            outcome,
            presenter,
            session_handle,
            dirty,
            gpu_present_errors,
            gpu_fallback_requested,
        );
    }

    EventDrainOutcome::Continue
}

/// Primary MeshHarbor 9.6.0 native window entry point: creates the platform window and
/// zero-copy GPU presenter FIRST, extracts [`GpuDecodeContext`] + dynamically probed
/// `browser_caps`, starts `start_viewer_session_with_options(...)`, and drives native
/// input/IME/hotkey-grab/Sequoia HUD presentation until clean bounded teardown.
#[allow(clippy::too_many_arguments)]
pub fn run_native_window_session(
    window_title: String,
    initial_size: (u32, u32),
    launch: ValidatedViewerLaunch,
    session_slot: Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
    emitter: StdoutEmitter,
    cancel: CancellationToken,
    rt_handle: tokio::runtime::Handle,
) -> anyhow::Result<()> {
    #[cfg(any(
        target_os = "macos",
        target_os = "windows",
        all(target_os = "linux", feature = "native-window-gtk")
    ))]
    {
        tao_backend::run_session(
            window_title,
            initial_size,
            launch,
            session_slot,
            emitter,
            cancel,
            rt_handle,
        )
    }

    #[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
    {
        x11_backend::run_session(
            window_title,
            initial_size,
            launch,
            session_slot,
            emitter,
            cancel,
            rt_handle,
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (window_title, initial_size);
        let exit_tracker = ExitDeadlineTracker::start(&cancel, &rt_handle);
        match start_session_without_window(
            launch,
            &session_slot,
            &emitter,
            &cancel,
            &rt_handle,
        )? {
            SessionStartOutcome::Started {
                handle,
                mut event_rx,
            } => run_shutdown_and_finalize_within_deadline(
                &handle,
                &rt_handle,
                &mut event_rx,
                &emitter,
                None,
                None,
                "exited",
                exit_tracker.exit_deadline(),
            ),
            SessionStartOutcome::Cancelled => Ok(()),
            SessionStartOutcome::Failed { code, message } => {
                emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, &code));
                let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
                Err(anyhow::anyhow!("{code}: {message}"))
            }
        }
    }
}

fn start_clipboard_sync(
    session_handle: &ViewerSessionHandle,
    cancel: &CancellationToken,
    rt_handle: &tokio::runtime::Handle,
) -> WindowClipboardSync {
    let clipboard_bridge: Arc<dyn ClipboardBridge> = Arc::new(SystemClipboardBridge::new());
    let watcher_guard = Arc::new(ClipboardWatcherGuard::new());
    let clipboard_permitted = session_handle
        .initial_permissions()
        .contains(Permissions::CLIPBOARD);
    WindowClipboardSync::start(
        clipboard_bridge,
        session_handle.clipboard_sender.clone(),
        watcher_guard,
        clipboard_permitted,
        cancel.clone(),
        rt_handle,
    )
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(target_os = "linux", feature = "native-window-gtk")
))]
mod tao_backend {
    use super::*;
    use std::num::NonZeroU32;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use tao::dpi::LogicalSize;
    use tao::event::{
        DeviceEvent, ElementState, Event, MouseButton as TaoMouseButton, MouseScrollDelta,
        WindowEvent,
    };
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::keyboard::{KeyCode, ModifiersState};
    use tao::platform::run_return::EventLoopExtRunReturn;
    use tao::window::{Theme, Window, WindowBuilder};

    use crate::ime_adapter::{tao_line_delta_to_wire, tao_pixel_delta_to_wire};

    fn map_tao_mouse_button(button: TaoMouseButton) -> Option<MouseButton> {
        match button {
            TaoMouseButton::Left => Some(MouseButton::Left),
            TaoMouseButton::Right => Some(MouseButton::Right),
            TaoMouseButton::Middle => Some(MouseButton::Middle),
            #[cfg(target_os = "windows")]
            TaoMouseButton::Other(1) => Some(MouseButton::Back),
            #[cfg(target_os = "windows")]
            TaoMouseButton::Other(2) => Some(MouseButton::Forward),
            #[cfg(target_os = "macos")]
            TaoMouseButton::Other(3) => Some(MouseButton::Back),
            #[cfg(target_os = "macos")]
            TaoMouseButton::Other(4) => Some(MouseButton::Forward),
            #[cfg(target_os = "linux")]
            TaoMouseButton::Other(8) => Some(MouseButton::Back),
            #[cfg(target_os = "linux")]
            TaoMouseButton::Other(9) => Some(MouseButton::Forward),
            _ => None,
        }
    }

    fn extract_platform_handles(window: &Window) -> Option<(PlatformSurfaceHandles, isize)> {
        let size = window.inner_size();
        let scale = window.scale_factor();
        let raw_win = window.window_handle().ok()?.as_raw();
        #[cfg(target_os = "windows")]
        {
            if let RawWindowHandle::Win32(h) = raw_win {
                let hwnd = h.hwnd.get();
                return Some((
                    PlatformSurfaceHandles {
                        hwnd,
                        physical_w: size.width.max(1),
                        physical_h: size.height.max(1),
                        scale_factor: scale,
                    },
                    hwnd,
                ));
            }
            None
        }
        #[cfg(target_os = "macos")]
        {
            if let RawWindowHandle::AppKit(h) = raw_win {
                let ns_view = h.ns_view.as_ptr() as usize;
                return Some((
                    PlatformSurfaceHandles {
                        ns_view,
                        physical_w: size.width.max(1),
                        physical_h: size.height.max(1),
                        scale_factor: scale,
                    },
                    ns_view as isize,
                ));
            }
            None
        }
        #[cfg(target_os = "linux")]
        {
            use raw_window_handle::{HasDisplayHandle, RawDisplayHandle};
            let x11_display = window
                .display_handle()
                .ok()
                .and_then(|d| match d.as_raw() {
                    RawDisplayHandle::Xlib(x) => x.display.map(|p| p.as_ptr() as usize),
                    _ => None,
                })
                .unwrap_or(0);
            if let RawWindowHandle::Xlib(h) = raw_win {
                return Some((
                    PlatformSurfaceHandles {
                        x11_display,
                        x11_window: h.window as u32,
                        physical_w: size.width.max(1),
                        physical_h: size.height.max(1),
                        scale_factor: scale,
                    },
                    h.window as isize,
                ));
            }
            None
        }
    }

    fn tao_mods_to_mask(m: ModifiersState) -> u8 {
        let mut mask = 0u8;
        if m.control_key() {
            mask |= MOD_CTRL;
        }
        if m.shift_key() {
            mask |= MOD_SHIFT;
        }
        if m.alt_key() {
            mask |= MOD_ALT;
        }
        if m.super_key() {
            mask |= MOD_META;
        }
        mask
    }

    fn tao_keycode_to_hid(code: KeyCode) -> Option<u32> {
        match code {
            KeyCode::KeyA => Some(4),
            KeyCode::KeyB => Some(5),
            KeyCode::KeyC => Some(6),
            KeyCode::KeyD => Some(7),
            KeyCode::KeyE => Some(8),
            KeyCode::KeyF => Some(9),
            KeyCode::KeyG => Some(10),
            KeyCode::KeyH => Some(11),
            KeyCode::KeyI => Some(12),
            KeyCode::KeyJ => Some(13),
            KeyCode::KeyK => Some(14),
            KeyCode::KeyL => Some(15),
            KeyCode::KeyM => Some(16),
            KeyCode::KeyN => Some(17),
            KeyCode::KeyO => Some(18),
            KeyCode::KeyP => Some(19),
            KeyCode::KeyQ => Some(20),
            KeyCode::KeyR => Some(21),
            KeyCode::KeyS => Some(22),
            KeyCode::KeyT => Some(23),
            KeyCode::KeyU => Some(24),
            KeyCode::KeyV => Some(25),
            KeyCode::KeyW => Some(26),
            KeyCode::KeyX => Some(27),
            KeyCode::KeyY => Some(28),
            KeyCode::KeyZ => Some(29),
            KeyCode::Digit1 => Some(30),
            KeyCode::Digit2 => Some(31),
            KeyCode::Digit3 => Some(32),
            KeyCode::Digit4 => Some(33),
            KeyCode::Digit5 => Some(34),
            KeyCode::Digit6 => Some(35),
            KeyCode::Digit7 => Some(36),
            KeyCode::Digit8 => Some(37),
            KeyCode::Digit9 => Some(38),
            KeyCode::Digit0 => Some(39),
            KeyCode::Enter => Some(40),
            KeyCode::Escape => Some(41),
            KeyCode::Backspace => Some(42),
            KeyCode::Tab => Some(43),
            KeyCode::Space => Some(44),
            KeyCode::Minus => Some(45),
            KeyCode::Equal => Some(46),
            KeyCode::BracketLeft => Some(47),
            KeyCode::BracketRight => Some(48),
            KeyCode::Backslash => Some(49),
            KeyCode::Semicolon => Some(51),
            KeyCode::Quote => Some(52),
            KeyCode::Backquote => Some(53),
            KeyCode::Comma => Some(54),
            KeyCode::Period => Some(55),
            KeyCode::Slash => Some(56),
            KeyCode::CapsLock => Some(57),
            KeyCode::F1 => Some(58),
            KeyCode::F2 => Some(59),
            KeyCode::F3 => Some(60),
            KeyCode::F4 => Some(61),
            KeyCode::F5 => Some(62),
            KeyCode::F6 => Some(63),
            KeyCode::F7 => Some(64),
            KeyCode::F8 => Some(65),
            KeyCode::F9 => Some(66),
            KeyCode::F10 => Some(67),
            KeyCode::F11 => Some(68),
            KeyCode::F12 => Some(69),
            KeyCode::PrintScreen => Some(70),
            KeyCode::ScrollLock => Some(71),
            KeyCode::Pause => Some(72),
            KeyCode::Insert => Some(73),
            KeyCode::Home => Some(74),
            KeyCode::PageUp => Some(75),
            KeyCode::Delete => Some(76),
            KeyCode::End => Some(77),
            KeyCode::PageDown => Some(78),
            KeyCode::ArrowRight => Some(79),
            KeyCode::ArrowLeft => Some(80),
            KeyCode::ArrowDown => Some(81),
            KeyCode::ArrowUp => Some(82),
            KeyCode::NumLock => Some(83),
            KeyCode::NumpadDivide => Some(84),
            KeyCode::NumpadMultiply => Some(85),
            KeyCode::NumpadSubtract => Some(86),
            KeyCode::NumpadAdd => Some(87),
            KeyCode::NumpadEnter => Some(88),
            KeyCode::Numpad1 => Some(89),
            KeyCode::Numpad2 => Some(90),
            KeyCode::Numpad3 => Some(91),
            KeyCode::Numpad4 => Some(92),
            KeyCode::Numpad5 => Some(93),
            KeyCode::Numpad6 => Some(94),
            KeyCode::Numpad7 => Some(95),
            KeyCode::Numpad8 => Some(96),
            KeyCode::Numpad9 => Some(97),
            KeyCode::Numpad0 => Some(98),
            KeyCode::NumpadDecimal => Some(99),
            KeyCode::IntlBackslash => Some(100),
            KeyCode::ContextMenu => Some(101),
            KeyCode::ControlLeft => Some(224),
            KeyCode::ShiftLeft => Some(225),
            KeyCode::AltLeft => Some(226),
            KeyCode::SuperLeft => Some(227),
            KeyCode::ControlRight => Some(228),
            KeyCode::ShiftRight => Some(229),
            KeyCode::AltRight => Some(230),
            KeyCode::SuperRight => Some(231),
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_session(
        window_title: String,
        initial_size: (u32, u32),
        launch: ValidatedViewerLaunch,
        session_slot: Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
        emitter: StdoutEmitter,
        cancel: CancellationToken,
        rt_handle: tokio::runtime::Handle,
    ) -> anyhow::Result<()> {
        let exit_tracker = ExitDeadlineTracker::start(&cancel, &rt_handle);
        if cancel.is_cancelled() {
            emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "parent_eof"));
            emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT)?;
            return Ok(());
        }

        let mut event_loop = EventLoopBuilder::<()>::with_user_event().build();
        let proxy = event_loop.create_proxy();
        let window = match WindowBuilder::new()
            .with_title(window_title)
            .with_inner_size(LogicalSize::new(initial_size.0, initial_size.1))
            .build(&event_loop)
        {
            Ok(w) => Arc::new(w),
            Err(e) => {
                emitter.emit(&ViewerStdoutEvent::error(
                    "window_create_failed",
                    e.to_string(),
                ));
                emitter.emit(&ViewerStdoutEvent::state(
                    ViewerState::Closed,
                    "window_create_failed",
                ));
                let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
                return Err(anyhow::anyhow!("window_create_failed: {e}"));
            }
        };

        // 1. Create the platform GPU presenter BEFORE opening the session so hardware
        //    decoders immediately receive `GpuDecodeContext` and probe real codecs!
        let (mut presenter, target_native_handle) = match extract_platform_handles(&window) {
            Some((handles, native_id)) => (ActivePresenter::from_handles(handles), native_id),
            None => (ActivePresenter::Software(RgbaCompositor::new()), 0),
        };
        let initial_gpu_ctx = presenter.gpu_decode_context();
        let mut launch_template = launch.clone();
        let mut compat_h264_fallback_used = false;

        let escape_hotkey = launch.escape_hotkey.clone();
        let initial_audio_enabled = launch.config.audio_enabled;
        let mut host_input_caps = launch.host_input_caps;
        let initial_permissions = launch.config.permissions;
        let mut active_session: Option<ActiveWindowSession> = None;

        if cancel.is_cancelled() {
            return finalize_optional_session_within_deadline(
                &mut active_session,
                &session_slot,
                &rt_handle,
                &emitter,
                None,
                "parent_eof",
                exit_tracker.exit_deadline(),
            );
        }

        // 2. Prepare lazy softbuffer fallback surface (initialized now if software, or on
        //    demand later if `PresenterRenderOutcome::FallbackToCpu` triggers).
        let mut sb_context: Option<softbuffer::Context<Arc<Window>>> = None;
        let mut sb_surface: Option<softbuffer::Surface<Arc<Window>, Arc<Window>>> = None;
        let ensure_softbuffer = |sb_context: &mut Option<softbuffer::Context<Arc<Window>>>,
                                 sb_surface: &mut Option<
            softbuffer::Surface<Arc<Window>, Arc<Window>>,
        >,
                                 window: &Arc<Window>|
         -> anyhow::Result<()> {
            if sb_surface.is_some() {
                return Ok(());
            }
            let ctx = softbuffer::Context::new(window.clone())
                .map_err(|e| anyhow::anyhow!("surface_context_failed: {e}"))?;
            let surf = softbuffer::Surface::new(&ctx, window.clone())
                .map_err(|e| anyhow::anyhow!("surface_create_failed: {e}"))?;
            *sb_context = Some(ctx);
            *sb_surface = Some(surf);
            Ok(())
        };
        if !presenter.is_gpu()
            && let Err(e) = ensure_softbuffer(&mut sb_context, &mut sb_surface, &window)
        {
            emitter.emit(&ViewerStdoutEvent::error("surface_create_failed", e.to_string()));
            let _ = finalize_optional_session_within_deadline(
                &mut active_session,
                &session_slot,
                &rt_handle,
                &emitter,
                None,
                "surface_create_failed",
                exit_tracker.exit_deadline(),
            );
            return Err(e);
        }

        // 3. Attach platform IME adapter, opt-in OS hotkey grabber (default OFF),
        //    single deduplicated InputRouter, Sequoia floating HUD, and FilePicker.
        #[cfg(target_os = "windows")]
        let ime_adapter = PlatformImeAdapter::attach_hwnd(target_native_handle);
        #[cfg(target_os = "macos")]
        let ime_adapter = PlatformImeAdapter::attach_ns_view(target_native_handle as usize);
        #[cfg(target_os = "linux")]
        let mut ime_adapter = PlatformImeAdapter::attach_x11();

        let wake_proxy = proxy.clone();
        let mut hotkey_grab = HotkeyGrabController::new(
            escape_hotkey.clone(),
            target_native_handle,
            initial_permissions.contains(Permissions::INPUT),
            Some(Arc::new(move || {
                let _ = wake_proxy.send_event(());
            })),
        );
        let mut router = InputRouter::new(escape_hotkey.clone(), host_input_caps.mouse_rel);
        let file_picker = AsyncFilePicker::new();

        let init_phys = window.inner_size();
        let mut scale_factor = window.scale_factor();
        let mut hud = HudController::new(
            initial_permissions,
            host_input_caps,
            escape_hotkey.display_label.clone(),
            initial_audio_enabled,
            (init_phys.width.max(1), init_phys.height.max(1)),
            scale_factor,
            Instant::now(),
        );
        if matches!(window.theme(), Theme::Light) {
            hud.set_theme(HudThemeMode::Light);
        }

        // 4. P1-R3-1: Route initial session startup through the non-blocking asynchronous
        //    `PendingSessionAttempt::spawn_rebind` mechanism (identical to Retry!) so the
        //    native GUI enters its event loop IMMEDIATELY without calling `block_on()` —
        //    keeping repaint, Close, `Esc`, and parent EOF instantaneously responsive even
        //    if decoder probing/init or signaling stalls!
        let wake_initial = proxy.clone();
        let mut pending_retry: Option<PendingSessionAttempt> =
            Some(PendingSessionAttempt::spawn_rebind(
                launch,
                initial_gpu_ctx,
                session_slot.clone(),
                emitter.clone(),
                cancel.clone(),
                rt_handle.clone(),
                Some(Arc::new(move || {
                    let _ = wake_initial.send_event(());
                })),
            ));

        let mut dirty = true;
        let mut present_ms: Option<f64> = None;
        let mut zc_tracker = ZeroCopyIntervalTracker::default();
        let mut gpu_present_errors: u32 = 0;
        let mut sw_present_failures: u32 = 0;
        let mut host_wants_pointer_lock = false;
        // Initialize conservatively as unfocused (matching InputRouter::new) so early
        // CursorMsg::Clip cannot grab cursor before a genuine Focused(true) event!
        let mut window_focused = false;
        let mut last_cursor_norm: (f32, f32) = (0.5, 0.5);
        let mut last_cursor_phys: (f32, f32) = (0.0, 0.0);
        let mut shutdown_result: Option<anyhow::Result<()>> = None;
        let mut fatal_present_error: Option<String> = None;

        let finalize_shutdown =
            |shutdown_result: &mut Option<anyhow::Result<()>>,
             active_session: &mut Option<ActiveWindowSession>,
             present_ms: Option<f64>,
             fallback_detail: &str| -> ControlFlow {
                if shutdown_result.is_none() {
                    let res = finalize_optional_session_within_deadline(
                        active_session,
                        &session_slot,
                        &rt_handle,
                        &emitter,
                        present_ms,
                        fallback_detail,
                        exit_tracker.exit_deadline(),
                    );
                    *shutdown_result = Some(res);
                }
                if shutdown_result.as_ref().is_some_and(Result::is_ok) {
                    ControlFlow::ExitWithCode(0)
                } else {
                    ControlFlow::ExitWithCode(1)
                }
            };

        let exit_code = event_loop.run_return(|event, _, control_flow| {
            let now = Instant::now();
            if hud.tick(now) {
                dirty = true;
            }

            // P1-6: Poll any in-flight asynchronous Retry / compat-fallback attempt without
            // EVER blocking the native event loop!
            if let Some(attempt_outcome) = pending_retry.as_mut().and_then(PendingSessionAttempt::try_poll) {
                pending_retry = None;
                match attempt_outcome {
                    AsyncSessionAttemptResult::Started(sess) => {
                        // P1-4: Query authoritative live native focus state right as the
                        // replacement session is installed!
                        window_focused = window.is_focused();
                        // P1-7: Reset presenter generation fence, framebuffer, tiles, and cursor!
                        presenter.reset_for_new_session();
                        zc_tracker = ZeroCopyIntervalTracker::default();
                        gpu_present_errors = 0;
                        host_wants_pointer_lock = false;
                        let perms = sess.handle.initial_permissions();
                        let new_caps = sess.handle.host_input_caps();
                        restore_focus_and_hud_capture_for_replacement_session(
                            window_focused,
                            last_cursor_phys,
                            perms,
                            new_caps,
                            &mut host_input_caps,
                            &mut hotkey_grab,
                            &mut router,
                            &mut hud,
                            |focused| {
                                if focused {
                                    sess.handle.notify_focus_gained();
                                } else {
                                    sess.handle.notify_focus_lost();
                                }
                            },
                            now,
                        );
                        active_session = Some(sess);
                        dirty = true;
                    }
                    AsyncSessionAttemptResult::ParentCancelled => {
                        hotkey_grab.set_enabled(false);
                        *control_flow = finalize_shutdown(
                            &mut shutdown_result,
                            &mut active_session,
                            present_ms,
                            "parent_eof",
                        );
                        return;
                    }
                    AsyncSessionAttemptResult::AttemptCancelled => {}
                    AsyncSessionAttemptResult::Failed {
                        code,
                        message,
                        attempted_launch,
                    } => {
                        let mut scheduled_compat = false;
                        if !compat_h264_fallback_used
                            && is_codec_setup_compat_error(&code, &message)
                        {
                            let base_launch = attempted_launch
                                .map(|b| *b)
                                .unwrap_or_else(|| launch_template.clone());
                            if let Some(compat_launch) =
                                prepare_h264_compat_launch_for_presenter(base_launch, &presenter)
                            {
                                compat_h264_fallback_used = true;
                                hud.show_fatal_error(code.clone(), message.clone(), now);
                                hud.set_fatal_error_retrying(true);
                                let wake_p = proxy.clone();
                                pending_retry = Some(PendingSessionAttempt::spawn_prebound(
                                    compat_launch,
                                    session_slot.clone(),
                                    emitter.clone(),
                                    cancel.clone(),
                                    rt_handle.clone(),
                                    Some(Arc::new(move || {
                                        let _ = wake_p.send_event(());
                                    })),
                                ));
                                scheduled_compat = true;
                            }
                        }
                        if !scheduled_compat {
                            hud.show_fatal_error(code, message, Instant::now());
                        }
                        dirty = true;
                    }
                }
            }
            if let Some(ref sess) = active_session {
                if hud.update_file_transfer(sess.file_transfers.snapshot_banner(now), now) {
                    dirty = true;
                }
                if let Some(pick_res) = file_picker.try_poll() {
                    match pick_res {
                        Ok(paths) => {
                            if let Some(first) = paths.into_iter().next() {
                                if let Err(err) = sess.file_transfers.start_upload(
                                    &first,
                                    sess.session_cancel.clone(),
                                    &rt_handle,
                                ) {
                                    hud.show_hint(err, now);
                                } else {
                                    hud.update_file_transfer(
                                        sess.file_transfers.snapshot_banner(now),
                                        now,
                                    );
                                }
                                dirty = true;
                            }
                        }
                        Err(err) => {
                            hud.show_hint(err, now);
                            dirty = true;
                        }
                    }
                }
            }

            // Independent 16 ms HUD animation scheduler: tight 16 ms ticks ONLY while animating!
            let base_wake = now + Duration::from_millis(8);
            let next_wake = match hud.next_wakeup_deadline(now) {
                Some(dl) => dl.min(base_wake),
                None => base_wake,
            };
            *control_flow = ControlFlow::WaitUntil(next_wake);

            // Drain async platform IME & OS hotkey grab events when a session is active.
            if let Some(ref sess) = active_session {
                for ime_ev in ime_adapter.drain_events() {
                    let actions = router.on_ime_event(ime_ev, now);
                    let active_mon = hud.state().active_monitor;
                    dispatch_router_actions(
                        actions,
                        &sess.handle,
                        &sess.direct_input,
                        &mut router,
                        &mut hotkey_grab,
                        &mut hud,
                        &mut dirty,
                        last_cursor_norm,
                        active_mon,
                        |full_escape| {
                            if full_escape {
                                host_wants_pointer_lock = false;
                                if window.fullscreen().is_some() {
                                    window.set_fullscreen(None);
                                }
                            }
                            let _ = window.set_cursor_grab(false);
                            window.set_cursor_visible(true);
                        },
                    );
                }
                for hook_ev in hotkey_grab.drain_events() {
                    let active_mon = hud.state().active_monitor;
                    match hook_ev {
                        HotkeyGrabEvent::InterceptedKey { hid_code, down, .. } => {
                            let actions =
                                router.on_key(InputSource::OsHotkeyHook, hid_code, down, now);
                            dispatch_router_actions(
                                actions,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |full_escape| {
                                    if full_escape {
                                        host_wants_pointer_lock = false;
                                        if window.fullscreen().is_some() {
                                            window.set_fullscreen(None);
                                        }
                                    }
                                    let _ = window.set_cursor_grab(false);
                                    window.set_cursor_visible(true);
                                },
                            );
                        }
                        HotkeyGrabEvent::EscapeHotkeyTriggered => {
                            let actions = router.on_escape_triggered();
                            dispatch_router_actions(
                                actions,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |full_escape| {
                                    if full_escape {
                                        host_wants_pointer_lock = false;
                                        if window.fullscreen().is_some() {
                                            window.set_fullscreen(None);
                                        }
                                    }
                                    let _ = window.set_cursor_grab(false);
                                    window.set_cursor_visible(true);
                                },
                            );
                        }
                        HotkeyGrabEvent::PermissionRequired(hint) => {
                            hud.update_hotkey_grab(false);
                            hud.show_hint(hint, now);
                            dirty = true;
                        }
                    }
                }
            } else {
                let _ = ime_adapter.drain_events();
                let _ = hotkey_grab.drain_events();
            }

            // R3-P1-13: ALWAYS drain lifecycle events BEFORE checking `cancel.is_cancelled()`!
            let mut gpu_fallback_requested = false;
            let mut pointer_clip_request: Option<bool> = None;
            let drain_outcome = if let Some(ref mut sess) = active_session {
                drain_viewer_events_bounded(
                    &mut sess.event_rx,
                    &mut presenter,
                    &mut hud,
                    &mut hotkey_grab,
                    &mut router,
                    &mut host_input_caps,
                    &sess.handle,
                    &mut dirty,
                    &mut present_ms,
                    &mut zc_tracker,
                    &mut sess.connected_init_sent,
                    &mut gpu_present_errors,
                    &mut gpu_fallback_requested,
                    &mut pointer_clip_request,
                    &emitter,
                    &sess.clipboard_sync,
                )
            } else {
                EventDrainOutcome::Continue
            };
            if cancel.is_cancelled() || matches!(drain_outcome, EventDrainOutcome::Terminate) {
                if let Some(pending) = pending_retry.take() {
                    pending.cancel_now();
                }
                hotkey_grab.set_enabled(false);
                *control_flow = finalize_shutdown(
                    &mut shutdown_result,
                    &mut active_session,
                    present_ms,
                    if cancel.is_cancelled() {
                        "parent_eof"
                    } else {
                        "exited"
                    },
                );
                return;
            }
            if let EventDrainOutcome::FatalError { code, message } = drain_outcome {
                let was_connected = active_session
                    .as_ref()
                    .is_some_and(|s| s.connected_init_sent);
                hotkey_grab.set_enabled(false);
                host_wants_pointer_lock = false;
                if window.fullscreen().is_some() {
                    window.set_fullscreen(None);
                }
                let _ = window.set_cursor_grab(false);
                window.set_cursor_visible(true);
                let _ = router.on_disconnect();
                let failed_launch = active_session.take().map(|failed| {
                    let launch = (*failed.launch).clone();
                    teardown_failed_session_for_error_card(failed, &session_slot, &rt_handle);
                    launch
                });
                let mut scheduled_compat = false;
                if !was_connected
                    && !compat_h264_fallback_used
                    && pending_retry.is_none()
                    && is_codec_setup_compat_error(&code, &message)
                {
                    let base_launch = failed_launch.unwrap_or_else(|| launch_template.clone());
                    if let Some(compat_launch) =
                        prepare_h264_compat_launch_for_presenter(base_launch, &presenter)
                    {
                        compat_h264_fallback_used = true;
                        hud.show_fatal_error(code.clone(), message.clone(), now);
                        hud.set_fatal_error_retrying(true);
                        let wake_p = proxy.clone();
                        pending_retry = Some(PendingSessionAttempt::spawn_prebound(
                            compat_launch,
                            session_slot.clone(),
                            emitter.clone(),
                            cancel.clone(),
                            rt_handle.clone(),
                            Some(Arc::new(move || {
                                let _ = wake_p.send_event(());
                            })),
                        ));
                        scheduled_compat = true;
                    }
                }
                if !scheduled_compat {
                    hud.show_fatal_error(code, message, now);
                }
                dirty = true;
            }
            if gpu_fallback_requested {
                if let Err(err) = ensure_softbuffer(&mut sb_context, &mut sb_surface, &window) {
                    if let Some(pending) = pending_retry.take() {
                        pending.cancel_now();
                    }
                    let msg = format!("CPU fallback surface creation failed: {err}");
                    emitter.emit(&ViewerStdoutEvent::error("surface_create_failed", &msg));
                    fatal_present_error = Some(msg);
                    hotkey_grab.set_enabled(false);
                    cancel.cancel();
                    let _ = finalize_shutdown(
                        &mut shutdown_result,
                        &mut active_session,
                        present_ms,
                        "surface_create_failed",
                    );
                    *control_flow = ControlFlow::ExitWithCode(1);
                    return;
                }
                presenter.switch_to_software();
                launch_template.set_gpu_context_only(presenter.gpu_decode_context());
                gpu_present_errors = 0;
                if let Some(ref sess) = active_session {
                    sess.handle.rebind_gpu_context(GpuDecodeContext::None);
                    sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                }
                dirty = true;
            }
            if let Some(confined) = pointer_clip_request
                && active_session.is_some()
            {
                host_wants_pointer_lock = confined;
                if confined
                    && host_input_caps.mouse_rel
                    && window_focused
                    && !router.is_hud_capturing()
                    && router.set_pointer_locked(true)
                {
                    if window.set_cursor_grab(true).is_ok() {
                        window.set_cursor_visible(false);
                    } else {
                        router.set_pointer_locked(false);
                    }
                } else {
                    let _ = window.set_cursor_grab(false);
                    window.set_cursor_visible(true);
                    router.set_pointer_locked(false);
                }
            }

            let mut retry_requested = false;
            let mut close_from_error = false;
            let mut close_from_startup = false;

            match event {
                Event::WindowEvent {
                    event: WindowEvent::CloseRequested,
                    ..
                } => {
                    if let Some(pending) = pending_retry.take() {
                        pending.cancel_now();
                    }
                    hotkey_grab.set_enabled(false);
                    let active_mon = hud.state().active_monitor;
                    let rel = router.on_disconnect();
                    if let Some(ref sess) = active_session {
                        dispatch_router_actions(
                            rel,
                            &sess.handle,
                            &sess.direct_input,
                            &mut router,
                            &mut hotkey_grab,
                            &mut hud,
                            &mut dirty,
                            last_cursor_norm,
                            active_mon,
                            |_| {},
                        );
                        sess.handle.notify_focus_lost();
                    }
                    *control_flow = finalize_shutdown(
                        &mut shutdown_result,
                        &mut active_session,
                        present_ms,
                        if hud.has_fatal_error() {
                            "user_closed_error"
                        } else {
                            "exited"
                        },
                    );
                }
                Event::WindowEvent {
                    event: WindowEvent::Destroyed,
                    ..
                } => {
                    if let Some(pending) = pending_retry.take() {
                        pending.cancel_now();
                    }
                    hotkey_grab.set_enabled(false);
                    let _ = router.on_disconnect();
                    if let Some(ref sess) = active_session {
                        sess.handle.notify_focus_lost();
                    }
                    *control_flow = finalize_shutdown(
                        &mut shutdown_result,
                        &mut active_session,
                        present_ms,
                        "window_destroyed",
                    );
                }
                Event::WindowEvent {
                    event: WindowEvent::Focused(focused),
                    ..
                } => {
                    window_focused = focused;
                    hotkey_grab.set_focused(focused);
                    if let Some(ref sess) = active_session {
                        if focused {
                            router.on_focus_gained();
                            sess.handle.notify_focus_gained();
                            if host_wants_pointer_lock
                                && host_input_caps.mouse_rel
                                && !router.is_hud_capturing()
                                && !router.is_pointer_locked()
                                && router.set_pointer_locked(true)
                            {
                                if window.set_cursor_grab(true).is_ok() {
                                    window.set_cursor_visible(false);
                                } else {
                                    router.set_pointer_locked(false);
                                }
                            }
                        } else {
                            host_wants_pointer_lock = false;
                            let active_mon = hud.state().active_monitor;
                            let rel = router.on_blur();
                            let _ = window.set_cursor_grab(false);
                            window.set_cursor_visible(true);
                            dispatch_router_actions(
                                rel,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |_| {},
                            );
                            sess.handle.notify_focus_lost();
                        }
                    }
                }
                Event::WindowEvent {
                    event: WindowEvent::ModifiersChanged(m),
                    ..
                } => {
                    router.sync_os_modifiers(tao_mods_to_mask(m));
                }
                Event::WindowEvent {
                    event: WindowEvent::ReceivedImeText(text),
                    ..
                } => {
                    if let Some(ref sess) = active_session {
                        let actions = router.on_ime_event(
                            ImeEvent::Commit {
                                text,
                                source: ImeCommitSource::WindowImeText,
                            },
                            now,
                        );
                        let active_mon = hud.state().active_monitor;
                        dispatch_router_actions(
                            actions,
                            &sess.handle,
                            &sess.direct_input,
                            &mut router,
                            &mut hotkey_grab,
                            &mut hud,
                            &mut dirty,
                            last_cursor_norm,
                            active_mon,
                            |_| {},
                        );
                    }
                }
                Event::WindowEvent {
                    event:
                        WindowEvent::KeyboardInput {
                            event: key_ev,
                            is_synthetic: false,
                            ..
                        },
                    ..
                } => {
                    if let Some(hid) = tao_keycode_to_hid(key_ev.physical_key) {
                        let down = key_ev.state == ElementState::Pressed;
                        if hud.has_fatal_error() {
                            match hud.on_keyboard_nav(hid, down, false, now) {
                                Some(HudAction::RetrySession) => retry_requested = true,
                                Some(HudAction::Disconnect) => close_from_error = true,
                                _ => {}
                            }
                        } else if let Some(ref sess) = active_session {
                            let active_mon = hud.state().active_monitor;

                            // Check if live platform IME reports active marked text (macOS TSM).
                            if ime_adapter.is_composing() && !router.is_ime_composing() {
                                let _ = router.on_ime_event(ImeEvent::StartComposition, now);
                            } else if !ime_adapter.is_composing() && router.is_ime_composing() {
                                let _ = router.on_ime_event(ImeEvent::EndComposition, now);
                            }

                            // Always let InputRouter evaluate un-interceptable escape & HUD shortcut FIRST!
                            let actions = router.on_key(InputSource::NativeWindow, hid, down, now);
                            let handled_global = actions.iter().any(|a| {
                                matches!(
                                    a,
                                    InputRouterAction::EscapeTriggered
                                        | InputRouterAction::ToggleHudFocus
                                )
                            });
                            dispatch_router_actions(
                                actions,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |full_escape| {
                                    if full_escape {
                                        host_wants_pointer_lock = false;
                                        if window.fullscreen().is_some() {
                                            window.set_fullscreen(None);
                                        }
                                    }
                                    let _ = window.set_cursor_grab(false);
                                    window.set_cursor_visible(true);
                                },
                            );

                            // While HUD holds keyboard focus, route navigation keys to HUD!
                            if !handled_global && hud.is_capturing_keyboard() {
                                let shift = (router.modifier_mask() & MOD_SHIFT) != 0;
                                if let Some(hud_act) = hud.on_keyboard_nav(hid, down, shift, now) {
                                    apply_hud_action(
                                        hud_act,
                                        &sess.handle,
                                        &mut hotkey_grab,
                                        &sess.file_transfers,
                                        &file_picker,
                                        (window.inner_size().width, window.inner_size().height),
                                        |mode| {
                                            presenter.set_scaling_mode(mode);
                                        },
                                        |hint| hud.show_hint(hint, now),
                                        &sess.session_cancel,
                                        &rt_handle,
                                    );
                                    hud.update_hotkey_grab(hotkey_grab.is_enabled());
                                }
                                let ptr_cap = hud.is_capturing_pointer(
                                    last_cursor_phys.0,
                                    last_cursor_phys.1,
                                );
                                sync_hud_capture_and_release(
                                    ptr_cap,
                                    hud.is_capturing_keyboard(),
                                    &mut router,
                                    &mut hotkey_grab,
                                    &sess.handle,
                                    &sess.direct_input,
                                    &mut hud,
                                    &mut dirty,
                                    last_cursor_norm,
                                    active_mon,
                                    || {
                                        let _ = window.set_cursor_grab(false);
                                        window.set_cursor_visible(true);
                                    },
                                );
                                dirty = true;
                            }
                        } else if is_initial_startup_cancel_key(hid, down) {
                            close_from_startup = true;
                        }
                    }
                }
                Event::WindowEvent {
                    event: WindowEvent::CursorMoved { position, .. },
                    ..
                } => {
                    let px = position.x as f32;
                    let py = position.y as f32;
                    last_cursor_phys = (px, py);

                    let (hud_captured, maybe_act) = hud.on_pointer_move(px, py, now);
                    if hud.has_fatal_error() {
                        dirty = true;
                    } else if let Some(ref sess) = active_session {
                        if let Some(act) = maybe_act {
                            apply_hud_action(
                                act,
                                &sess.handle,
                                &mut hotkey_grab,
                                &sess.file_transfers,
                                &file_picker,
                                (window.inner_size().width, window.inner_size().height),
                                |mode| presenter.set_scaling_mode(mode),
                                |hint| hud.show_hint(hint, now),
                                &sess.session_cancel,
                                &rt_handle,
                            );
                            dirty = true;
                        }
                        let active_mon = hud.state().active_monitor;
                        sync_hud_capture_and_release(
                            hud_captured,
                            hud.is_capturing_keyboard(),
                            &mut router,
                            &mut hotkey_grab,
                            &sess.handle,
                            &sess.direct_input,
                            &mut hud,
                            &mut dirty,
                            last_cursor_norm,
                            active_mon,
                            || {
                                let _ = window.set_cursor_grab(false);
                                window.set_cursor_visible(true);
                            },
                        );
                        if !router.is_hud_capturing()
                            && host_wants_pointer_lock
                            && window_focused
                            && host_input_caps.mouse_rel
                            && !router.is_pointer_locked()
                            && router.set_pointer_locked(true)
                        {
                            if window.set_cursor_grab(true).is_ok() {
                                window.set_cursor_visible(false);
                            } else {
                                router.set_pointer_locked(false);
                            }
                        }
                        if hud.is_visible() || hud.is_animating() {
                            dirty = true;
                        }

                        if !hud_captured {
                            let size = window.inner_size();
                            let (fw, fh) = presenter.dimensions();
                            let map = ViewportMapping::compute(size.width, size.height, fw, fh);
                            if let Some((nx, ny)) = map.window_to_remote_norm(px, py) {
                                last_cursor_norm = (nx, ny);
                                if let Some(act) = router.on_mouse_move(nx, ny, active_mon) {
                                    dispatch_router_actions(
                                        vec![act],
                                        &sess.handle,
                                        &sess.direct_input,
                                        &mut router,
                                        &mut hotkey_grab,
                                        &mut hud,
                                        &mut dirty,
                                        last_cursor_norm,
                                        active_mon,
                                        |_| {},
                                    );
                                }
                            }
                        }
                    }
                }
                Event::DeviceEvent {
                    event: DeviceEvent::MouseMotion { delta: (dx, dy), .. },
                    ..
                } => {
                    if let Some(ref sess) = active_session
                        && let Some(act) = router.on_relative_mouse_motion(dx, dy)
                    {
                        let active_mon = hud.state().active_monitor;
                        dispatch_router_actions(
                            vec![act],
                            &sess.handle,
                            &sess.direct_input,
                            &mut router,
                            &mut hotkey_grab,
                            &mut hud,
                            &mut dirty,
                            last_cursor_norm,
                            active_mon,
                            |_| {},
                        );
                    }
                }
                Event::WindowEvent {
                    event: WindowEvent::MouseInput { state, button, .. },
                    ..
                } => {
                    let down = state == ElementState::Pressed;
                    if button == TaoMouseButton::Left {
                        let (consumed, maybe_act) = hud.on_pointer_button(
                            down,
                            last_cursor_phys.0,
                            last_cursor_phys.1,
                            now,
                        );
                        if hud.has_fatal_error() {
                            match maybe_act {
                                Some(HudAction::RetrySession) => retry_requested = true,
                                Some(HudAction::Disconnect) => close_from_error = true,
                                _ => {}
                            }
                            dirty = true;
                        } else if let Some(ref sess) = active_session {
                            if let Some(act) = maybe_act {
                                apply_hud_action(
                                    act,
                                    &sess.handle,
                                    &mut hotkey_grab,
                                    &sess.file_transfers,
                                    &file_picker,
                                    (window.inner_size().width, window.inner_size().height),
                                    |mode| {
                                        presenter.set_scaling_mode(mode);
                                    },
                                    |hint| hud.show_hint(hint, now),
                                    &sess.session_cancel,
                                    &rt_handle,
                                );
                                hud.update_hotkey_grab(hotkey_grab.is_enabled());
                            }
                            if consumed {
                                let ptr_cap = hud.is_capturing_pointer(
                                    last_cursor_phys.0,
                                    last_cursor_phys.1,
                                );
                                let active_mon = hud.state().active_monitor;
                                sync_hud_capture_and_release(
                                    ptr_cap,
                                    hud.is_capturing_keyboard(),
                                    &mut router,
                                    &mut hotkey_grab,
                                    &sess.handle,
                                    &sess.direct_input,
                                    &mut hud,
                                    &mut dirty,
                                    last_cursor_norm,
                                    active_mon,
                                    || {
                                        let _ = window.set_cursor_grab(false);
                                        window.set_cursor_visible(true);
                                    },
                                );
                                dirty = true;
                                return;
                            }
                        } else if matches!(maybe_act, Some(HudAction::Disconnect)) {
                            close_from_startup = true;
                            dirty = true;
                        }
                    } else if hud.is_capturing_pointer(last_cursor_phys.0, last_cursor_phys.1) {
                        return;
                    }

                    if !hud.has_fatal_error()
                        && let Some(ref sess) = active_session
                        && let Some(btn) = map_tao_mouse_button(button)
                    {
                        let active_mon = hud.state().active_monitor;
                        if let Some(act) = router.on_mouse_button(
                            btn,
                            down,
                            last_cursor_norm.0,
                            last_cursor_norm.1,
                            active_mon,
                        ) {
                            dispatch_router_actions(
                                vec![act],
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |_| {},
                            );
                        }
                    }
                }
                Event::WindowEvent {
                    event: WindowEvent::MouseWheel { delta, .. },
                    ..
                } => {
                    // Suspend remote wheel forwarding whenever HUD owns the pointer!
                    if hud.is_capturing_pointer(last_cursor_phys.0, last_cursor_phys.1) {
                        return;
                    }
                    let converted = match delta {
                        MouseScrollDelta::LineDelta(x, y) => tao_line_delta_to_wire(x, y),
                        MouseScrollDelta::PixelDelta(pos) => {
                            tao_pixel_delta_to_wire(pos.x, pos.y, scale_factor)
                        }
                        _ => None,
                    };
                    if let Some(ref sess) = active_session
                        && let Some((dx, dy, mode)) = converted
                        && let Some(act) = router.on_mouse_wheel(dx, dy, mode)
                    {
                        let active_mon = hud.state().active_monitor;
                        dispatch_router_actions(
                            vec![act],
                            &sess.handle,
                            &sess.direct_input,
                            &mut router,
                            &mut hotkey_grab,
                            &mut hud,
                            &mut dirty,
                            last_cursor_norm,
                            active_mon,
                            |_| {},
                        );
                    }
                }
                Event::WindowEvent {
                    event: WindowEvent::DroppedFile(path),
                    ..
                } => {
                    if let Some(ref sess) = active_session {
                        if hud.state().permissions.contains(Permissions::FILES) {
                            if let Err(err) = sess.file_transfers.start_upload(
                                &path,
                                sess.session_cancel.clone(),
                                &rt_handle,
                            ) {
                                hud.show_hint(format!("Cannot send file: {err}"), now);
                            } else {
                                hud.update_file_transfer(
                                    sess.file_transfers.snapshot_banner(now),
                                    now,
                                );
                            }
                            dirty = true;
                        } else {
                            hud.show_hint(
                                "File transfer is disabled for this session".into(),
                                now,
                            );
                            dirty = true;
                        }
                    }
                }
                Event::WindowEvent {
                    event: WindowEvent::ThemeChanged(theme),
                    ..
                } => {
                    hud.set_theme(match theme {
                        Theme::Light => HudThemeMode::Light,
                        _ => HudThemeMode::Dark,
                    });
                    dirty = true;
                }
                Event::WindowEvent {
                    event:
                        WindowEvent::ScaleFactorChanged {
                            scale_factor: new_scale,
                            new_inner_size,
                        },
                    ..
                } => {
                    scale_factor = new_scale;
                    presenter.resize(new_inner_size.width, new_inner_size.height, scale_factor);
                    hud.resize(
                        (new_inner_size.width.max(1), new_inner_size.height.max(1)),
                        scale_factor,
                    );
                    dirty = true;
                }
                Event::WindowEvent {
                    event: WindowEvent::Resized(size),
                    ..
                } => {
                    presenter.resize(size.width, size.height, scale_factor);
                    hud.resize((size.width.max(1), size.height.max(1)), scale_factor);
                    dirty = true;
                    if let Some(ref sess) = active_session {
                        match hud.state().scaling_mode {
                            ScalingMode::MatchDisplay => {
                                sess.handle.enqueue_control(ControlOutMsg::DisplayMatch {
                                    enable: true,
                                    width: Some(size.width),
                                    height: Some(size.height),
                                });
                            }
                            ScalingMode::Fit => {
                                sess.handle.enqueue_control(ControlOutMsg::Resolution {
                                    mode: ResolutionMode::Fit,
                                    width: Some(size.width),
                                    height: Some(size.height),
                                });
                            }
                            ScalingMode::OneToOne => {}
                        }
                    }
                }
                Event::RedrawRequested(_) | Event::MainEventsCleared if dirty => {
                    let size = window.inner_size();
                    let hud_packet = hud.build_render_packet();
                    let (hud_ox, hud_oy) = hud.surface_origin();
                    let mut fallback_needed = false;

                    match &mut presenter {
                        ActivePresenter::Gpu(gpu) => match gpu.render(Some(&hud_packet)) {
                            PresenterRenderOutcome::Presented { present_ms: ms } => {
                                ewma_present_ms(
                                    &mut present_ms,
                                    Duration::from_secs_f64((ms / 1000.0).max(0.0)),
                                );
                            }
                            PresenterRenderOutcome::DeviceLost { new_ctx } => {
                                warn!(
                                    "GPU presenter reported DeviceLost; rebinding decoder context & requesting keyframe"
                                );
                                launch_template.set_gpu_context_only(new_ctx.clone());
                                if let Some(ref sess) = active_session {
                                    sess.handle.rebind_gpu_context(new_ctx);
                                    sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                                }
                            }
                            PresenterRenderOutcome::FallbackToCpu(reason) => {
                                warn!(
                                    %reason,
                                    "GPU presenter requested CPU fallback; switching cleanly to software presenter"
                                );
                                fallback_needed = true;
                            }
                        },
                        ActivePresenter::Software(sw) => {
                            let t0 = Instant::now();
                            if let (Some(w), Some(h)) =
                                (NonZeroU32::new(size.width), NonZeroU32::new(size.height))
                                && let Some(ref mut surf) = sb_surface
                            {
                                let present_res = surf
                                    .resize(w, h)
                                    .map_err(|e| format!("resize: {e}"))
                                    .and_then(|()| {
                                        surf.buffer_mut().map_err(|e| format!("buffer: {e}"))
                                    })
                                    .and_then(|mut buf| {
                                        sw.blit_scaled_xrgb(&mut buf, size.width, size.height);
                                        composite_hud_over_xrgb(
                                            &mut buf,
                                            size.width,
                                            size.height,
                                            &hud_packet,
                                            hud_ox,
                                            hud_oy,
                                        );
                                        buf.present().map_err(|e| format!("present: {e}"))
                                    });
                                match present_res {
                                    Ok(()) => {
                                        sw_present_failures = 0;
                                        ewma_present_ms(&mut present_ms, t0.elapsed());
                                    }
                                    Err(err) => {
                                        sw_present_failures =
                                            sw_present_failures.saturating_add(1);
                                        warn!(
                                            %err,
                                            consecutive = sw_present_failures,
                                            "softbuffer software presentation failed"
                                        );
                                        if sw_present_failures >= 5 {
                                            let msg = format!(
                                                "software presentation failed persistently: {err}"
                                            );
                                            emitter.emit(&ViewerStdoutEvent::error(
                                                "software_present_failed",
                                                &msg,
                                            ));
                                            fatal_present_error = Some(msg);
                                            hotkey_grab.set_enabled(false);
                                            cancel.cancel();
                                            let _ = finalize_shutdown(
                                                &mut shutdown_result,
                                                &mut active_session,
                                                present_ms,
                                                "software_present_failed",
                                            );
                                            *control_flow = ControlFlow::ExitWithCode(1);
                                        }
                                        // Retain dirty = true on transient error to retry next tick!
                                        return;
                                    }
                                }
                            }
                        }
                    }

                    if fallback_needed {
                        if let Err(err) =
                            ensure_softbuffer(&mut sb_context, &mut sb_surface, &window)
                        {
                            if let Some(pending) = pending_retry.take() {
                                pending.cancel_now();
                            }
                            let msg = format!("CPU fallback surface creation failed: {err}");
                            emitter.emit(&ViewerStdoutEvent::error("surface_create_failed", &msg));
                            fatal_present_error = Some(msg);
                            hotkey_grab.set_enabled(false);
                            cancel.cancel();
                            let _ = finalize_shutdown(
                                &mut shutdown_result,
                                &mut active_session,
                                present_ms,
                                "surface_create_failed",
                            );
                            *control_flow = ControlFlow::ExitWithCode(1);
                            return;
                        }
                        presenter.switch_to_software();
                        launch_template.set_gpu_context_only(presenter.gpu_decode_context());
                        if let Some(ref sess) = active_session {
                            sess.handle.rebind_gpu_context(GpuDecodeContext::None);
                            sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                        }
                        dirty = true;
                    } else {
                        dirty = false;
                    }
                }
                Event::LoopDestroyed => {
                    if let Some(pending) = pending_retry.take() {
                        pending.cancel_now();
                    }
                    hotkey_grab.set_enabled(false);
                    ime_adapter.set_ime_enabled(false);
                    let _ = finalize_shutdown(
                        &mut shutdown_result,
                        &mut active_session,
                        present_ms,
                        if hud.has_fatal_error() {
                            "user_closed_error"
                        } else {
                            "exited"
                        },
                    );
                }
                _ => {}
            }

            if close_from_error || close_from_startup {
                if let Some(pending) = pending_retry.take() {
                    pending.cancel_now();
                }
                hotkey_grab.set_enabled(false);
                *control_flow = finalize_shutdown(
                    &mut shutdown_result,
                    &mut active_session,
                    present_ms,
                    if close_from_error {
                        "user_closed_error"
                    } else {
                        "user_cancelled_startup"
                    },
                );
                return;
            }
            // P1-6, P1-8 & P1-R2-2: Capture lightweight live `gpu_ctx` on the UI thread and
            // run decoder capability probing (`bind_gpu_context`) + session startup off-thread!
            if retry_requested && pending_retry.is_none() && active_session.is_none() {
                compat_h264_fallback_used = false;
                hud.set_fatal_error_retrying(true);
                dirty = true;
                let gpu_ctx = presenter.gpu_decode_context();
                let wake_p = proxy.clone();
                pending_retry = Some(PendingSessionAttempt::spawn_rebind(
                    launch_template.clone(),
                    gpu_ctx,
                    session_slot.clone(),
                    emitter.clone(),
                    cancel.clone(),
                    rt_handle.clone(),
                    Some(Arc::new(move || {
                        let _ = wake_p.send_event(());
                    })),
                ));
            }
        });

        if let Some(pending) = pending_retry.take() {
            pending.cancel_now();
        }
        hotkey_grab.set_enabled(false);
        ime_adapter.set_ime_enabled(false);

        if shutdown_result.is_none() {
            let _ = router.on_disconnect();
            if let Some(ref sess) = active_session {
                sess.handle.notify_focus_lost();
            }
            let _ = finalize_shutdown(
                &mut shutdown_result,
                &mut active_session,
                present_ms,
                if exit_code != 0 {
                    "display_disconnected"
                } else if hud.has_fatal_error() {
                    "user_closed_error"
                } else {
                    "exited"
                },
            );
        }
        let res = shutdown_result.unwrap_or(Ok(()));
        if let Some(err) = fatal_present_error {
            Err(anyhow::anyhow!("{err}"))
        } else if exit_code != 0 && res.is_ok() {
            Err(anyhow::anyhow!(
                "native window event loop exited with status {exit_code}"
            ))
        } else {
            res
        }
    }
}

#[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
mod x11_backend {
    use super::*;
    use x11rb::connection::Connection;
    use x11rb::protocol::Event as XEvent;
    use x11rb::protocol::xproto::{
        AtomEnum, ClientMessageEvent, ConnectionExt as XprotoExt, CreateGCAux, CreateWindowAux,
        EventMask, GrabStatus, ImageFormat, KeyButMask, Mapping, PropMode, WindowClass,
    };
    use x11rb::wrapper::ConnectionExt as WrapperExt;

    /// Outcome of inspecting one `conn.poll_for_event()` call (R5-P1-04).
    #[derive(Debug, Clone)]
    pub(super) enum X11PollOutcome {
        Empty,
        Event(Box<XEvent>),
        WindowDestroyed,
        ConnectionLost(String),
    }

    /// Distinguish `poll_for_event()` connection errors (`Err(_)`) from an empty queue
    /// (`Ok(None)`), and recognize `DestroyNotify` targeting our window `win_id` (R5-P1-04).
    pub(super) fn classify_x11_poll<E: std::fmt::Display>(
        poll_res: std::result::Result<Option<XEvent>, E>,
        win_id: u32,
    ) -> X11PollOutcome {
        match poll_res {
            Ok(None) => X11PollOutcome::Empty,
            Ok(Some(XEvent::DestroyNotify(d))) if d.window == win_id => {
                X11PollOutcome::WindowDestroyed
            }
            Ok(Some(ev)) => X11PollOutcome::Event(Box::new(ev)),
            Err(err) => X11PollOutcome::ConnectionLost(err.to_string()),
        }
    }

    /// Release any active X11 pointer grab cancelably and flush BEFORE clearing
    /// `x11_pointer_confined` so fatal-error, focus-loss, and clip-disable transitions
    /// can NEVER trap the local pointer inside the viewer window (`P1-5`).
    pub(super) fn release_x11_pointer_confinement_with<F>(
        x11_pointer_confined: &mut bool,
        x11_rel_anchor: &mut Option<(f32, f32)>,
        router: &mut InputRouter,
        ungrab_and_flush: F,
    ) -> X11LiveOpOutcome<()>
    where
        F: FnOnce() -> X11LiveOpOutcome<()>,
    {
        router.set_pointer_locked(false);
        *x11_rel_anchor = None;
        if !*x11_pointer_confined {
            return X11LiveOpOutcome::Ok(());
        }
        let outcome = ungrab_and_flush();
        if matches!(outcome, X11LiveOpOutcome::Ok(())) {
            *x11_pointer_confined = false;
        }
        outcome
    }

    /// Resolve authoritative live X11 window focus state from a `GetInputFocus` reply
    /// combined with tracked `FocusIn`/`FocusOut` state (`P1-4`).
    pub(super) fn resolve_x11_focus_state(
        reply_focus: u32,
        win_id: u32,
        tracked_focused: bool,
    ) -> bool {
        if reply_focus == win_id {
            true
        } else if reply_focus == 1 /* InputFocus::POINTER_ROOT */ {
            tracked_focused
        } else {
            false
        }
    }

    fn map_x11_button(detail: u8) -> Option<MouseButton> {
        match detail {
            1 => Some(MouseButton::Left),
            2 => Some(MouseButton::Middle),
            3 => Some(MouseButton::Right),
            8 => Some(MouseButton::Back),
            9 => Some(MouseButton::Forward),
            _ => None,
        }
    }

    fn x11_state_to_mods(state: KeyButMask) -> u8 {
        let mut mods = 0u8;
        if state.contains(KeyButMask::CONTROL) {
            mods |= MOD_CTRL;
        }
        if state.contains(KeyButMask::SHIFT) {
            mods |= MOD_SHIFT;
        }
        if state.contains(KeyButMask::MOD1) {
            mods |= MOD_ALT;
        }
        if state.contains(KeyButMask::MOD4) {
            mods |= MOD_META;
        }
        mods
    }

    /// Outcome of executing a potentially blocking X11 setup/teardown operation while
    /// strictly racing against parent-death `cancel` and/or a hard timeout (R6-P1-09).
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum CancelableOpOutcome<T> {
        Completed(T),
        Cancelled,
        TimedOut,
    }

    /// Execute a blocking X11 I/O closure on a dedicated helper thread while immediately
    /// waking if `cancel` fires (via `rt_handle` notifier) or `max_wait` expires so a
    /// stalled X11 display can NEVER violate the `<= 500 ms` parent-death SLA (R6-P1-09).
    pub(super) fn run_blocking_cancelable<T, F>(
        cancel: &CancellationToken,
        max_wait: Option<Duration>,
        rt_handle: &tokio::runtime::Handle,
        op: F,
    ) -> CancelableOpOutcome<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        if cancel.is_cancelled() {
            return CancelableOpOutcome::Cancelled;
        }
        let deadline = max_wait.map(|d| Instant::now() + d);
        let pair: Arc<(StdMutex<Option<T>>, Condvar)> =
            Arc::new((StdMutex::new(None), Condvar::new()));
        let done_flag = Arc::new(AtomicBool::new(false));

        let pair_cancel = pair.clone();
        let done_cancel = done_flag.clone();
        let c_watch = cancel.clone();
        let cancel_notifier = rt_handle.spawn(async move {
            c_watch.cancelled().await;
            if !done_cancel.load(Ordering::Acquire) {
                let _g = pair_cancel.0.lock().unwrap_or_else(|e| e.into_inner());
                pair_cancel.1.notify_all();
            }
        });

        let pair_worker = pair.clone();
        let _ = std::thread::Builder::new()
            .name("mh-viewer-x11-io".to_string())
            .spawn(move || {
                let res = op();
                let mut slot = pair_worker.0.lock().unwrap_or_else(|e| e.into_inner());
                *slot = Some(res);
                pair_worker.1.notify_all();
            });

        let mut slot = pair.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(val) = slot.take() {
                done_flag.store(true, Ordering::Release);
                cancel_notifier.abort();
                return CancelableOpOutcome::Completed(val);
            }
            if cancel.is_cancelled() {
                done_flag.store(true, Ordering::Release);
                cancel_notifier.abort();
                return CancelableOpOutcome::Cancelled;
            }
            let wait_for = match deadline {
                Some(dl) => match dl.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem.min(Duration::from_millis(10)),
                    _ => {
                        done_flag.store(true, Ordering::Release);
                        cancel_notifier.abort();
                        return CancelableOpOutcome::TimedOut;
                    }
                },
                None => Duration::from_millis(10),
            };
            let (next_slot, _) = pair
                .1
                .wait_timeout(slot, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            slot = next_slot;
        }
    }

    /// Persistent single-thread worker for live blocking X11 I/O (`put_image`, escape-hotkey
    /// ungrab, and `conn.flush`) so normal 60 FPS presentation pays ZERO per-frame thread or
    /// tokio task spawn overhead while parent-death `cancel` immediately breaks out of any
    /// stalled X11 socket write without hanging the window thread (R7-P1-02).
    pub(super) struct CancelableIoWorker {
        shared: Arc<StdMutex<CancelableIoShared>>,
        job_cvar: Arc<Condvar>,
        done_cvar: Arc<Condvar>,
        cancel: CancellationToken,
        cancel_watcher: tokio::task::JoinHandle<()>,
        next_job_id: u64,
    }

    struct CancelableIoShared {
        jobs: std::collections::VecDeque<Box<dyn FnOnce() + Send + 'static>>,
        completed_id: u64,
        stop: bool,
    }

    impl CancelableIoWorker {
        pub(super) fn new(
            name: &str,
            cancel: CancellationToken,
            rt_handle: &tokio::runtime::Handle,
        ) -> std::io::Result<Self> {
            let shared = Arc::new(StdMutex::new(CancelableIoShared {
                jobs: std::collections::VecDeque::new(),
                completed_id: 0,
                stop: false,
            }));
            let job_cvar = Arc::new(Condvar::new());
            let done_cvar = Arc::new(Condvar::new());

            let sh_bg = shared.clone();
            let job_bg = job_cvar.clone();
            std::thread::Builder::new()
                .name(name.to_string())
                .spawn(move || {
                    loop {
                        let job = {
                            let mut st = sh_bg.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if let Some(j) = st.jobs.pop_front() {
                                    break Some(j);
                                }
                                if st.stop {
                                    break None;
                                }
                                st = job_bg.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        let Some(job) = job else {
                            break;
                        };
                        job();
                    }
                })?;

            let sh_cancel = shared.clone();
            let done_cancel = done_cvar.clone();
            let c_watch = cancel.clone();
            let cancel_watcher = rt_handle.spawn(async move {
                c_watch.cancelled().await;
                let _g = sh_cancel.lock().unwrap_or_else(|e| e.into_inner());
                done_cancel.notify_all();
            });

            Ok(Self {
                shared,
                job_cvar,
                done_cvar,
                cancel,
                cancel_watcher,
                next_job_id: 0,
            })
        }

        pub(super) fn run_cancelable<T, F>(
            &mut self,
            max_wait: Option<Duration>,
            op: F,
        ) -> CancelableOpOutcome<T>
        where
            T: Send + 'static,
            F: FnOnce() -> T + Send + 'static,
        {
            if self.cancel.is_cancelled() {
                return CancelableOpOutcome::Cancelled;
            }
            let deadline = max_wait.map(|d| Instant::now() + d);
            let result_slot: Arc<StdMutex<Option<T>>> = Arc::new(StdMutex::new(None));
            let result_bg = result_slot.clone();
            let shared_bg = self.shared.clone();
            let done_bg = self.done_cvar.clone();
            self.next_job_id = self.next_job_id.wrapping_add(1);
            let job_id = self.next_job_id;

            let mut st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            st.jobs.push_back(Box::new(move || {
                let res = op();
                *result_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                let mut sh = shared_bg.lock().unwrap_or_else(|e| e.into_inner());
                sh.completed_id = job_id;
                done_bg.notify_all();
            }));
            self.job_cvar.notify_one();

            loop {
                if st.completed_id == job_id {
                    drop(st);
                    let val = result_slot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                        .expect("worker populated result before advancing completed_id");
                    return CancelableOpOutcome::Completed(val);
                }
                if self.cancel.is_cancelled() {
                    return CancelableOpOutcome::Cancelled;
                }
                let wait_for = match deadline {
                    Some(dl) => match dl.checked_duration_since(Instant::now()) {
                        Some(rem) if !rem.is_zero() => rem.min(Duration::from_millis(10)),
                        _ => return CancelableOpOutcome::TimedOut,
                    },
                    None => Duration::from_millis(10),
                };
                let (next_st, _) = self
                    .done_cvar
                    .wait_timeout(st, wait_for)
                    .unwrap_or_else(|e| e.into_inner());
                st = next_st;
            }
        }

        /// Sleep up to `dur` on the window loop tick while waking immediately on `cancel`!
        pub(super) fn sleep_or_cancel(&self, dur: Duration) {
            if self.cancel.is_cancelled() {
                return;
            }
            let st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if self.cancel.is_cancelled() {
                return;
            }
            let _ = self.done_cvar.wait_timeout(st, dur);
        }
    }

    impl Drop for CancelableIoWorker {
        fn drop(&mut self) {
            {
                let mut st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                st.stop = true;
            }
            self.job_cvar.notify_all();
            self.cancel_watcher.abort();
        }
    }

    /// Outcome of executing a live cancelable X11 operation (escape-hotkey ungrab/flush or
    /// frame presentation `put_image` + `flush`) via [`CancelableIoWorker`] (R7-P1-02).
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum X11LiveOpOutcome<T> {
        Ok(T),
        FlushError(T),
        Cancelled,
    }

    /// Execute a live blocking X11 presentation or escape-hotkey flush on the persistent
    /// cancelable X11 I/O worker, unifying flush errors (`handle_x11_flush_failure`) and
    /// immediate parent-death cancellation exit (R6-P1-04, R7-P1-02).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn execute_cancelable_x11_live_op<T, F>(
        x11_io: &mut CancelableIoWorker,
        op: F,
        mod_tracker: &mut ModifierKeyTracker,
        on_focus_lost: impl FnOnce(),
        emitter: &StdoutEmitter,
        x11_connection_lost: &mut bool,
        exit_fallback_detail: &mut &'static str,
        cancel: &CancellationToken,
    ) -> X11LiveOpOutcome<T>
    where
        T: Send + 'static,
        F: FnOnce() -> (T, std::result::Result<(), String>) + Send + 'static,
    {
        match x11_io.run_cancelable(None, op) {
            CancelableOpOutcome::Completed((val, Ok(()))) => X11LiveOpOutcome::Ok(val),
            CancelableOpOutcome::Completed((val, Err(err))) => {
                handle_x11_flush_failure(
                    err,
                    mod_tracker,
                    on_focus_lost,
                    emitter,
                    x11_connection_lost,
                    exit_fallback_detail,
                    cancel,
                );
                X11LiveOpOutcome::FlushError(val)
            }
            CancelableOpOutcome::Cancelled | CancelableOpOutcome::TimedOut => {
                mod_tracker.clear();
                on_focus_lost();
                if *exit_fallback_detail == "exited" {
                    *exit_fallback_detail = "parent_eof";
                }
                X11LiveOpOutcome::Cancelled
            }
        }
    }

    fn flush_x11_escape_hotkey(
        conn: &x11rb::rust_connection::RustConnection,
        win_id: u32,
        screen_root: u32,
        net_wm_state: Option<u32>,
        net_wm_state_fullscreen: Option<u32>,
    ) -> std::result::Result<(), String> {
        XprotoExt::ungrab_pointer(conn, x11rb::CURRENT_TIME).map_err(|e| e.to_string())?;
        XprotoExt::ungrab_keyboard(conn, x11rb::CURRENT_TIME).map_err(|e| e.to_string())?;
        if let (Some(state_atom), Some(fs_atom)) = (net_wm_state, net_wm_state_fullscreen) {
            // _NET_WM_STATE_REMOVE = 0
            let ev = ClientMessageEvent::new(32, win_id, state_atom, [0, fs_atom, 0, 1, 0]);
            XprotoExt::send_event(
                conn,
                false,
                screen_root,
                EventMask::SUBSTRUCTURE_NOTIFY | EventMask::SUBSTRUCTURE_REDIRECT,
                ev,
            )
            .map_err(|e| e.to_string())?;
        }
        conn.flush().map_err(|e| e.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn present_x11_bgrx_strips(
        conn: &x11rb::rust_connection::RustConnection,
        win_id: u32,
        gc_id: u32,
        cur_w: u16,
        cur_h: u16,
        screen_root_depth: u8,
        bgrx: &[u8],
        cancel: &CancellationToken,
    ) -> std::result::Result<(), String> {
        let w = cur_w as usize;
        let h = cur_h as usize;
        let rows_per_strip = (65536 / (w * 4).max(1)).max(1).min(h);
        let mut y = 0usize;
        while y < h {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let strip_h = (h - y).min(rows_per_strip);
            let start = y * w * 4;
            let end = (y + strip_h) * w * 4;
            XprotoExt::put_image(
                conn,
                ImageFormat::Z_PIXMAP,
                win_id,
                gc_id,
                cur_w,
                strip_h as u16,
                0,
                y as i16,
                0,
                screen_root_depth,
                &bgrx[start..end],
            )
            .map_err(|e| e.to_string())?;
            y += strip_h;
        }
        if cancel.is_cancelled() {
            return Ok(());
        }
        conn.flush().map_err(|e| e.to_string())
    }

    /// Execute optional final X11 teardown (`destroy_window` + `conn.flush`) ONLY when
    /// `skip_flush == false` AND remaining budget before `exit_deadline` permits, strictly
    /// bounding any wait inside that remaining window so total parent-death exit NEVER
    /// exceeds `exit_deadline` (`<= 450 ms`) (R6-P1-09, R7-P1-02).
    pub(super) fn run_x11_teardown_within_deadline<F>(
        exit_deadline: Instant,
        skip_flush: bool,
        op: F,
    ) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        if skip_flush {
            return false;
        }
        let now = Instant::now();
        if now >= exit_deadline {
            return false;
        }
        // R8-P1-03: Clamp the teardown wait deadline strictly against the original
        // absolute `exit_deadline` BEFORE spawning so thread creation time can NEVER
        // push the wait past `exit_deadline`!
        let dl = (now + Duration::from_millis(20)).min(exit_deadline);
        let pair: Arc<(StdMutex<bool>, Condvar)> =
            Arc::new((StdMutex::new(false), Condvar::new()));
        let pair_bg = pair.clone();
        if std::thread::Builder::new()
            .name("mh-viewer-x11-teardown".to_string())
            .spawn(move || {
                op();
                let mut done = pair_bg.0.lock().unwrap_or_else(|e| e.into_inner());
                *done = true;
                pair_bg.1.notify_all();
            })
            .is_err()
        {
            return false;
        }
        let mut done = pair.0.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                break;
            };
            if rem.is_zero() {
                break;
            }
            let (next_done, wait_res) = pair
                .1
                .wait_timeout(done, rem)
                .unwrap_or_else(|e| e.into_inner());
            done = next_done;
            if wait_res.timed_out() {
                break;
            }
        }
        *done
    }

    /// Convenience wrapper computing `exit_deadline = exit_started + total_budget` for
    /// [`run_x11_teardown_within_deadline`] (R6-P1-09, R7-P1-02).
    #[cfg(test)]
    pub(super) fn run_x11_teardown_within_budget<F>(
        exit_started: Instant,
        total_budget: Duration,
        skip_flush: bool,
        op: F,
    ) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        run_x11_teardown_within_deadline(exit_started + total_budget, skip_flush, op)
    }

    /// Uniform handler for EVERY live X11 `conn.flush()` error (initial window-map flush,
    /// escape-hotkey ungrab flush, and presentation blit flush — R6-P1-04):
    /// clears `mod_tracker`, invokes `on_focus_lost`, emits structured `x11_connection_lost`
    /// error, marks connection lost, and cancels the session immediately!
    pub(super) fn handle_x11_flush_failure<E: std::fmt::Display>(
        err: E,
        mod_tracker: &mut ModifierKeyTracker,
        on_focus_lost: impl FnOnce(),
        emitter: &StdoutEmitter,
        x11_connection_lost: &mut bool,
        exit_fallback_detail: &mut &'static str,
        cancel: &CancellationToken,
    ) {
        mod_tracker.clear();
        on_focus_lost();
        emitter.emit(&ViewerStdoutEvent::error(
            "x11_connection_lost",
            format!("X11 display flush failed: {err}"),
        ));
        *x11_connection_lost = true;
        *exit_fallback_detail = "x11_connection_lost";
        cancel.cancel();
    }

    struct X11WindowSetup {
        conn: x11rb::rust_connection::RustConnection,
        screen_num: usize,
        win_id: u32,
        gc_id: u32,
        cur_w: u16,
        cur_h: u16,
        wm_delete: Option<u32>,
        net_wm_state: Option<u32>,
        net_wm_state_fullscreen: Option<u32>,
        min_keycode: u8,
        keysyms_per_keycode: u8,
        keysyms: Vec<u32>,
    }

    /// Resolve X11 keysym for `(keycode, modifier_state)` from the cached core keyboard map.
    fn lookup_x11_keysym(
        min_keycode: u8,
        keysyms_per_keycode: u8,
        keysyms: &[u32],
        keycode: u8,
        state: KeyButMask,
    ) -> Option<u32> {
        let per = usize::from(keysyms_per_keycode);
        if per == 0 || keycode < min_keycode {
            return None;
        }
        let base = usize::from(keycode - min_keycode).checked_mul(per)?;
        if base >= keysyms.len() {
            return None;
        }
        let shift = state.contains(KeyButMask::SHIFT);
        let lock = state.contains(KeyButMask::LOCK);
        let mode_switch = state.contains(KeyButMask::MOD5);
        let col_group = if mode_switch && per >= 3 { 2 } else { 0 };
        let col = if shift && (col_group + 1) < per {
            col_group + 1
        } else {
            col_group
        };
        let mut sym = keysyms.get(base + col).copied().unwrap_or(0);
        if sym == 0 && col != col_group {
            sym = keysyms.get(base + col_group).copied().unwrap_or(0);
        }
        if sym == 0 {
            sym = keysyms.get(base).copied().unwrap_or(0);
        }
        // Apply CapsLock to basic ASCII Latin letters when Shift is not pressed.
        if lock && !shift && (0x0061..=0x007A).contains(&sym) {
            sym -= 0x20;
        }
        (sym != 0).then_some(sym)
    }

    enum X11InitError {
        NoDisplay,
        WindowCreateFailed(&'static str),
        FlushFailed(String),
        Cancelled,
    }

    fn init_x11_window(
        window_title: String,
        initial_size: (u32, u32),
        cancel: CancellationToken,
    ) -> std::result::Result<X11WindowSetup, X11InitError> {
        if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        }
        let Ok((conn, screen_num)) = x11rb::connect(None) else {
            return Err(X11InitError::NoDisplay);
        };
        if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        }

        let screen = &conn.setup().roots[screen_num];
        let Ok(win_id) = conn.generate_id() else {
            return Err(X11InitError::WindowCreateFailed(
                "X11 generate_id for window failed",
            ));
        };
        let Ok(gc_id) = conn.generate_id() else {
            return Err(X11InitError::WindowCreateFailed(
                "X11 generate_id for GC failed",
            ));
        };

        let cur_w = initial_size.0.clamp(160, 4096) as u16;
        let cur_h = initial_size.1.clamp(90, 2160) as u16;

        let values = CreateWindowAux::default()
            .background_pixel(screen.black_pixel)
            .event_mask(
                EventMask::EXPOSURE
                    | EventMask::STRUCTURE_NOTIFY
                    | EventMask::FOCUS_CHANGE
                    | EventMask::KEY_PRESS
                    | EventMask::KEY_RELEASE
                    | EventMask::BUTTON_PRESS
                    | EventMask::BUTTON_RELEASE
                    | EventMask::POINTER_MOTION,
            );
        if XprotoExt::create_window(
            &conn,
            screen.root_depth,
            win_id,
            screen.root,
            0,
            0,
            cur_w,
            cur_h,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &values,
        )
        .is_err()
        {
            return Err(X11InitError::WindowCreateFailed("X11 create_window failed"));
        }
        let _ = XprotoExt::create_gc(&conn, gc_id, win_id, &CreateGCAux::default());
        let _ = WrapperExt::change_property8(
            &conn,
            PropMode::REPLACE,
            win_id,
            AtomEnum::WM_NAME,
            AtomEnum::STRING,
            window_title.as_bytes(),
        );
        if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        }

        // Pipeline all 4 atom requests into a single round-trip and check `cancel` before each reply!
        let wm_protocols_cookie = XprotoExt::intern_atom(&conn, false, b"WM_PROTOCOLS").ok();
        let wm_delete_cookie = XprotoExt::intern_atom(&conn, false, b"WM_DELETE_WINDOW").ok();
        let net_wm_state_cookie = XprotoExt::intern_atom(&conn, false, b"_NET_WM_STATE").ok();
        let net_wm_state_fs_cookie =
            XprotoExt::intern_atom(&conn, false, b"_NET_WM_STATE_FULLSCREEN").ok();

        let wm_protocols = if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        } else {
            wm_protocols_cookie
                .and_then(|c| c.reply().ok())
                .map(|r| r.atom)
        };
        let wm_delete = if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        } else {
            wm_delete_cookie
                .and_then(|c| c.reply().ok())
                .map(|r| r.atom)
        };
        let net_wm_state = if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        } else {
            net_wm_state_cookie
                .and_then(|c| c.reply().ok())
                .map(|r| r.atom)
        };
        let net_wm_state_fullscreen = if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        } else {
            net_wm_state_fs_cookie
                .and_then(|c| c.reply().ok())
                .map(|r| r.atom)
        };

        if let (Some(proto), Some(del)) = (wm_protocols, wm_delete) {
            let _ = WrapperExt::change_property32(
                &conn,
                PropMode::REPLACE,
                win_id,
                proto,
                AtomEnum::ATOM,
                &[del],
            );
        }

        if cancel.is_cancelled() {
            return Err(X11InitError::Cancelled);
        }
        if let Err(err) = XprotoExt::map_window(&conn, win_id) {
            return Err(X11InitError::FlushFailed(err.to_string()));
        }
        // R6-P1-04: Never discard initial window-map flush failures!
        if let Err(err) = conn.flush() {
            return Err(X11InitError::FlushFailed(err.to_string()));
        }

        // Fetch core keyboard mapping once (bounded by `cancel`) so dead-key compose
        // sequences & direct X11 Unicode keysyms translate cleanly via PlatformImeAdapter.
        let min_keycode = conn.setup().min_keycode;
        let max_keycode = conn.setup().max_keycode;
        let kc_count = max_keycode.saturating_sub(min_keycode).saturating_add(1);
        let (keysyms_per_keycode, keysyms) = if !cancel.is_cancelled() && kc_count > 0 {
            XprotoExt::get_keyboard_mapping(&conn, min_keycode, kc_count)
                .ok()
                .and_then(|c| c.reply().ok())
                .map(|r| (r.keysyms_per_keycode, r.keysyms))
                .unwrap_or((0, Vec::new()))
        } else {
            (0, Vec::new())
        };

        Ok(X11WindowSetup {
            conn,
            screen_num,
            win_id,
            gc_id,
            cur_w,
            cur_h,
            wm_delete,
            net_wm_state,
            net_wm_state_fullscreen,
            min_keycode,
            keysyms_per_keycode,
            keysyms,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_session(
        window_title: String,
        initial_size: (u32, u32),
        launch: ValidatedViewerLaunch,
        session_slot: Arc<parking_lot::Mutex<Option<Arc<ViewerSessionHandle>>>>,
        emitter: StdoutEmitter,
        cancel: CancellationToken,
        rt_handle: tokio::runtime::Handle,
    ) -> anyhow::Result<()> {
        use crate::ime_adapter::x11_button_to_wheel;
        use x11rb::protocol::xproto::GrabMode;

        // R6-P1-09 & R7-P1-02: Anchor ONE shared absolute `exit_deadline` the exact instant
        // cancellation fires (even mid-init or during stalled live X11 I/O), check `cancel`
        // BEFORE touching X11, and run ALL blocking X11 setup & live I/O cancelably so total
        // parent-death exit stays strictly within `PARENT_DEATH_EXIT_BUDGET` (<= 450 ms)!
        let exit_tracker = ExitDeadlineTracker::start(&cancel, &rt_handle);
        let mut mod_tracker = ModifierKeyTracker::new();
        let mut x11_connection_lost = false;
        let mut exit_fallback_detail = "exited";

        if cancel.is_cancelled() {
            emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "parent_eof"));
            emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT)?;
            return Ok(());
        }

        let cancel_init = cancel.clone();
        let setup = match run_blocking_cancelable(&cancel, None, &rt_handle, move || {
            init_x11_window(window_title, initial_size, cancel_init)
        }) {
            CancelableOpOutcome::Completed(Ok(s)) => s,
            CancelableOpOutcome::Cancelled
            | CancelableOpOutcome::TimedOut
            | CancelableOpOutcome::Completed(Err(X11InitError::Cancelled)) => {
                emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "parent_eof"));
                emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT)?;
                return Ok(());
            }
            CancelableOpOutcome::Completed(Err(X11InitError::NoDisplay)) => {
                // Headless/displayless CI: still attempt session startup first so parent-death
                // during stalled signaling exits cleanly with `closed`/`parent_eof` (< 500 ms)!
                match start_session_without_window(
                    launch,
                    &session_slot,
                    &emitter,
                    &cancel,
                    &rt_handle,
                )? {
                    SessionStartOutcome::Cancelled => return Ok(()),
                    SessionStartOutcome::Started {
                        handle,
                        mut event_rx,
                    } => {
                        emitter.emit(&ViewerStdoutEvent::error(
                            "no_display",
                            "unable to connect to X11 DISPLAY; use --headless-test in displayless CI",
                        ));
                        let _ = run_shutdown_and_finalize_within_deadline(
                            &handle,
                            &rt_handle,
                            &mut event_rx,
                            &emitter,
                            None,
                            None,
                            "no_display",
                            exit_tracker.exit_deadline(),
                        );
                        return Err(anyhow::anyhow!("unable to connect to X11 DISPLAY"));
                    }
                    SessionStartOutcome::Failed { code, message } => {
                        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, &code));
                        let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
                        return Err(anyhow::anyhow!("{code}: {message}"));
                    }
                }
            }
            CancelableOpOutcome::Completed(Err(X11InitError::WindowCreateFailed(msg))) => {
                emitter.emit(&ViewerStdoutEvent::error("window_create_failed", msg));
                emitter.emit(&ViewerStdoutEvent::state(
                    ViewerState::Closed,
                    "window_create_failed",
                ));
                let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
                return Err(anyhow::anyhow!("{msg}"));
            }
            CancelableOpOutcome::Completed(Err(X11InitError::FlushFailed(err_msg))) => {
                handle_x11_flush_failure(
                    &err_msg,
                    &mut mod_tracker,
                    || {},
                    &emitter,
                    &mut x11_connection_lost,
                    &mut exit_fallback_detail,
                    &cancel,
                );
                emitter.emit(&ViewerStdoutEvent::state(
                    ViewerState::Closed,
                    exit_fallback_detail,
                ));
                let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
                return Err(anyhow::anyhow!("X11 display connection lost: {err_msg}"));
            }
        };

        let X11WindowSetup {
            conn,
            screen_num,
            win_id,
            gc_id,
            mut cur_w,
            mut cur_h,
            wm_delete,
            net_wm_state,
            net_wm_state_fullscreen,
            min_keycode,
            mut keysyms_per_keycode,
            mut keysyms,
        } = setup;
        let conn = Arc::new(conn);
        let screen_root = conn.setup().roots[screen_num].root;
        let screen_root_depth = conn.setup().roots[screen_num].root_depth;

        // 1. Construct GPU presenter BEFORE opening viewer session so VA-API/EGL DMA-BUF
        //    context & dynamic `probe_supported_codecs(&gpu_ctx)` are wired immediately!
        let mut presenter = ActivePresenter::from_handles(PlatformSurfaceHandles {
            x11_display: 0,
            x11_window: win_id,
            physical_w: u32::from(cur_w),
            physical_h: u32::from(cur_h),
            scale_factor: 1.0,
        });
        let initial_gpu_ctx = presenter.gpu_decode_context();
        let mut launch_template = launch.clone();
        let mut compat_h264_fallback_used = false;

        let escape_hotkey = launch.escape_hotkey.clone();
        let initial_audio_enabled = launch.config.audio_enabled;
        let mut host_input_caps = launch.host_input_caps;
        let initial_permissions = launch.config.permissions;
        let mut active_session: Option<ActiveWindowSession> = None;

        if cancel.is_cancelled() {
            return finalize_optional_session_within_deadline(
                &mut active_session,
                &session_slot,
                &rt_handle,
                &emitter,
                None,
                "parent_eof",
                exit_tracker.exit_deadline(),
            );
        }

        let mut x11_io =
            match CancelableIoWorker::new("mh-viewer-x11-io", cancel.clone(), &rt_handle) {
                Ok(worker) => worker,
                Err(err) => {
                    let msg = format!("failed to spawn cancelable X11 I/O worker: {err}");
                    emitter.emit(&ViewerStdoutEvent::error("window_create_failed", &msg));
                    cancel.cancel();
                    let final_res = finalize_optional_session_within_deadline(
                        &mut active_session,
                        &session_slot,
                        &rt_handle,
                        &emitter,
                        None,
                        "window_create_failed",
                        exit_tracker.exit_deadline(),
                    );
                    return if final_res.is_ok() {
                        Err(anyhow::anyhow!("{msg}"))
                    } else {
                        final_res
                    };
                }
            };

        let mut ime_adapter = PlatformImeAdapter::attach_x11();
        let mut hotkey_grab = HotkeyGrabController::new(
            escape_hotkey.clone(),
            win_id as isize,
            initial_permissions.contains(Permissions::INPUT),
            None,
        );
        let mut router = InputRouter::new(escape_hotkey.clone(), host_input_caps.mouse_rel);
        let file_picker = AsyncFilePicker::new();
        let mut hud = HudController::new(
            initial_permissions,
            host_input_caps,
            escape_hotkey.display_label.clone(),
            initial_audio_enabled,
            (u32::from(cur_w), u32::from(cur_h)),
            1.0,
            Instant::now(),
        );

        // 2. P1-R3-1: Route initial session startup through the non-blocking asynchronous
        //    `PendingSessionAttempt::spawn_rebind` mechanism (identical to Retry!) so the
        //    X11 backend enters its event loop IMMEDIATELY without calling `block_on()` —
        //    keeping repaint, Close, `Esc`, and parent EOF instantaneously responsive even
        //    if decoder probing/init or signaling stalls!
        let mut pending_retry: Option<PendingSessionAttempt> =
            Some(PendingSessionAttempt::spawn_rebind(
                launch,
                initial_gpu_ctx,
                session_slot.clone(),
                emitter.clone(),
                cancel.clone(),
                rt_handle.clone(),
                None,
            ));

        let mut scratch_xrgb: Vec<u32> = Vec::new();
        let mut scratch_bgrx: Vec<u8> = Vec::new();
        let mut dirty = true;
        let mut present_ms: Option<f64> = None;
        let mut zc_tracker = ZeroCopyIntervalTracker::default();
        let mut gpu_present_errors: u32 = 0;
        let mut host_wants_pointer_clip = false;
        let mut x11_pointer_confined = false;
        let mut x11_rel_anchor: Option<(f32, f32)> = None;
        // Initialize conservatively as unfocused (matching InputRouter::new) so early
        // CursorMsg::Clip cannot confine the pointer before confirmed FocusIn!
        let mut x11_focused = false;
        let mut last_cursor_norm: (f32, f32) = (0.5, 0.5);
        let mut last_cursor_phys: (f32, f32) = (0.0, 0.0);
        let mut x11_window_destroyed = false;
        let mut x11_window_close_requested = false;
        let mut fatal_present_error: Option<String> = None;

        loop {
            let now = Instant::now();
            if hud.tick(now) {
                dirty = true;
            }

            // P1-6: Poll any in-flight asynchronous Retry / compat-fallback attempt without
            // EVER blocking the X11 event loop!
            if let Some(attempt_outcome) =
                pending_retry.as_mut().and_then(PendingSessionAttempt::try_poll)
            {
                pending_retry = None;
                match attempt_outcome {
                    AsyncSessionAttemptResult::Started(sess) => {
                        // P1-4: Query live X11 input focus cancelably before restoring router/session focus.
                        let conn_io = conn.clone();
                        match execute_cancelable_x11_live_op(
                            &mut x11_io,
                            move || match XprotoExt::get_input_focus(conn_io.as_ref()) {
                                Ok(c) => match c.reply() {
                                    Ok(r) => (Some(r.focus), Ok(())),
                                    Err(e) => (None, Err(e.to_string())),
                                },
                                Err(e) => (None, Err(e.to_string())),
                            },
                            &mut mod_tracker,
                            || sess.handle.notify_focus_lost(),
                            &emitter,
                            &mut x11_connection_lost,
                            &mut exit_fallback_detail,
                            &cancel,
                        ) {
                            X11LiveOpOutcome::Ok(Some(focus_win)) => {
                                x11_focused =
                                    resolve_x11_focus_state(focus_win, win_id, x11_focused);
                            }
                            X11LiveOpOutcome::Ok(None) => {}
                            X11LiveOpOutcome::FlushError(_) | X11LiveOpOutcome::Cancelled => {
                                active_session = Some(sess);
                                break;
                            }
                        }

                        // P1-7: Reset presenter generation fence, framebuffer, tiles, and cursor!
                        presenter.reset_for_new_session();
                        zc_tracker = ZeroCopyIntervalTracker::default();
                        gpu_present_errors = 0;
                        host_wants_pointer_clip = false;
                        x11_rel_anchor = None;
                        let perms = sess.handle.initial_permissions();
                        let new_caps = sess.handle.host_input_caps();
                        restore_focus_and_hud_capture_for_replacement_session(
                            x11_focused,
                            last_cursor_phys,
                            perms,
                            new_caps,
                            &mut host_input_caps,
                            &mut hotkey_grab,
                            &mut router,
                            &mut hud,
                            |focused| {
                                if focused {
                                    sess.handle.notify_focus_gained();
                                } else {
                                    sess.handle.notify_focus_lost();
                                }
                            },
                            now,
                        );
                        active_session = Some(sess);
                        dirty = true;
                    }
                    AsyncSessionAttemptResult::ParentCancelled => {
                        exit_fallback_detail = "parent_eof";
                        break;
                    }
                    AsyncSessionAttemptResult::AttemptCancelled => {}
                    AsyncSessionAttemptResult::Failed {
                        code,
                        message,
                        attempted_launch,
                    } => {
                        let mut scheduled_compat = false;
                        if !compat_h264_fallback_used
                            && is_codec_setup_compat_error(&code, &message)
                        {
                            let base_launch = attempted_launch
                                .map(|b| *b)
                                .unwrap_or_else(|| launch_template.clone());
                            if let Some(compat_launch) =
                                prepare_h264_compat_launch_for_presenter(base_launch, &presenter)
                            {
                                compat_h264_fallback_used = true;
                                hud.show_fatal_error(code.clone(), message.clone(), now);
                                hud.set_fatal_error_retrying(true);
                                pending_retry = Some(PendingSessionAttempt::spawn_prebound(
                                    compat_launch,
                                    session_slot.clone(),
                                    emitter.clone(),
                                    cancel.clone(),
                                    rt_handle.clone(),
                                    None,
                                ));
                                scheduled_compat = true;
                            }
                        }
                        if !scheduled_compat {
                            hud.show_fatal_error(code, message, Instant::now());
                        }
                        dirty = true;
                    }
                }
            }
            if let Some(ref sess) = active_session {
                if hud.update_file_transfer(sess.file_transfers.snapshot_banner(now), now) {
                    dirty = true;
                }
                if let Some(pick_res) = file_picker.try_poll() {
                    match pick_res {
                        Ok(paths) => {
                            if let Some(first) = paths.into_iter().next() {
                                if let Err(err) = sess.file_transfers.start_upload(
                                    &first,
                                    sess.session_cancel.clone(),
                                    &rt_handle,
                                ) {
                                    hud.show_hint(err, now);
                                } else {
                                    hud.update_file_transfer(
                                        sess.file_transfers.snapshot_banner(now),
                                        now,
                                    );
                                }
                                dirty = true;
                            }
                        }
                        Err(err) => {
                            hud.show_hint(err, now);
                            dirty = true;
                        }
                    }
                }
                for ime_ev in ime_adapter.drain_events() {
                    let actions = router.on_ime_event(ime_ev, now);
                    let active_mon = hud.state().active_monitor;
                    dispatch_router_actions(
                        actions,
                        &sess.handle,
                        &sess.direct_input,
                        &mut router,
                        &mut hotkey_grab,
                        &mut hud,
                        &mut dirty,
                        last_cursor_norm,
                        active_mon,
                        |_| {},
                    );
                }
            } else {
                let _ = ime_adapter.drain_events();
            }

            // Synchronize focus-scoped X11 keyboard grab / ungrab cleanly on cancelable I/O worker,
            // verifying `GrabStatus::SUCCESS` so rejected grabs never leave the UI falsely "On"!
            if let Some(want_grab) = hotkey_grab.poll_x11_grab_transition() {
                let conn_io = conn.clone();
                let grab_res = execute_cancelable_x11_live_op(
                    &mut x11_io,
                    move || {
                        if want_grab {
                            match XprotoExt::grab_keyboard(
                                conn_io.as_ref(),
                                false,
                                win_id,
                                x11rb::CURRENT_TIME,
                                GrabMode::ASYNC,
                                GrabMode::ASYNC,
                            ) {
                                Ok(cookie) => match cookie.reply() {
                                    Ok(reply) => {
                                        (reply.status == GrabStatus::SUCCESS, Ok(()))
                                    }
                                    Err(e) => (false, Err(e.to_string())),
                                },
                                Err(e) => (false, Err(e.to_string())),
                            }
                        } else {
                            let res = XprotoExt::ungrab_keyboard(
                                conn_io.as_ref(),
                                x11rb::CURRENT_TIME,
                            )
                            .map_err(|e| e.to_string())
                            .and_then(|_| conn_io.flush().map_err(|e| e.to_string()));
                            (true, res)
                        }
                    },
                    &mut mod_tracker,
                    || {
                        if let Some(ref sess) = active_session {
                            sess.handle.notify_focus_lost();
                        }
                    },
                    &emitter,
                    &mut x11_connection_lost,
                    &mut exit_fallback_detail,
                    &cancel,
                );
                match grab_res {
                    X11LiveOpOutcome::Ok(true) => {}
                    X11LiveOpOutcome::Ok(false) => {
                        hotkey_grab.on_x11_grab_rejected();
                        hud.update_hotkey_grab(false);
                        hud.show_hint("Window manager declined shortcut capture".into(), now);
                        dirty = true;
                    }
                    X11LiveOpOutcome::FlushError(_) | X11LiveOpOutcome::Cancelled => {
                        break;
                    }
                }
            }

            // R3-P1-13: ALWAYS drain lifecycle events BEFORE checking `cancel.is_cancelled()`!
            let mut gpu_fallback_requested = false;
            let mut pointer_clip_request: Option<bool> = None;
            let drain_outcome = if let Some(ref mut sess) = active_session {
                drain_viewer_events_bounded(
                    &mut sess.event_rx,
                    &mut presenter,
                    &mut hud,
                    &mut hotkey_grab,
                    &mut router,
                    &mut host_input_caps,
                    &sess.handle,
                    &mut dirty,
                    &mut present_ms,
                    &mut zc_tracker,
                    &mut sess.connected_init_sent,
                    &mut gpu_present_errors,
                    &mut gpu_fallback_requested,
                    &mut pointer_clip_request,
                    &emitter,
                    &sess.clipboard_sync,
                )
            } else {
                EventDrainOutcome::Continue
            };
            match drain_outcome {
                EventDrainOutcome::Continue => {}
                EventDrainOutcome::Terminate => {
                    break;
                }
                EventDrainOutcome::FatalError { code, message } => {
                    let was_connected = active_session
                        .as_ref()
                        .is_some_and(|s| s.connected_init_sent);
                    hotkey_grab.set_enabled(false);
                    host_wants_pointer_clip = false;
                    // P1-5: Always perform native X11 ungrab + flush BEFORE clearing `x11_pointer_confined`!
                    let ungrab_out = release_x11_pointer_confinement_with(
                        &mut x11_pointer_confined,
                        &mut x11_rel_anchor,
                        &mut router,
                        || {
                            let conn_io = conn.clone();
                            execute_cancelable_x11_live_op(
                                &mut x11_io,
                                move || {
                                    let res = XprotoExt::ungrab_pointer(
                                        conn_io.as_ref(),
                                        x11rb::CURRENT_TIME,
                                    )
                                    .map_err(|e| e.to_string())
                                    .and_then(|_| conn_io.flush().map_err(|e| e.to_string()));
                                    ((), res)
                                },
                                &mut mod_tracker,
                                || {
                                    if let Some(ref sess) = active_session {
                                        sess.handle.notify_focus_lost();
                                    }
                                },
                                &emitter,
                                &mut x11_connection_lost,
                                &mut exit_fallback_detail,
                                &cancel,
                            )
                        },
                    );
                    if !matches!(ungrab_out, X11LiveOpOutcome::Ok(())) {
                        break;
                    }
                    let _ = router.on_disconnect();
                    let failed_launch = active_session.take().map(|failed| {
                        let launch = (*failed.launch).clone();
                        teardown_failed_session_for_error_card(failed, &session_slot, &rt_handle);
                        launch
                    });
                    let mut scheduled_compat = false;
                    if !was_connected
                        && !compat_h264_fallback_used
                        && pending_retry.is_none()
                        && is_codec_setup_compat_error(&code, &message)
                    {
                        let base_launch =
                            failed_launch.unwrap_or_else(|| launch_template.clone());
                        if let Some(compat_launch) =
                            prepare_h264_compat_launch_for_presenter(base_launch, &presenter)
                        {
                            compat_h264_fallback_used = true;
                            hud.show_fatal_error(code.clone(), message.clone(), now);
                            hud.set_fatal_error_retrying(true);
                            pending_retry = Some(PendingSessionAttempt::spawn_prebound(
                                compat_launch,
                                session_slot.clone(),
                                emitter.clone(),
                                cancel.clone(),
                                rt_handle.clone(),
                                None,
                            ));
                            scheduled_compat = true;
                        }
                    }
                    if !scheduled_compat {
                        hud.show_fatal_error(code, message, now);
                    }
                    dirty = true;
                }
            }
            if gpu_fallback_requested {
                if screen_root_depth < 24 {
                    let msg = format!(
                        "GPU fallback requires >= 24 bpp X11 display depth (got {screen_root_depth} bpp)"
                    );
                    emitter.emit(&ViewerStdoutEvent::error("unsupported_display_depth", &msg));
                    fatal_present_error = Some(msg);
                    exit_fallback_detail = "unsupported_display_depth";
                    cancel.cancel();
                    break;
                }
                presenter.switch_to_software();
                launch_template.set_gpu_context_only(presenter.gpu_decode_context());
                gpu_present_errors = 0;
                if let Some(ref sess) = active_session {
                    sess.handle.rebind_gpu_context(GpuDecodeContext::None);
                    sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                }
                dirty = true;
            }
            if let Some(confined) = pointer_clip_request
                && active_session.is_some()
            {
                host_wants_pointer_clip = confined;
            }
            let want_x11_confine = active_session.is_some()
                && host_wants_pointer_clip
                && host_input_caps.mouse_rel
                && x11_focused
                && !router.is_hud_capturing();
            if want_x11_confine != x11_pointer_confined {
                if want_x11_confine {
                    // Authorize logically via InputRouter BEFORE issuing native X11 grab_pointer,
                    // rolling back router.set_pointer_locked(false) if X11 declines the grab!
                    if router.set_pointer_locked(true) {
                        let conn_io = conn.clone();
                        let confine_res = execute_cancelable_x11_live_op(
                            &mut x11_io,
                            move || match XprotoExt::grab_pointer(
                                conn_io.as_ref(),
                                false,
                                win_id,
                                EventMask::BUTTON_PRESS
                                    | EventMask::BUTTON_RELEASE
                                    | EventMask::POINTER_MOTION,
                                GrabMode::ASYNC,
                                GrabMode::ASYNC,
                                win_id,
                                x11rb::NONE,
                                x11rb::CURRENT_TIME,
                            ) {
                                Ok(cookie) => match cookie.reply() {
                                    Ok(reply) => (reply.status == GrabStatus::SUCCESS, Ok(())),
                                    Err(e) => (false, Err(e.to_string())),
                                },
                                Err(e) => (false, Err(e.to_string())),
                            },
                            &mut mod_tracker,
                            || {
                                if let Some(ref sess) = active_session {
                                    sess.handle.notify_focus_lost();
                                }
                            },
                            &emitter,
                            &mut x11_connection_lost,
                            &mut exit_fallback_detail,
                            &cancel,
                        );
                        match confine_res {
                            X11LiveOpOutcome::Ok(true) => {
                                x11_pointer_confined = true;
                                x11_rel_anchor = None;
                            }
                            X11LiveOpOutcome::Ok(false) => {
                                router.set_pointer_locked(false);
                                x11_pointer_confined = false;
                                x11_rel_anchor = None;
                            }
                            X11LiveOpOutcome::FlushError(_) | X11LiveOpOutcome::Cancelled => {
                                router.set_pointer_locked(false);
                                break;
                            }
                        }
                    }
                } else {
                    let ungrab_out = release_x11_pointer_confinement_with(
                        &mut x11_pointer_confined,
                        &mut x11_rel_anchor,
                        &mut router,
                        || {
                            let conn_io = conn.clone();
                            execute_cancelable_x11_live_op(
                                &mut x11_io,
                                move || {
                                    let res = XprotoExt::ungrab_pointer(
                                        conn_io.as_ref(),
                                        x11rb::CURRENT_TIME,
                                    )
                                    .map_err(|e| e.to_string())
                                    .and_then(|_| conn_io.flush().map_err(|e| e.to_string()));
                                    ((), res)
                                },
                                &mut mod_tracker,
                                || {
                                    if let Some(ref sess) = active_session {
                                        sess.handle.notify_focus_lost();
                                    }
                                },
                                &emitter,
                                &mut x11_connection_lost,
                                &mut exit_fallback_detail,
                                &cancel,
                            )
                        },
                    );
                    if !matches!(ungrab_out, X11LiveOpOutcome::Ok(())) {
                        break;
                    }
                }
            }
            if cancel.is_cancelled() {
                break;
            }

            let mut retry_requested = false;
            let mut close_from_error = false;
            let mut close_from_startup = false;

            // Bound X11 event batching per tick so continuous pointer motion cannot starve
            // cancellation checks or frame presentation.
            for _ in 0..64 {
                if cancel.is_cancelled() {
                    break;
                }
                let xev = match classify_x11_poll(conn.poll_for_event(), win_id) {
                    X11PollOutcome::Empty => break,
                    X11PollOutcome::Event(ev) => *ev,
                    X11PollOutcome::WindowDestroyed => {
                        mod_tracker.clear();
                        hotkey_grab.set_enabled(false);
                        let _ = router.on_disconnect();
                        if let Some(ref sess) = active_session {
                            sess.handle.notify_focus_lost();
                        }
                        x11_window_destroyed = true;
                        exit_fallback_detail = "window_destroyed";
                        cancel.cancel();
                        break;
                    }
                    X11PollOutcome::ConnectionLost(err_msg) => {
                        mod_tracker.clear();
                        hotkey_grab.set_enabled(false);
                        let _ = router.on_disconnect();
                        if let Some(ref sess) = active_session {
                            sess.handle.notify_focus_lost();
                        }
                        emitter.emit(&ViewerStdoutEvent::error(
                            "x11_connection_lost",
                            format!("X11 display connection lost: {err_msg}"),
                        ));
                        x11_connection_lost = true;
                        exit_fallback_detail = "x11_connection_lost";
                        cancel.cancel();
                        break;
                    }
                };
                match xev {
                    XEvent::ClientMessage(cm) if Some(cm.data.as_data32()[0]) == wm_delete => {
                        mod_tracker.clear();
                        hotkey_grab.set_enabled(false);
                        let _ = router.on_disconnect();
                        if let Some(ref sess) = active_session {
                            sess.handle.notify_focus_lost();
                        }
                        if hud.has_fatal_error() {
                            exit_fallback_detail = "user_closed_error";
                        }
                        x11_window_close_requested = true;
                        cancel.cancel();
                        break;
                    }
                    XEvent::FocusIn(_) => {
                        x11_focused = true;
                        router.on_focus_gained();
                        hotkey_grab.set_focused(true);
                        if let Some(ref sess) = active_session {
                            sess.handle.notify_focus_gained();
                        }
                    }
                    XEvent::FocusOut(_) => {
                        x11_focused = false;
                        host_wants_pointer_clip = false;
                        let ungrab_out = release_x11_pointer_confinement_with(
                            &mut x11_pointer_confined,
                            &mut x11_rel_anchor,
                            &mut router,
                            || {
                                let conn_io = conn.clone();
                                execute_cancelable_x11_live_op(
                                    &mut x11_io,
                                    move || {
                                        let res = XprotoExt::ungrab_pointer(
                                            conn_io.as_ref(),
                                            x11rb::CURRENT_TIME,
                                        )
                                        .map_err(|e| e.to_string())
                                        .and_then(|_| conn_io.flush().map_err(|e| e.to_string()));
                                        ((), res)
                                    },
                                    &mut mod_tracker,
                                    || {
                                        if let Some(ref sess) = active_session {
                                            sess.handle.notify_focus_lost();
                                        }
                                    },
                                    &emitter,
                                    &mut x11_connection_lost,
                                    &mut exit_fallback_detail,
                                    &cancel,
                                )
                            },
                        );
                        if !matches!(ungrab_out, X11LiveOpOutcome::Ok(())) {
                            break;
                        }
                        ime_adapter.reset_linux_state();
                        mod_tracker.clear();
                        hotkey_grab.set_focused(false);
                        let active_mon = hud.state().active_monitor;
                        let rel = router.on_blur();
                        if let Some(ref sess) = active_session {
                            dispatch_router_actions(
                                rel,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |_| {},
                            );
                            sess.handle.notify_focus_lost();
                        }
                    }
                    XEvent::KeyPress(k) => {
                        let hid_opt = x11_keycode_to_hid(k.detail);
                        if hud.has_fatal_error() {
                            if let Some(hid) = hid_opt {
                                match hud.on_keyboard_nav(hid, true, false, now) {
                                    Some(HudAction::RetrySession) => retry_requested = true,
                                    Some(HudAction::Disconnect) => close_from_error = true,
                                    _ => {}
                                }
                            }
                            continue;
                        }
                        let Some(ref sess) = active_session else {
                            if hid_opt.is_some_and(|hid| is_initial_startup_cancel_key(hid, true)) {
                                close_from_startup = true;
                            }
                            continue;
                        };
                        let pre_mods = x11_state_to_mods(k.state);
                        let shortcut_mods = (pre_mods & (MOD_CTRL | MOD_ALT | MOD_META)) != 0;
                        let candidate_mods = hid_opt
                            .map(|h| pre_mods | hid_modifier_bit(h))
                            .unwrap_or(pre_mods);
                        let is_global_shortcut = hid_opt.is_some_and(|h| {
                            sess.handle.is_escape_hotkey(h, candidate_mods)
                                || router.is_local_global_hotkey(h, candidate_mods)
                        });

                        // Un-interceptable escape & HUD focus shortcuts (plus Ctrl/Alt/Meta
                        // shortcut chords) ALWAYS evaluate BEFORE dead-key composition!
                        if is_global_shortcut || shortcut_mods {
                            ime_adapter.cancel_composition();
                            for ime_ev in ime_adapter.drain_events() {
                                let _ = router.on_ime_event(ime_ev, now);
                            }
                        } else if !hud.is_capturing_keyboard()
                            && let Some(ks) = lookup_x11_keysym(
                                min_keycode,
                                keysyms_per_keycode,
                                &keysyms,
                                k.detail,
                                k.state,
                            )
                            && ime_adapter.process_x11_keysym(k.detail, ks, true)
                        {
                            let active_mon = hud.state().active_monitor;
                            for ime_ev in ime_adapter.drain_events() {
                                let actions = router.on_ime_event(ime_ev, now);
                                dispatch_router_actions(
                                    actions,
                                    &sess.handle,
                                    &sess.direct_input,
                                    &mut router,
                                    &mut hotkey_grab,
                                    &mut hud,
                                    &mut dirty,
                                    last_cursor_norm,
                                    active_mon,
                                    |_| {},
                                );
                            }
                            continue;
                        }
                        if let Some(hid) = hid_opt {
                            mod_tracker.sync_x11_pre_event_state(pre_mods, None);
                            let mods = mod_tracker.on_key(hid, true);
                            router.sync_x11_pre_event_modifiers(pre_mods, None);

                            if sess.handle.is_escape_hotkey(hid, mods) {
                                host_wants_pointer_clip = false;
                                x11_pointer_confined = false;
                                hotkey_grab.force_disable_on_escape();
                                hotkey_grab.note_x11_ungrabbed();
                                let conn_io = conn.clone();
                                match execute_cancelable_x11_live_op(
                                    &mut x11_io,
                                    move || {
                                        let res = flush_x11_escape_hotkey(
                                            conn_io.as_ref(),
                                            win_id,
                                            screen_root,
                                            net_wm_state,
                                            net_wm_state_fullscreen,
                                        );
                                        ((), res)
                                    },
                                    &mut mod_tracker,
                                    || sess.handle.notify_focus_lost(),
                                    &emitter,
                                    &mut x11_connection_lost,
                                    &mut exit_fallback_detail,
                                    &cancel,
                                ) {
                                    X11LiveOpOutcome::Ok(()) => {}
                                    X11LiveOpOutcome::FlushError(())
                                    | X11LiveOpOutcome::Cancelled => break,
                                }
                            }

                            let active_mon = hud.state().active_monitor;
                            let actions = router.on_key(InputSource::NativeWindow, hid, true, now);
                            let handled_global = actions.iter().any(|a| {
                                matches!(
                                    a,
                                    InputRouterAction::EscapeTriggered
                                        | InputRouterAction::ToggleHudFocus
                                )
                            });
                            dispatch_router_actions(
                                actions,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |_| {},
                            );
                            if !handled_global && hud.is_capturing_keyboard() {
                                let shift = (router.modifier_mask() & MOD_SHIFT) != 0;
                                if let Some(hud_act) = hud.on_keyboard_nav(hid, true, shift, now) {
                                    apply_hud_action(
                                        hud_act,
                                        &sess.handle,
                                        &mut hotkey_grab,
                                        &sess.file_transfers,
                                        &file_picker,
                                        (u32::from(cur_w), u32::from(cur_h)),
                                        |mode| {
                                            presenter.set_scaling_mode(mode);
                                        },
                                        |hint| hud.show_hint(hint, now),
                                        &sess.session_cancel,
                                        &rt_handle,
                                    );
                                    hud.update_hotkey_grab(hotkey_grab.is_enabled());
                                }
                                let ptr_cap = hud
                                    .is_capturing_pointer(last_cursor_phys.0, last_cursor_phys.1);
                                sync_hud_capture_and_release(
                                    ptr_cap,
                                    hud.is_capturing_keyboard(),
                                    &mut router,
                                    &mut hotkey_grab,
                                    &sess.handle,
                                    &sess.direct_input,
                                    &mut hud,
                                    &mut dirty,
                                    last_cursor_norm,
                                    active_mon,
                                    || {},
                                );
                                dirty = true;
                            }
                        }
                    }
                    XEvent::KeyRelease(k) => {
                        if hud.has_fatal_error() {
                            continue;
                        }
                        let Some(ref sess) = active_session else {
                            continue;
                        };
                        // Consume key-up ONLY when its matching KeyPress was consumed by X11
                        // compose/IME — prevents BOTH swallowing previously held keys AND
                        // leaking unmatched releases of composed base characters!
                        if ime_adapter.process_x11_keysym(k.detail, 0, false) {
                            continue;
                        }
                        if let Some(hid) = x11_keycode_to_hid(k.detail) {
                            let pre_mods = x11_state_to_mods(k.state);
                            mod_tracker.sync_x11_pre_event_state(pre_mods, Some(hid));
                            let _ = mod_tracker.on_key(hid, false);
                            router.sync_x11_pre_event_modifiers(pre_mods, Some(hid));
                            let active_mon = hud.state().active_monitor;
                            let actions = router.on_key(InputSource::NativeWindow, hid, false, now);
                            dispatch_router_actions(
                                actions,
                                &sess.handle,
                                &sess.direct_input,
                                &mut router,
                                &mut hotkey_grab,
                                &mut hud,
                                &mut dirty,
                                last_cursor_norm,
                                active_mon,
                                |_| {},
                            );
                        }
                    }
                    XEvent::MappingNotify(mn) if mn.request == Mapping::KEYBOARD => {
                        let kc_count = conn
                            .setup()
                            .max_keycode
                            .saturating_sub(min_keycode)
                            .saturating_add(1);
                        if kc_count > 0 {
                            let conn_io = conn.clone();
                            match execute_cancelable_x11_live_op(
                                &mut x11_io,
                                move || match XprotoExt::get_keyboard_mapping(
                                    conn_io.as_ref(),
                                    min_keycode,
                                    kc_count,
                                ) {
                                    Ok(c) => match c.reply() {
                                        Ok(r) => (Some((r.keysyms_per_keycode, r.keysyms)), Ok(())),
                                        Err(e) => (None, Err(e.to_string())),
                                    },
                                    Err(e) => (None, Err(e.to_string())),
                                },
                                &mut mod_tracker,
                                || {
                                    if let Some(ref sess) = active_session {
                                        sess.handle.notify_focus_lost();
                                    }
                                },
                                &emitter,
                                &mut x11_connection_lost,
                                &mut exit_fallback_detail,
                                &cancel,
                            ) {
                                X11LiveOpOutcome::Ok(Some((per, map))) => {
                                    keysyms_per_keycode = per;
                                    keysyms = map;
                                }
                                X11LiveOpOutcome::Ok(None) => {}
                                X11LiveOpOutcome::FlushError(_) | X11LiveOpOutcome::Cancelled => {
                                    break;
                                }
                            }
                        }
                    }
                    XEvent::MotionNotify(m) => {
                        let px = m.event_x as f32;
                        let py = m.event_y as f32;
                        last_cursor_phys = (px, py);

                        if hud.has_fatal_error() {
                            let _ = hud.on_pointer_move(px, py, now);
                            dirty = true;
                            continue;
                        }
                        let Some(ref sess) = active_session else {
                            continue;
                        };
                        if x11_pointer_confined && router.is_pointer_locked() {
                            if let Some((ax, ay)) = x11_rel_anchor.replace((px, py)) {
                                let dx = f64::from(px - ax);
                                let dy = f64::from(py - ay);
                                if let Some(act) = router.on_relative_mouse_motion(dx, dy) {
                                    let active_mon = hud.state().active_monitor;
                                    dispatch_router_actions(
                                        vec![act],
                                        &sess.handle,
                                        &sess.direct_input,
                                        &mut router,
                                        &mut hotkey_grab,
                                        &mut hud,
                                        &mut dirty,
                                        last_cursor_norm,
                                        active_mon,
                                        |_| {},
                                    );
                                }
                            }
                            continue;
                        }

                        let (hud_captured, maybe_act) = hud.on_pointer_move(px, py, now);
                        if let Some(act) = maybe_act {
                            apply_hud_action(
                                act,
                                &sess.handle,
                                &mut hotkey_grab,
                                &sess.file_transfers,
                                &file_picker,
                                (u32::from(cur_w), u32::from(cur_h)),
                                |mode| presenter.set_scaling_mode(mode),
                                |hint| hud.show_hint(hint, now),
                                &sess.session_cancel,
                                &rt_handle,
                            );
                            dirty = true;
                        }
                        let active_mon = hud.state().active_monitor;
                        sync_hud_capture_and_release(
                            hud_captured,
                            hud.is_capturing_keyboard(),
                            &mut router,
                            &mut hotkey_grab,
                            &sess.handle,
                            &sess.direct_input,
                            &mut hud,
                            &mut dirty,
                            last_cursor_norm,
                            active_mon,
                            || {},
                        );
                        if hud.is_visible() || hud.is_animating() {
                            dirty = true;
                        }
                        if !hud_captured {
                            let (fw, fh) = presenter.dimensions();
                            let map =
                                ViewportMapping::compute(cur_w as u32, cur_h as u32, fw, fh);
                            if let Some((nx, ny)) = map.window_to_remote_norm(px, py) {
                                last_cursor_norm = (nx, ny);
                                if let Some(act) = router.on_mouse_move(nx, ny, active_mon) {
                                    dispatch_router_actions(
                                        vec![act],
                                        &sess.handle,
                                        &sess.direct_input,
                                        &mut router,
                                        &mut hotkey_grab,
                                        &mut hud,
                                        &mut dirty,
                                        last_cursor_norm,
                                        active_mon,
                                        |_| {},
                                    );
                                }
                            }
                        }
                    }
                    XEvent::ButtonPress(b) => {
                        let px = b.event_x as f32;
                        let py = b.event_y as f32;
                        last_cursor_phys = (px, py);

                        if hud.has_fatal_error() {
                            if b.detail == 1 {
                                let (_, maybe_act) = hud.on_pointer_button(true, px, py, now);
                                match maybe_act {
                                    Some(HudAction::RetrySession) => retry_requested = true,
                                    Some(HudAction::Disconnect) => close_from_error = true,
                                    _ => {}
                                }
                                dirty = true;
                            }
                            continue;
                        }
                        let Some(ref sess) = active_session else {
                            if b.detail == 1 {
                                let (_, maybe_act) = hud.on_pointer_button(true, px, py, now);
                                if matches!(maybe_act, Some(HudAction::Disconnect)) {
                                    close_from_startup = true;
                                }
                                dirty = true;
                            }
                            continue;
                        };
                        // X11 wheel buttons 4/5/6/7 (DOM polarity: dy > 0 DOWN, dx > 0 RIGHT).
                        if let Some((dx, dy, mode)) = x11_button_to_wheel(b.detail) {
                            if !hud.is_capturing_pointer(px, py)
                                && let Some(act) = router.on_mouse_wheel(dx, dy, mode)
                            {
                                let active_mon = hud.state().active_monitor;
                                dispatch_router_actions(
                                    vec![act],
                                    &sess.handle,
                                    &sess.direct_input,
                                    &mut router,
                                    &mut hotkey_grab,
                                    &mut hud,
                                    &mut dirty,
                                    last_cursor_norm,
                                    active_mon,
                                    |_| {},
                                );
                            }
                            continue;
                        }

                        if b.detail == 1 {
                            let (consumed, maybe_act) = hud.on_pointer_button(true, px, py, now);
                            if let Some(act) = maybe_act {
                                apply_hud_action(
                                    act,
                                    &sess.handle,
                                    &mut hotkey_grab,
                                    &sess.file_transfers,
                                    &file_picker,
                                    (u32::from(cur_w), u32::from(cur_h)),
                                    |mode| {
                                        presenter.set_scaling_mode(mode);
                                    },
                                    |hint| hud.show_hint(hint, now),
                                    &sess.session_cancel,
                                    &rt_handle,
                                );
                                hud.update_hotkey_grab(hotkey_grab.is_enabled());
                            }
                            if consumed {
                                let ptr_cap = hud.is_capturing_pointer(px, py);
                                let active_mon = hud.state().active_monitor;
                                sync_hud_capture_and_release(
                                    ptr_cap,
                                    hud.is_capturing_keyboard(),
                                    &mut router,
                                    &mut hotkey_grab,
                                    &sess.handle,
                                    &sess.direct_input,
                                    &mut hud,
                                    &mut dirty,
                                    last_cursor_norm,
                                    active_mon,
                                    || {},
                                );
                                dirty = true;
                                continue;
                            }
                        } else if hud.is_capturing_pointer(px, py) {
                            continue;
                        }

                        if let Some(btn) = map_x11_button(b.detail) {
                            let (fw, fh) = presenter.dimensions();
                            let map =
                                ViewportMapping::compute(cur_w as u32, cur_h as u32, fw, fh);
                            if let Some((nx, ny)) = map.window_to_remote_norm(px, py) {
                                last_cursor_norm = (nx, ny);
                                let active_mon = hud.state().active_monitor;
                                if let Some(act) =
                                    router.on_mouse_button(btn, true, nx, ny, active_mon)
                                {
                                    dispatch_router_actions(
                                        vec![act],
                                        &sess.handle,
                                        &sess.direct_input,
                                        &mut router,
                                        &mut hotkey_grab,
                                        &mut hud,
                                        &mut dirty,
                                        last_cursor_norm,
                                        active_mon,
                                        |_| {},
                                    );
                                }
                            }
                        }
                    }
                    XEvent::ButtonRelease(b) => {
                        if hud.has_fatal_error() {
                            if b.detail == 1 {
                                let _ = hud.on_pointer_button(
                                    false,
                                    b.event_x as f32,
                                    b.event_y as f32,
                                    now,
                                );
                            }
                            continue;
                        }
                        let Some(ref sess) = active_session else {
                            continue;
                        };
                        if x11_button_to_wheel(b.detail).is_some() {
                            continue;
                        }
                        let px = b.event_x as f32;
                        let py = b.event_y as f32;
                        last_cursor_phys = (px, py);
                        if b.detail == 1 {
                            let (consumed, _) = hud.on_pointer_button(false, px, py, now);
                            if consumed {
                                continue;
                            }
                        }
                        if let Some(btn) = map_x11_button(b.detail) {
                            let (fw, fh) = presenter.dimensions();
                            let map =
                                ViewportMapping::compute(cur_w as u32, cur_h as u32, fw, fh);
                            if let Some((nx, ny)) = map.window_to_remote_norm(px, py) {
                                last_cursor_norm = (nx, ny);
                                let active_mon = hud.state().active_monitor;
                                if let Some(act) =
                                    router.on_mouse_button(btn, false, nx, ny, active_mon)
                                {
                                    dispatch_router_actions(
                                        vec![act],
                                        &sess.handle,
                                        &sess.direct_input,
                                        &mut router,
                                        &mut hotkey_grab,
                                        &mut hud,
                                        &mut dirty,
                                        last_cursor_norm,
                                        active_mon,
                                        |_| {},
                                    );
                                }
                            }
                        }
                    }
                    XEvent::ConfigureNotify(cfg) if cfg.width != cur_w || cfg.height != cur_h => {
                        cur_w = cfg.width.max(1);
                        cur_h = cfg.height.max(1);
                        presenter.resize(u32::from(cur_w), u32::from(cur_h), 1.0);
                        hud.resize((u32::from(cur_w), u32::from(cur_h)), 1.0);
                        dirty = true;
                        if let Some(ref sess) = active_session {
                            match hud.state().scaling_mode {
                                ScalingMode::MatchDisplay => {
                                    sess.handle.enqueue_control(ControlOutMsg::DisplayMatch {
                                        enable: true,
                                        width: Some(cur_w as u32),
                                        height: Some(cur_h as u32),
                                    });
                                }
                                ScalingMode::Fit => {
                                    sess.handle.enqueue_control(ControlOutMsg::Resolution {
                                        mode: ResolutionMode::Fit,
                                        width: Some(cur_w as u32),
                                        height: Some(cur_h as u32),
                                    });
                                }
                                ScalingMode::OneToOne => {}
                            }
                        }
                    }
                    XEvent::Expose(_) => {
                        dirty = true;
                    }
                    _ => {}
                }
            }

            if close_from_error || close_from_startup {
                if let Some(pending) = pending_retry.take() {
                    pending.cancel_now();
                }
                exit_fallback_detail = if close_from_error {
                    "user_closed_error"
                } else {
                    "user_cancelled_startup"
                };
                break;
            }
            // P1-6, P1-8 & P1-R2-2: Capture lightweight live `gpu_ctx` on the UI thread and
            // run decoder capability probing (`bind_gpu_context`) + session startup off-thread!
            if retry_requested && pending_retry.is_none() && active_session.is_none() {
                compat_h264_fallback_used = false;
                hud.set_fatal_error_retrying(true);
                dirty = true;
                let gpu_ctx = presenter.gpu_decode_context();
                pending_retry = Some(PendingSessionAttempt::spawn_rebind(
                    launch_template.clone(),
                    gpu_ctx,
                    session_slot.clone(),
                    emitter.clone(),
                    cancel.clone(),
                    rt_handle.clone(),
                    None,
                ));
            }

            if cancel.is_cancelled() {
                break;
            }
            let mut gpu_fallback_requested2 = false;
            let mut pointer_clip_request2: Option<bool> = None;
            let drain_outcome2 = if let Some(ref mut sess) = active_session {
                drain_viewer_events_bounded(
                    &mut sess.event_rx,
                    &mut presenter,
                    &mut hud,
                    &mut hotkey_grab,
                    &mut router,
                    &mut host_input_caps,
                    &sess.handle,
                    &mut dirty,
                    &mut present_ms,
                    &mut zc_tracker,
                    &mut sess.connected_init_sent,
                    &mut gpu_present_errors,
                    &mut gpu_fallback_requested2,
                    &mut pointer_clip_request2,
                    &emitter,
                    &sess.clipboard_sync,
                )
            } else {
                EventDrainOutcome::Continue
            };
            match drain_outcome2 {
                EventDrainOutcome::Continue => {}
                EventDrainOutcome::Terminate => {
                    break;
                }
                EventDrainOutcome::FatalError { code, message } => {
                    let was_connected = active_session
                        .as_ref()
                        .is_some_and(|s| s.connected_init_sent);
                    hotkey_grab.set_enabled(false);
                    host_wants_pointer_clip = false;
                    // P1-5: Always perform native X11 ungrab + flush BEFORE clearing `x11_pointer_confined`!
                    let ungrab_out = release_x11_pointer_confinement_with(
                        &mut x11_pointer_confined,
                        &mut x11_rel_anchor,
                        &mut router,
                        || {
                            let conn_io = conn.clone();
                            execute_cancelable_x11_live_op(
                                &mut x11_io,
                                move || {
                                    let res = XprotoExt::ungrab_pointer(
                                        conn_io.as_ref(),
                                        x11rb::CURRENT_TIME,
                                    )
                                    .map_err(|e| e.to_string())
                                    .and_then(|_| conn_io.flush().map_err(|e| e.to_string()));
                                    ((), res)
                                },
                                &mut mod_tracker,
                                || {
                                    if let Some(ref sess) = active_session {
                                        sess.handle.notify_focus_lost();
                                    }
                                },
                                &emitter,
                                &mut x11_connection_lost,
                                &mut exit_fallback_detail,
                                &cancel,
                            )
                        },
                    );
                    if !matches!(ungrab_out, X11LiveOpOutcome::Ok(())) {
                        break;
                    }
                    let _ = router.on_disconnect();
                    let failed_launch = active_session.take().map(|failed| {
                        let launch = (*failed.launch).clone();
                        teardown_failed_session_for_error_card(failed, &session_slot, &rt_handle);
                        launch
                    });
                    let mut scheduled_compat = false;
                    if !was_connected
                        && !compat_h264_fallback_used
                        && pending_retry.is_none()
                        && is_codec_setup_compat_error(&code, &message)
                    {
                        let base_launch =
                            failed_launch.unwrap_or_else(|| launch_template.clone());
                        if let Some(compat_launch) =
                            prepare_h264_compat_launch_for_presenter(base_launch, &presenter)
                        {
                            compat_h264_fallback_used = true;
                            hud.show_fatal_error(code.clone(), message.clone(), now);
                            hud.set_fatal_error_retrying(true);
                            pending_retry = Some(PendingSessionAttempt::spawn_prebound(
                                compat_launch,
                                session_slot.clone(),
                                emitter.clone(),
                                cancel.clone(),
                                rt_handle.clone(),
                                None,
                            ));
                            scheduled_compat = true;
                        }
                    }
                    if !scheduled_compat {
                        hud.show_fatal_error(code, message, now);
                    }
                    dirty = true;
                }
            }
            if let Some(confined) = pointer_clip_request2
                && active_session.is_some()
            {
                host_wants_pointer_clip = confined;
            }
            if gpu_fallback_requested2 {
                if screen_root_depth < 24 {
                    let msg = format!(
                        "GPU fallback requires >= 24 bpp X11 display depth (got {screen_root_depth} bpp)"
                    );
                    emitter.emit(&ViewerStdoutEvent::error("unsupported_display_depth", &msg));
                    fatal_present_error = Some(msg);
                    exit_fallback_detail = "unsupported_display_depth";
                    cancel.cancel();
                    break;
                }
                presenter.switch_to_software();
                launch_template.set_gpu_context_only(presenter.gpu_decode_context());
                gpu_present_errors = 0;
                if let Some(ref sess) = active_session {
                    sess.handle.rebind_gpu_context(GpuDecodeContext::None);
                    sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                }
                dirty = true;
            }
            if cancel.is_cancelled() {
                break;
            }

            if dirty {
                let hud_packet = hud.build_render_packet();
                let (hud_ox, hud_oy) = hud.surface_origin();
                let mut fallback_needed = false;

                match &mut presenter {
                    ActivePresenter::Gpu(gpu) => match gpu.render(Some(&hud_packet)) {
                        PresenterRenderOutcome::Presented { present_ms: ms } => {
                            ewma_present_ms(
                                &mut present_ms,
                                Duration::from_secs_f64((ms / 1000.0).max(0.0)),
                            );
                            dirty = false;
                        }
                        PresenterRenderOutcome::DeviceLost { new_ctx } => {
                            warn!(
                                "GPU presenter reported DeviceLost; rebinding decoder context & requesting keyframe"
                            );
                            launch_template.set_gpu_context_only(new_ctx.clone());
                            if let Some(ref sess) = active_session {
                                sess.handle.rebind_gpu_context(new_ctx);
                                sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                            }
                            dirty = false;
                        }
                        PresenterRenderOutcome::FallbackToCpu(reason) => {
                            warn!(%reason, "GPU presenter requested CPU fallback");
                            fallback_needed = true;
                        }
                    },
                    ActivePresenter::Software(sw) if screen_root_depth >= 24 => {
                        let t0 = Instant::now();
                        let w = cur_w as usize;
                        let h = cur_h as usize;
                        scratch_xrgb.resize(w * h, 0);
                        sw.blit_scaled_xrgb(&mut scratch_xrgb, cur_w as u32, cur_h as u32);
                        composite_hud_over_xrgb(
                            &mut scratch_xrgb,
                            cur_w as u32,
                            cur_h as u32,
                            &hud_packet,
                            hud_ox,
                            hud_oy,
                        );
                        scratch_bgrx.resize(w * h * 4, 0);
                        for (px, dst) in scratch_xrgb.iter().zip(scratch_bgrx.chunks_exact_mut(4))
                        {
                            dst[0] = (*px & 0xFF) as u8;
                            dst[1] = ((*px >> 8) & 0xFF) as u8;
                            dst[2] = ((*px >> 16) & 0xFF) as u8;
                            dst[3] = 0xFF;
                        }
                        let buf = std::mem::take(&mut scratch_bgrx);
                        let conn_io = conn.clone();
                        let cancel_io = cancel.clone();
                        match execute_cancelable_x11_live_op(
                            &mut x11_io,
                            move || {
                                let res = present_x11_bgrx_strips(
                                    conn_io.as_ref(),
                                    win_id,
                                    gc_id,
                                    cur_w,
                                    cur_h,
                                    screen_root_depth,
                                    &buf,
                                    &cancel_io,
                                );
                                (buf, res)
                            },
                            &mut mod_tracker,
                            || {
                                if let Some(ref sess) = active_session {
                                    sess.handle.notify_focus_lost();
                                }
                            },
                            &emitter,
                            &mut x11_connection_lost,
                            &mut exit_fallback_detail,
                            &cancel,
                        ) {
                            X11LiveOpOutcome::Ok(returned_buf) => {
                                scratch_bgrx = returned_buf;
                                ewma_present_ms(&mut present_ms, t0.elapsed());
                                dirty = false;
                            }
                            X11LiveOpOutcome::FlushError(_) | X11LiveOpOutcome::Cancelled => {
                                break;
                            }
                        }
                    }
                    ActivePresenter::Software(_) => {
                        let msg = format!(
                            "X11 display root depth {screen_root_depth} bpp is below required 24 bpp for software presentation"
                        );
                        emitter.emit(&ViewerStdoutEvent::error("unsupported_display_depth", &msg));
                        fatal_present_error = Some(msg);
                        exit_fallback_detail = "unsupported_display_depth";
                        cancel.cancel();
                        break;
                    }
                }

                if fallback_needed {
                    if screen_root_depth < 24 {
                        let msg = format!(
                            "GPU fallback requires >= 24 bpp X11 display depth (got {screen_root_depth} bpp)"
                        );
                        emitter.emit(&ViewerStdoutEvent::error("unsupported_display_depth", &msg));
                        fatal_present_error = Some(msg);
                        exit_fallback_detail = "unsupported_display_depth";
                        cancel.cancel();
                        break;
                    }
                    presenter.switch_to_software();
                    launch_template.set_gpu_context_only(presenter.gpu_decode_context());
                    if let Some(ref sess) = active_session {
                        sess.handle.rebind_gpu_context(GpuDecodeContext::None);
                        sess.handle.enqueue_control(ControlOutMsg::Keyframe);
                    }
                    dirty = true;
                }
            }

            if cancel.is_cancelled() {
                break;
            }
            let sleep_now = Instant::now();
            let sleep_dur = match hud.next_wakeup_deadline(sleep_now) {
                Some(dl) => dl
                    .saturating_duration_since(sleep_now)
                    .min(Duration::from_millis(8)),
                None => Duration::from_millis(8),
            };
            x11_io.sleep_or_cancel(sleep_dur);
        }

        if let Some(pending) = pending_retry.take() {
            pending.cancel_now();
        }
        hotkey_grab.set_enabled(false);
        ime_adapter.set_ime_enabled(false);

        let exit_deadline = exit_tracker.exit_deadline();
        let was_cancelled = cancel.is_cancelled();
        if was_cancelled && !x11_window_close_requested && exit_fallback_detail == "exited" {
            exit_fallback_detail = "parent_eof";
        }
        let final_res = finalize_optional_session_within_deadline(
            &mut active_session,
            &session_slot,
            &rt_handle,
            &emitter,
            present_ms,
            exit_fallback_detail,
            exit_deadline,
        );
        let _ = run_x11_teardown_within_deadline(
            exit_deadline,
            was_cancelled || cancel.is_cancelled() || x11_connection_lost || x11_window_destroyed,
            move || {
                let _ = XprotoExt::ungrab_pointer(conn.as_ref(), x11rb::CURRENT_TIME);
                let _ = XprotoExt::ungrab_keyboard(conn.as_ref(), x11rb::CURRENT_TIME);
                let _ = XprotoExt::destroy_window(conn.as_ref(), win_id);
                let _ = conn.flush();
            },
        );
        if let Some(err) = fatal_present_error {
            Err(anyhow::anyhow!("{err}"))
        } else if x11_connection_lost && final_res.is_ok() {
            Err(anyhow::anyhow!("X11 display connection lost"))
        } else {
            final_res
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_rc_viewer_core::clipboard::{ClipboardSessionRegistry, InMemoryClipboardBridge};
    use meshharbor_rc_viewer_core::input_state::{
        EscapeHotkey, InputFocusState, InputStateMachine,
    };

    #[test]
    fn x11_evdev_hid_mapping_and_independent_left_right_modifier_tracking_trigger_escape_hotkey() {
        // X11 evdev keycodes = linux_evdev + 8:
        // LeftCtrl = 29 + 8 = 37 -> HID 224, RightCtrl = 97 + 8 = 105 -> HID 228
        // LeftShift = 42 + 8 = 50 -> HID 225, RightShift = 54 + 8 = 62 -> HID 229
        // LeftAlt = 56 + 8 = 64 -> HID 226
        // Q = 16 + 8 = 24 -> HID 20
        assert_eq!(x11_keycode_to_hid(37), Some(224));
        assert_eq!(x11_keycode_to_hid(105), Some(228));
        assert_eq!(x11_keycode_to_hid(50), Some(225));
        assert_eq!(x11_keycode_to_hid(62), Some(229));
        assert_eq!(x11_keycode_to_hid(64), Some(226));
        assert_eq!(x11_keycode_to_hid(24), Some(20));
        assert_eq!(x11_keycode_to_hid(38), Some(4)); // 'A' = evdev 30 + 8 = 38

        // Left & right physical modifiers track independently: releasing Left Ctrl while
        // Right Ctrl stays held MUST preserve MOD_CTRL!
        let mut tracker = ModifierKeyTracker::new();
        assert_eq!(tracker.on_key(224, true), MOD_CTRL);
        assert_eq!(tracker.on_key(228, true), MOD_CTRL);
        assert_eq!(tracker.on_key(224, false), MOD_CTRL);
        assert_eq!(tracker.on_key(228, false), 0);

        assert_eq!(tracker.on_key(225, true), MOD_SHIFT);
        assert_eq!(tracker.on_key(229, true), MOD_SHIFT);
        assert_eq!(tracker.on_key(229, false), MOD_SHIFT);
        assert_eq!(tracker.on_key(225, false), 0);

        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        sm.on_focus_gained();
        sm.on_enter_fullscreen();

        for kc in [37u8, 50, 64] {
            let hid = x11_keycode_to_hid(kc).unwrap();
            let mods = tracker.on_key(hid, true);
            let tr = sm.on_key_event(hid, true, mods);
            assert!(!tr.escaped_capture);
            assert_eq!(tr.outbound.len(), 1);
        }
        assert_eq!(tracker.mask(), MOD_CTRL | MOD_SHIFT | MOD_ALT);

        // Press 'Q' while Ctrl+Alt+Shift held -> intercepts locally and releases all 3 held modifiers!
        let q_hid = x11_keycode_to_hid(24).unwrap();
        let esc = sm.on_key_event(q_hid, true, tracker.mask());
        assert!(esc.escaped_capture);
        assert_eq!(sm.state(), InputFocusState::Focused);
        assert_eq!(esc.outbound.len(), 3);
        assert!(sm.held_keys().is_empty());
        // Releasing 'Q' MUST be suppressed locally (never forwarded to remote)!
        assert!(sm.on_key_event(q_hid, false, tracker.mask()).outbound.is_empty());
    }

    #[tokio::test]
    async fn window_clipboard_sync_applies_remote_without_echo_survives_backpressure_and_handles_a_b_a() {
        let bridge = Arc::new(InMemoryClipboardBridge::new());
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut handle) = registry.register("agent-clip");
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let cancel = CancellationToken::new();

        let sync = WindowClipboardSync::start(
            bridge.clone(),
            tx.clone(),
            guard.clone(),
            true,
            cancel.clone(),
            &tokio::runtime::Handle::current(),
        );

        // 1. Remote text written to OS bridge must NOT echo back to outbound channel!
        sync.apply_remote_text("remote-hello\r\nline2");
        sync.wait_idle(Duration::from_secs(1));
        assert_eq!(bridge.current().as_deref(), Some("remote-hello\nline2"));
        assert_eq!(bridge.write_count(), 1);

        tokio::time::sleep(Duration::from_millis(320)).await;
        assert!(
            handle.rx.try_recv().is_err(),
            "remote clipboard write must not echo back"
        );

        // 2. Genuine local edit on OS bridge MUST be picked up and forwarded!
        bridge.set_local("copy-A\r\n");
        let ev = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv())
            .await
            .expect("watcher should forward local clipboard edit")
            .expect("channel open");
        match ev {
            ClipboardOutboundEvent::WriteText { text, .. } => {
                assert_eq!(text, "copy-A\n");
                assert!(handle.accept_local_change(&text));
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // 3. Remote applies "copy-B", then user copies "copy-A" again -> MUST NOT be suppressed!
        sync.apply_remote_text("copy-B");
        sync.wait_idle(Duration::from_secs(1));
        handle.note_remote_applied("copy-B");
        bridge.set_local("copy-A\n");
        let ev2 = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv())
            .await
            .expect("A -> B -> A local copy must be forwarded")
            .expect("channel open");
        match ev2 {
            ClipboardOutboundEvent::WriteText { text, .. } => {
                assert_eq!(text, "copy-A\n");
                assert!(handle.should_send_local(&text));
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // 4. Fill outbound channel to capacity to simulate backpressure -> watcher MUST coalesce
        //    & retry once drained instead of exiting permanently!
        for i in 0..64 {
            let _ = tx.try_send_checked(ClipboardOutboundEvent::ReadRequest { req_id: i });
        }
        bridge.set_local("coalesced-under-backpressure");
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(guard.is_active(), "watcher must NOT exit on channel Full backpressure");
        // Drain channel -> coalesced local update arrives automatically!
        while handle.rx.try_recv().is_ok() {}
        let ev3 = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv())
            .await
            .expect("watcher must deliver retained copy after backpressure clears")
            .expect("channel open");
        match ev3 {
            ClipboardOutboundEvent::WriteText { text, .. } => {
                assert_eq!(text, "coalesced-under-backpressure");
            }
            other => panic!("unexpected event: {other:?}"),
        }

        cancel.cancel();
        drop(sync);
        assert!(!guard.is_active());
    }

    #[test]
    fn failed_remote_clipboard_write_does_not_commit_applied_digest_and_worker_never_holds_lock_across_os_call() {
        struct BlockingFailingBridge {
            cur: parking_lot::Mutex<Option<String>>,
            delay: Duration,
        }
        impl ClipboardBridge for BlockingFailingBridge {
            fn read_text(&self) -> meshharbor_rc_viewer_core::Result<Option<String>> {
                Ok(self.cur.lock().clone())
            }
            fn write_text(&self, _text: &str) -> meshharbor_rc_viewer_core::Result<()> {
                std::thread::sleep(self.delay);
                Err(ViewerError::Clipboard("simulated OS write failure".into()))
            }
        }

        let bridge = Arc::new(BlockingFailingBridge {
            cur: parking_lot::Mutex::new(Some("initial".into())),
            delay: Duration::from_millis(120),
        });
        let registry = ClipboardSessionRegistry::new();
        let (tx, _handle) = registry.register("agent-fail-write");
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let cancel = CancellationToken::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sync = WindowClipboardSync::start(
            bridge,
            tx,
            guard,
            true,
            cancel.clone(),
            rt.handle(),
        );
        // Wait briefly for initial digest snapshot to finish.
        std::thread::sleep(Duration::from_millis(30));
        let before = sync.state.lock().unwrap().applied_digest.clone();

        // P2 #19: apply_remote_text MUST return immediately without blocking UI thread
        // AND state mutex MUST stay unlocked while bridge.write_text sleeps 120ms!
        let t0 = Instant::now();
        sync.apply_remote_text("failed-remote-text");
        assert!(
            t0.elapsed() < Duration::from_millis(30),
            "apply_remote_text must not block UI thread during slow OS write"
        );
        std::thread::sleep(Duration::from_millis(20));
        // Trying to acquire state mutex while OS write is sleeping MUST succeed immediately!
        assert!(
            sync.state.try_lock().is_ok(),
            "shared clipboard mutex must NOT be held across blocking OS write_text"
        );

        sync.wait_idle(Duration::from_secs(2));
        let after = sync.state.lock().unwrap().applied_digest.clone();
        assert_eq!(
            before, after,
            "applied_digest must NOT advance to failed remote digest when bridge.write_text fails"
        );

        // R3-P1-10: rollback_failed_local_digest clears matching applied_digest so
        // local clipboard text is never permanently suppressed after terminal retry failure!
        if let Some(ref d) = after {
            sync.rollback_failed_local_digest(d);
            assert!(sync.state.lock().unwrap().applied_digest.is_none());
        }
        cancel.cancel();
    }

    #[test]
    fn terminal_lifecycle_events_are_drained_even_when_cancel_is_already_set() {
        // R3-P1-13 regression test!
        use std::io::Write;
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct BufWriter(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let emitter = StdoutEmitter::from_writer(BufWriter(shared.clone()));
        let (ev_tx, mut ev_rx) = meshharbor_rc_viewer_core::session::ViewerEventSender::channel();
        let cancel = CancellationToken::new();

        // Simulate session publishing Error + Closed AND immediately cancelling the root token!
        ev_tx.send_lifecycle(ViewerEvent::Error {
            code: "half_open_silence_timeout".into(),
            message: "no media".into(),
        });
        ev_tx.send_lifecycle(ViewerEvent::State {
            state: ViewerState::Closed,
            detail: "half_open_silence_timeout".into(),
        });
        cancel.cancel();

        // Even though `cancel.is_cancelled() == true`, draining lifecycle events emits BOTH
        // the Error and the real Closed reason, and marks `has_emitted_closed() == true` so
        // `main.rs` NEVER overwrites it with generic `"exited"`!
        assert!(cancel.is_cancelled());
        drain_all_lifecycle_events(&mut ev_rx, &emitter, None, None);
        assert!(emitter.has_queued_closed());
        emitter
            .finish_and_flush(Duration::from_millis(500))
            .expect("flush must succeed");
        assert!(emitter.has_emitted_closed());

        let output = String::from_utf8(shared.lock().clone()).unwrap();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event"], "error");
        assert_eq!(lines[0]["code"], "half_open_silence_timeout");
        assert_eq!(lines[1]["event"], "state");
        assert_eq!(lines[1]["state"], "closed");
        assert_eq!(lines[1]["detail"], "half_open_silence_timeout");
    }

    #[test]
    fn final_lifecycle_drain_is_unbounded_past_1024_backlog_and_flushes_real_closed_reason() {
        // R4-P1-15 regression test: > 1,024 queued lifecycle events MUST NOT truncate the
        // genuine terminal Closed reason or fall back to "exited"!
        use std::io::Write;
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct BufWriter(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let emitter = StdoutEmitter::from_writer(BufWriter(shared.clone()));
        let (ev_tx, mut ev_rx) = meshharbor_rc_viewer_core::session::ViewerEventSender::channel();

        // Enqueue 1,500 non-terminal lifecycle events ahead of the terminal Error + Closed!
        for i in 0..1500u32 {
            ev_tx.send_lifecycle(ViewerEvent::State {
                state: ViewerState::Connected,
                detail: format!("backlog-{i}"),
            });
        }
        ev_tx.send_lifecycle(ViewerEvent::Error {
            code: "video_stream_stalled".into(),
            message: "no frames".into(),
        });
        ev_tx.send_lifecycle(ViewerEvent::State {
            state: ViewerState::Closed,
            detail: "video_stream_stalled".into(),
        });
        drop(ev_tx);

        // Unbounded drain + synchronous flush BEFORE exit delivers the genuine Closed reason
        // and NEVER substitutes the "exited" fallback!
        drain_and_flush_terminal_events(&mut ev_rx, &emitter, None, None, "exited")
            .expect("terminal Closed flush must succeed");
        assert!(emitter.has_emitted_closed());

        let output = String::from_utf8(shared.lock().clone()).unwrap();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let closed_lines: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|v| v["event"] == "state" && v["state"] == "closed")
            .collect();
        assert_eq!(closed_lines.len(), 1);
        assert_eq!(closed_lines[0]["detail"], "video_stream_stalled");
        assert!(
            lines
                .iter()
                .any(|v| v["event"] == "error" && v["code"] == "video_stream_stalled"),
            "terminal error behind >1024 backlog must be preserved and flushed"
        );
    }

    #[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
    #[test]
    fn r5_p1_04_x11_connection_loss_and_destroy_notify_release_held_inputs_and_cancel() {
        use x11rb::protocol::Event as XEvent;
        use x11rb::protocol::xproto::DestroyNotifyEvent;

        let our_win: u32 = 42;
        let other_win: u32 = 99;

        // 1. Ok(None) is an empty event queue -> NOT an error!
        assert!(matches!(
            x11_backend::classify_x11_poll::<&str>(Ok(None), our_win),
            x11_backend::X11PollOutcome::Empty
        ));

        // 2. Err(_) is X11 connection loss (strictly distinct from Ok(None))!
        assert!(matches!(
            x11_backend::classify_x11_poll(Err("x11 connection reset"), our_win),
            x11_backend::X11PollOutcome::ConnectionLost(ref msg) if msg == "x11 connection reset"
        ));

        // 3. DestroyNotify for OUR window triggers WindowDestroyed; other windows do NOT!
        let destroy_ours = XEvent::DestroyNotify(DestroyNotifyEvent {
            response_type: 17,
            sequence: 1,
            event: our_win,
            window: our_win,
        });
        assert!(matches!(
            x11_backend::classify_x11_poll::<&str>(Ok(Some(destroy_ours)), our_win),
            x11_backend::X11PollOutcome::WindowDestroyed
        ));

        let destroy_other = XEvent::DestroyNotify(DestroyNotifyEvent {
            response_type: 17,
            sequence: 2,
            event: our_win,
            window: other_win,
        });
        assert!(matches!(
            x11_backend::classify_x11_poll::<&str>(Ok(Some(destroy_other)), our_win),
            x11_backend::X11PollOutcome::Event(_)
        ));

        // 4. Verify FocusLost immediately releases held keys & clears heartbeat held_keys!
        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        let mut mod_tracker = ModifierKeyTracker::new();
        sm.on_focus_gained();
        let mods = mod_tracker.on_key(224, true);
        let _ = sm.on_key_event(224, true, mods);
        let _ = sm.on_key_event(4, true, mods);
        assert_eq!(sm.held_keys().len(), 2);

        // Simulate X11 ConnectionLost / WindowDestroyed handler:
        mod_tracker.clear();
        let focus_lost = sm.on_focus_lost();
        assert_eq!(focus_lost.outbound.len(), 2);
        assert!(sm.held_keys().is_empty());
        let hb = sm.next_heartbeat(1_000).expect("heartbeat");
        match hb {
            meshharbor_rc_viewer_core::datachannels::InputMsg::Heartbeat { held_keys, .. } => {
                assert!(
                    held_keys.is_none(),
                    "R5-P1-04: held-key heartbeats must stop immediately after X11 loss/destroy"
                );
            }
            other => panic!("expected Heartbeat, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn r5_p1_10_ui_clipboard_watcher_clears_pending_local_on_a_b_a_under_backpressure() {
        // R5-P1-10 regression test: when local OS clipboard transitions A (synced) ->
        // B (buffered in pending_local under channel Full backpressure) -> A (matches
        // applied_digest), `pending_local` MUST be cleared so obsolete B NEVER flushes
        // once channel capacity frees up!
        let bridge = Arc::new(InMemoryClipboardBridge::new());
        bridge.write_text("A").unwrap();
        let reg = ClipboardSessionRegistry::new();
        let (tx, mut handle) = reg.register("agent-r5-p1-10");
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let cancel = CancellationToken::new();

        let _sync = WindowClipboardSync::start(
            bridge.clone(),
            tx.clone(),
            guard,
            true,
            cancel.clone(),
            &tokio::runtime::Handle::current(),
        );

        // Wait for startup snapshot ("A" -> applied_digest = sha256("A")).
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Saturate outbound clipboard channel completely (`TrySendError::Full`).
        for i in 0..128u64 {
            let _ = tx.try_send_checked(ClipboardOutboundEvent::ReadRequest { req_id: i });
        }

        // User copies B while channel is full -> watcher buffers B in `pending_local`.
        bridge.write_text("B").unwrap();
        tokio::time::sleep(Duration::from_millis(320)).await;

        // User copies A again BEFORE channel frees -> `current_digest == applied_digest`
        // MUST clear `pending_local`!
        bridge.write_text("A").unwrap();
        tokio::time::sleep(Duration::from_millis(320)).await;

        // Now free all channel capacity and wait 2 poll intervals -> obsolete B MUST NEVER be sent!
        while handle.rx.try_recv().is_ok() {}
        let leaked = tokio::time::timeout(Duration::from_millis(600), handle.rx.recv()).await;
        assert!(
            leaked.is_err(),
            "R5-P1-10: obsolete B must NEVER flush after local clipboard returned to A under backpressure, got {leaked:?}"
        );
        cancel.cancel();
    }

    #[test]
    fn r5_p1_12_finalize_viewer_shutdown_propagates_error_and_emits_non_ordinary_closed_reason() {
        // R5-P1-12 regression test: shutdown errors MUST propagate Err AND emit a
        // non-ordinary `"shutdown_error: ..."` Closed reason + `error(shutdown_error)`
        // (suppressing any ordinary `"cancelled"`/`"exited"` Closed detail)!
        use std::io::Write;
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct BufWriter(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let emitter = StdoutEmitter::from_writer(BufWriter(shared.clone()));
        let (ev_tx, mut ev_rx) = meshharbor_rc_viewer_core::session::ViewerEventSender::channel();
        // Simulate an ordinary Closed("cancelled") sitting in the queue when shutdown_and_wait fails.
        ev_tx.send_lifecycle(ViewerEvent::State {
            state: ViewerState::Closed,
            detail: "cancelled".into(),
        });
        drop(ev_tx);

        let res = finalize_viewer_shutdown(
            Err(ViewerError::Timeout("shutdown release flush timed out".into())),
            &mut ev_rx,
            &emitter,
            None,
            None,
            "exited",
        );
        assert!(
            res.is_err(),
            "R5-P1-12: shutdown_and_wait error must propagate Err to main.rs for non-zero exit code"
        );
        assert!(emitter.has_emitted_closed());

        let output = String::from_utf8(shared.lock().clone()).unwrap();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            lines
                .iter()
                .any(|v| v["event"] == "error" && v["code"] == "shutdown_error"),
            "R5-P1-12: shutdown failure must emit structured shutdown_error event: {lines:?}"
        );
        let closed_lines: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|v| v["event"] == "state" && v["state"] == "closed")
            .collect();
        assert_eq!(closed_lines.len(), 1);
        let detail = closed_lines[0]["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("shutdown_error:"),
            "R5-P1-12: Closed detail must be non-ordinary shutdown_error reason, got {detail:?}"
        );
    }

    #[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
    #[test]
    fn r6_p1_04_x11_flush_failures_at_map_and_escape_hotkey_emit_focus_lost_and_cancel() {
        // R6-P1-04 regression test:
        // Shared X11 flush-error handler (used by initial window-map flush, escape-hotkey
        // ungrab flush, and presentation blit flush) MUST clear `mod_tracker`, emit
        // `FocusLost`, emit `x11_connection_lost`, set flags, and cancel immediately!
        use std::io::Write;
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct BufWriter(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let emitter = StdoutEmitter::from_writer(BufWriter(shared.clone()));
        let mut mod_tracker = ModifierKeyTracker::new();
        mod_tracker.on_key(224, true); // Left Ctrl
        mod_tracker.on_key(225, true); // Left Shift
        assert_ne!(mod_tracker.mask(), 0);

        let mut focus_lost_called = false;
        let mut x11_connection_lost = false;
        let mut exit_fallback_detail = "exited";
        let cancel = CancellationToken::new();

        x11_backend::handle_x11_flush_failure(
            "broken X11 socket during escape-hotkey ungrab flush",
            &mut mod_tracker,
            || {
                focus_lost_called = true;
            },
            &emitter,
            &mut x11_connection_lost,
            &mut exit_fallback_detail,
            &cancel,
        );

        assert_eq!(mod_tracker.mask(), 0, "R6-P1-04: modifiers must be cleared");
        assert!(focus_lost_called, "R6-P1-04: FocusLost must be emitted on X11 flush failure");
        assert!(x11_connection_lost);
        assert_eq!(exit_fallback_detail, "x11_connection_lost");
        assert!(cancel.is_cancelled(), "R6-P1-04: cancel must trigger immediately on flush failure");

        emitter.finish_and_flush(Duration::from_millis(200)).unwrap();
        let output = String::from_utf8(shared.lock().clone()).unwrap();
        assert!(
            output.contains("\"code\":\"x11_connection_lost\"")
                && output.contains("escape-hotkey ungrab flush"),
            "R6-P1-04: structured x11_connection_lost error must be emitted, got {output}"
        );
    }

    #[tokio::test]
    async fn r6_p1_08_remote_apply_barrier_suppresses_stale_os_poll_until_remote_written_then_resumes() {
        // R6-P1-08 regression test:
        // 1. OS clipboard initially contains stale local text `"stale-pre-apply"`.
        // 2. Coordinator receives newer remote text `"remote-winner"` -> increments
        //    `remote_clipboard_pending_seq` BEFORE advancing `clipboard_epoch`, while UI has
        //    not yet processed `ViewerEvent::ClipboardText`.
        // 3. Multiple local watcher poll ticks execute while `pending_seq > applied_seq` ->
        //    stale OS text MUST be suppressed (NEVER read/stamped with the new epoch!).
        // 4. UI calls `sync.apply_remote_text("remote-winner")` -> worker writes to OS bridge,
        //    updates `applied_digest`, and advances `remote_clipboard_applied_seq`.
        // 5. Subsequent poll does NOT echo `"remote-winner"`, and a genuine later local copy
        //    `"fresh-local-after-remote"` IS forwarded cleanly with the new epoch!
        let bridge = Arc::new(InMemoryClipboardBridge::new());
        bridge.set_local("initial-synced");
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut handle) = registry.register("agent-r6-p1-08-ui");
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let cancel = CancellationToken::new();

        let sync = WindowClipboardSync::start(
            bridge.clone(),
            tx.clone(),
            guard,
            true,
            cancel.clone(),
            &tokio::runtime::Handle::current(),
        );
        // Let startup snapshot capture "initial-synced".
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Place stale unsent local text in OS clipboard right before coordinator receives remote!
        bridge.set_local("stale-pre-apply");

        // Coordinator raises remote-apply barrier BEFORE advancing `clipboard_epoch`!
        let pending_seq = handle.begin_remote_apply();
        assert_eq!(pending_seq, 1);
        handle.note_remote_applied("remote-winner");
        assert_eq!(handle.clipboard_epoch(), 1);
        assert!(tx.remote_apply_pending());

        // Wait past > 1 full poll interval (LOCAL_CLIPBOARD_POLL_INTERVAL = 250 ms) BEFORE UI
        // calls `apply_remote_text` -> stale OS text MUST NOT be forwarded!
        tokio::time::sleep(Duration::from_millis(360)).await;
        assert!(
            handle.rx.try_recv().is_err(),
            "R6-P1-08: stale pre-apply OS text must NEVER be polled or stamped with new epoch while remote apply is pending"
        );
        assert!(tx.remote_apply_pending());

        // Now UI applies the remote text -> OS bridge receives "remote-winner" and barrier opens!
        sync.apply_remote_text("remote-winner");
        sync.wait_idle(Duration::from_secs(1));
        assert_eq!(bridge.current().as_deref(), Some("remote-winner"));
        assert!(!tx.remote_apply_pending());
        assert_eq!(tx.remote_clipboard_applied_seq(), 1);

        // Next poll must NOT echo "remote-winner" back!
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert!(
            handle.rx.try_recv().is_err(),
            "R6-P1-08: newly applied remote text must not echo back"
        );

        // Genuine new local copy after remote apply MUST be forwarded cleanly at epoch 1!
        bridge.set_local("fresh-local-after-remote");
        let (ev_epoch, ev) = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv_with_epoch())
            .await
            .expect("R6-P1-08: watcher must resume cleanly after remote apply completes")
            .expect("channel open");
        assert_eq!(ev_epoch, 1);
        match ev {
            ClipboardOutboundEvent::WriteText { text, .. } => {
                assert_eq!(text, "fresh-local-after-remote");
            }
            other => panic!("unexpected clipboard event: {other:?}"),
        }

        cancel.cancel();
    }

    #[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
    #[tokio::test]
    async fn r6_p1_09_x11_cancel_before_and_during_stalled_startup_and_teardown_respects_450ms_sla() {
        // R6-P1-09 regression test:
        // 1. Combined budget invariant: shutdown + stdout flush <= PARENT_DEATH_EXIT_BUDGET (450 ms).
        assert!(
            WINDOW_SHUTDOWN_WAIT + STDOUT_FINAL_FLUSH_TIMEOUT <= PARENT_DEATH_EXIT_BUDGET,
            "combined shutdown + flush budget must fit inside 450 ms exit SLA"
        );

        let rt_handle = tokio::runtime::Handle::current();

        // 2. Pre-cancelled token immediately short-circuits X11 startup without running op!
        let pre_cancel = CancellationToken::new();
        pre_cancel.cancel();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_bg = ran.clone();
        let pre_out = x11_backend::run_blocking_cancelable(
            &pre_cancel,
            None,
            &rt_handle,
            move || {
                ran_bg.store(true, Ordering::Release);
                42u32
            },
        );
        assert_eq!(pre_out, x11_backend::CancelableOpOutcome::Cancelled);
        assert!(
            !ran.load(Ordering::Acquire),
            "R6-P1-09: pre-cancelled startup must not execute blocking X11 setup"
        );

        // 3. Stalled synchronous X11 startup (e.g. hung `intern_atom().reply()` sleeping 5s)
        //    aborts promptly on parent-death cancel strictly inside the 450 ms SLA!
        let mid_cancel = CancellationToken::new();
        let c_trig = mid_cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            c_trig.cancel();
        });
        let t0 = Instant::now();
        let mid_out = x11_backend::run_blocking_cancelable(
            &mid_cancel,
            None,
            &rt_handle,
            || {
                std::thread::sleep(Duration::from_secs(5));
                99u32
            },
        );
        let startup_abort_elapsed = t0.elapsed();
        assert_eq!(mid_out, x11_backend::CancelableOpOutcome::Cancelled);
        assert!(
            startup_abort_elapsed < Duration::from_millis(120),
            "R6-P1-09: stalled X11 startup must abort immediately on cancel (took {startup_abort_elapsed:?})"
        );

        // 4. Stalled final X11 teardown flush (5s hang):
        //    (a) Skipped with ~0 ms delay when `skip_flush == true` (cancel/parent-death);
        //    (b) Strictly capped inside remaining 450 ms budget when `skip_flush == false`;
        //    (c) Skipped with ~0 ms delay when 450 ms budget is already exhausted!
        let t_skip = Instant::now();
        let skipped = x11_backend::run_x11_teardown_within_budget(
            t_skip,
            PARENT_DEATH_EXIT_BUDGET,
            true,
            || std::thread::sleep(Duration::from_secs(5)),
        );
        assert!(!skipped);
        assert!(
            t_skip.elapsed() < Duration::from_millis(20),
            "R6-P1-09: cancelled teardown must skip blocking X11 flush immediately"
        );

        let t_cap = Instant::now();
        let completed = x11_backend::run_x11_teardown_within_budget(
            t_cap,
            PARENT_DEATH_EXIT_BUDGET,
            false,
            || std::thread::sleep(Duration::from_secs(5)),
        );
        assert!(!completed);
        assert!(
            t_cap.elapsed() < Duration::from_millis(100),
            "R6-P1-09: hung final X11 flush must remain strictly bounded inside 450 ms SLA (took {:?})",
            t_cap.elapsed()
        );

        let t_exhausted = Instant::now() - Duration::from_millis(450);
        let t_check = Instant::now();
        let exhausted = x11_backend::run_x11_teardown_within_budget(
            t_exhausted,
            PARENT_DEATH_EXIT_BUDGET,
            false,
            || std::thread::sleep(Duration::from_secs(5)),
        );
        assert!(!exhausted);
        assert!(
            t_check.elapsed() < Duration::from_millis(20),
            "R6-P1-09: teardown with exhausted 450 ms budget must skip X11 flush immediately"
        );
    }

    #[tokio::test]
    async fn r7_p1_01_transient_remote_clipboard_write_failure_recovers_via_backoff_and_resumes_local_sync() {
        // R7-P1-01 (a) regression test:
        // 1. Coordinator raises shared remote-apply barrier (`pending_seq = 1`) and advances
        //    `clipboard_epoch = 1` while stale local text sits in the OS clipboard.
        // 2. First 2 `bridge.write_text()` calls fail transiently; worker retains & retries with
        //    bounded exponential backoff (40 ms -> 100 ms) while keeping the barrier raised so
        //    stale pre-remote OS text is NEVER broadcast back.
        // 3. 3rd `bridge.write_text()` attempt succeeds -> OS bridge gets remote text,
        //    `applied_digest` commits, `remote_clipboard_applied_seq` advances to 1 (barrier clears).
        // 4. Subsequent poll does NOT echo remote text, and a genuine later local copy transmits
        //    cleanly at `epoch == 1`!
        use std::sync::atomic::AtomicUsize;

        struct TransientFailBridge {
            cur: parking_lot::Mutex<Option<String>>,
            failures_remaining: AtomicUsize,
            write_attempts: AtomicUsize,
            attempt_times: parking_lot::Mutex<Vec<Instant>>,
        }
        impl ClipboardBridge for TransientFailBridge {
            fn read_text(&self) -> meshharbor_rc_viewer_core::Result<Option<String>> {
                Ok(self.cur.lock().clone())
            }
            fn write_text(&self, text: &str) -> meshharbor_rc_viewer_core::Result<()> {
                self.write_attempts.fetch_add(1, Ordering::AcqRel);
                self.attempt_times.lock().push(Instant::now());
                let prev = self.failures_remaining.load(Ordering::Acquire);
                if prev > 0
                    && self
                        .failures_remaining
                        .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    return Err(ViewerError::Clipboard("transient OS clipboard lock".into()));
                }
                *self.cur.lock() = Some(text.to_string());
                Ok(())
            }
        }

        let bridge = Arc::new(TransientFailBridge {
            cur: parking_lot::Mutex::new(Some("initial-synced".into())),
            failures_remaining: AtomicUsize::new(2),
            write_attempts: AtomicUsize::new(0),
            attempt_times: parking_lot::Mutex::new(Vec::new()),
        });
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut handle) = registry.register("agent-r7-p1-01-transient");
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let cancel = CancellationToken::new();

        let sync = WindowClipboardSync::start(
            bridge.clone(),
            tx.clone(),
            guard.clone(),
            true,
            cancel.clone(),
            &tokio::runtime::Handle::current(),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Place stale unsent local text in OS clipboard right before coordinator receives remote!
        *bridge.cur.lock() = Some("stale-pre-remote".into());

        // Coordinator raises barrier BEFORE advancing clipboard_epoch.
        assert_eq!(handle.begin_remote_apply(), 1);
        handle.note_remote_applied("remote-after-retry");
        assert_eq!(handle.clipboard_epoch(), 1);
        assert!(tx.remote_apply_pending());

        // Trigger remote write -> fails twice (40ms, 100ms backoff), succeeds on attempt 3!
        sync.apply_remote_text("remote-after-retry");
        sync.wait_idle(Duration::from_secs(2));

        assert_eq!(
            bridge.write_attempts.load(Ordering::Acquire),
            3,
            "R7-P1-01: expected 1 initial + 2 backoff retries before succeeding"
        );
        {
            let times = bridge.attempt_times.lock();
            assert_eq!(times.len(), 3);
            assert!(
                times[1].duration_since(times[0]) >= Duration::from_millis(30),
                "R7-P1-01: first retry must observe ~40 ms backoff"
            );
            assert!(
                times[2].duration_since(times[1]) >= Duration::from_millis(80),
                "R7-P1-01: second retry must observe ~100 ms backoff"
            );
        }
        assert_eq!(bridge.cur.lock().as_deref(), Some("remote-after-retry"));
        assert_eq!(tx.remote_clipboard_applied_seq(), 1);
        assert!(!tx.remote_apply_pending());
        assert!(
            handle.rx.try_recv().is_err(),
            "R7-P1-01: stale pre-remote text must NEVER transmit while retrying"
        );

        // Next poll must NOT echo "remote-after-retry".
        tokio::time::sleep(Duration::from_millis(320)).await;
        assert!(
            handle.rx.try_recv().is_err(),
            "R7-P1-01: recovered remote write must not echo back"
        );

        // Subsequent genuine local copy MUST transmit cleanly at epoch 1!
        *bridge.cur.lock() = Some("fresh-local-after-transient-recovery".into());
        let (ev_epoch, ev) = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv_with_epoch())
            .await
            .expect("R7-P1-01: local clipboard sync must resume after backoff retry succeeds")
            .expect("channel open");
        assert_eq!(ev_epoch, 1);
        match ev {
            ClipboardOutboundEvent::WriteText { text, .. } => {
                assert_eq!(text, "fresh-local-after-transient-recovery");
            }
            other => panic!("unexpected clipboard event: {other:?}"),
        }

        // Verify newer remote write immediately supersedes a retrying failed write AND
        // `cancel` immediately aborts pending retry backoff!
        bridge.failures_remaining.store(1, Ordering::Release);
        assert_eq!(handle.begin_remote_apply(), 2);
        handle.note_remote_applied("remote-old-fail");
        sync.apply_remote_text("remote-old-fail");
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(handle.begin_remote_apply(), 3);
        handle.note_remote_applied("remote-newer-wins");
        sync.apply_remote_text("remote-newer-wins");
        sync.wait_idle(Duration::from_secs(2));
        assert_eq!(bridge.cur.lock().as_deref(), Some("remote-newer-wins"));
        assert_eq!(tx.remote_clipboard_applied_seq(), 3);
        assert!(!tx.remote_apply_pending());

        // Trigger a failing write entering backoff, then fire `cancel` immediately:
        // worker MUST abort backoff without running remaining retries!
        bridge.failures_remaining.store(10, Ordering::Release);
        let attempts_before = bridge.write_attempts.load(Ordering::Acquire);
        assert_eq!(handle.begin_remote_apply(), 4);
        handle.note_remote_applied("remote-cancelled-during-backoff");
        sync.apply_remote_text("remote-cancelled-during-backoff");
        let wait_dl = Instant::now() + Duration::from_secs(1);
        while bridge.write_attempts.load(Ordering::Acquire) == attempts_before
            && Instant::now() < wait_dl
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let attempts_at_cancel = bridge.write_attempts.load(Ordering::Acquire);
        let cancel_t0 = Instant::now();
        cancel.cancel();
        let exit_dl = Instant::now() + Duration::from_millis(150);
        while guard.is_active() && Instant::now() < exit_dl {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            !guard.is_active(),
            "R7-P1-01: cancel must abort pending retry backoff immediately (elapsed {:?})",
            cancel_t0.elapsed()
        );
        assert_eq!(
            bridge.write_attempts.load(Ordering::Acquire),
            attempts_at_cancel,
            "R7-P1-01: no further clipboard write retries may run after cancel"
        );
    }

    #[tokio::test]
    async fn r7_p1_01_terminal_remote_clipboard_write_failure_suppresses_stale_os_and_resumes_new_local_copy() {
        // R7-P1-01 (b) regression test:
        // 1. OS clipboard contains `"stale-pre-remote"` (distinct from initial snapshot).
        // 2. Coordinator raises barrier (`pending_seq = 1`) and advances `clipboard_epoch = 1`.
        // 3. `bridge.write_text()` fails permanently across initial + all 3 backoff retries
        //    (40 ms -> 100 ms -> 200 ms = 4 total attempts).
        // 4. Terminal recovery reads current OS clipboard (`"stale-pre-remote"`), records its
        //    digest into `applied_digest`, and advances `remote_clipboard_applied_seq` to 1!
        // 5. Subsequent poll suppresses `"stale-pre-remote"` (NEVER broadcasts stale local text
        //    over the host's newer clipboard!), while a genuine NEW local copy
        //    `"brand-new-local-copy"` transmits cleanly at `epoch == 1`!
        use std::sync::atomic::AtomicUsize;

        struct AlwaysFailWriteBridge {
            cur: parking_lot::Mutex<Option<String>>,
            write_attempts: AtomicUsize,
        }
        impl ClipboardBridge for AlwaysFailWriteBridge {
            fn read_text(&self) -> meshharbor_rc_viewer_core::Result<Option<String>> {
                Ok(self.cur.lock().clone())
            }
            fn write_text(&self, _text: &str) -> meshharbor_rc_viewer_core::Result<()> {
                self.write_attempts.fetch_add(1, Ordering::AcqRel);
                Err(ViewerError::Clipboard("permanent OS clipboard write error".into()))
            }
        }

        let bridge = Arc::new(AlwaysFailWriteBridge {
            cur: parking_lot::Mutex::new(Some("initial-synced".into())),
            write_attempts: AtomicUsize::new(0),
        });
        let registry = ClipboardSessionRegistry::new();
        let (tx, mut handle) = registry.register("agent-r7-p1-01-terminal");
        let guard = Arc::new(ClipboardWatcherGuard::new());
        let cancel = CancellationToken::new();

        let sync = WindowClipboardSync::start(
            bridge.clone(),
            tx.clone(),
            guard,
            true,
            cancel.clone(),
            &tokio::runtime::Handle::current(),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Place stale pre-remote text on local OS clipboard (different from "initial-synced").
        *bridge.cur.lock() = Some("stale-pre-remote".into());

        // Coordinator raises barrier & advances epoch.
        assert_eq!(handle.begin_remote_apply(), 1);
        handle.note_remote_applied("remote-unwritable");
        assert_eq!(handle.clipboard_epoch(), 1);
        assert!(tx.remote_apply_pending());

        // Remote write fails all 1 + 3 attempts -> terminal recovery runs!
        sync.apply_remote_text("remote-unwritable");
        sync.wait_idle(Duration::from_secs(2));

        assert_eq!(
            bridge.write_attempts.load(Ordering::Acquire),
            1 + REMOTE_WRITE_RETRY_BACKOFFS.len(),
            "R7-P1-01: terminal failure must execute initial + all bounded backoff retries"
        );
        assert_eq!(tx.remote_clipboard_applied_seq(), 1);
        assert!(
            !tx.remote_apply_pending(),
            "R7-P1-01: barrier must clear after terminal recovery so local sync is not permanently disabled"
        );
        assert_eq!(
            sync.state.lock().unwrap().applied_digest.as_deref(),
            Some(clipboard_sha256(b"stale-pre-remote").as_str()),
            "R7-P1-01: terminal recovery must snapshot current OS clipboard digest to suppress stale pre-remote text"
        );

        // Wait past > 1 full poll interval -> stale pre-remote OS text MUST be suppressed!
        tokio::time::sleep(Duration::from_millis(340)).await;
        assert!(
            handle.rx.try_recv().is_err(),
            "R7-P1-01: stale pre-remote OS text must NEVER broadcast back over host's newer clipboard"
        );

        // Genuine NEW local copy MUST transmit cleanly at epoch 1!
        *bridge.cur.lock() = Some("brand-new-local-copy".into());
        let (ev_epoch, ev) = tokio::time::timeout(Duration::from_secs(2), handle.rx.recv_with_epoch())
            .await
            .expect("R7-P1-01: genuine new local copy must synchronize cleanly after terminal recovery")
            .expect("channel open");
        assert_eq!(ev_epoch, 1);
        match ev {
            ClipboardOutboundEvent::WriteText { text, .. } => {
                assert_eq!(text, "brand-new-local-copy");
            }
            other => panic!("unexpected clipboard event: {other:?}"),
        }

        cancel.cancel();
    }

    #[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
    #[tokio::test]
    async fn r7_p1_02_parent_cancel_during_stalled_live_x11_presentation_and_escape_hotkey_exits_within_450ms() {
        // R7-P1-02 (a) regression test:
        // Exercises the full live X11 cancelable path (`ExitDeadlineTracker` + `CancelableIoWorker` +
        // `execute_cancelable_x11_live_op` + `finalize_viewer_shutdown_with_deadline` +
        // `run_x11_teardown_within_deadline`) when parent-death `cancel` fires mid-stall during:
        //   1. Live X11 presentation (`put_image` + `conn.flush()`), AND
        //   2. Live X11 escape-hotkey flush (`ungrab` + `_NET_WM_STATE` + `conn.flush()`).
        // Both MUST break out immediately, emit FocusLost, flush terminal `Closed`, skip hung
        // teardown, and complete end-to-end strictly inside `PARENT_DEATH_EXIT_BUDGET` (< 450 ms)!
        use std::io::Write;

        struct SharedBuf(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let rt_handle = tokio::runtime::Handle::current();

        for scenario in ["stalled_live_presentation", "stalled_escape_hotkey_flush"] {
            let cancel = CancellationToken::new();
            let exit_tracker = ExitDeadlineTracker::start(&cancel, &rt_handle);
            let mut x11_io = x11_backend::CancelableIoWorker::new(
                "mh-test-x11-io",
                cancel.clone(),
                &rt_handle,
            )
            .expect("spawn test x11 io worker");
            let shared_out = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
            let emitter = StdoutEmitter::from_writer(SharedBuf(shared_out.clone()));
            let (ev_tx, mut ev_rx) =
                meshharbor_rc_viewer_core::session::ViewerEventSender::channel();
            let mut mod_tracker = ModifierKeyTracker::new();
            mod_tracker.on_key(224, true);
            let mut focus_lost = false;
            let mut x11_connection_lost = false;
            let mut exit_fallback_detail = "exited";

            // Gate simulating a stalled X11 socket write (5 s stall, released after assertions
            // so worker thread cleans up cleanly during stress runs).
            let stall_gate: Arc<(StdMutex<bool>, Condvar)> =
                Arc::new((StdMutex::new(false), Condvar::new()));
            let stall_bg = stall_gate.clone();
            let op_started = Arc::new(AtomicBool::new(false));
            let op_started_bg = op_started.clone();

            // Parent-death cancel fires 25 ms after the live X11 op stalls.
            let cancel_at = Arc::new(StdMutex::new(None::<Instant>));
            let cancel_at_bg = cancel_at.clone();
            let c_trig = cancel.clone();
            let started_watch = op_started.clone();
            let trig_thread = std::thread::spawn(move || {
                let wait_dl = Instant::now() + Duration::from_secs(1);
                while !started_watch.load(Ordering::Acquire) && Instant::now() < wait_dl {
                    std::thread::sleep(Duration::from_millis(2));
                }
                std::thread::sleep(Duration::from_millis(25));
                *cancel_at_bg.lock().unwrap() = Some(Instant::now());
                c_trig.cancel();
            });

            let outcome = x11_backend::execute_cancelable_x11_live_op(
                &mut x11_io,
                move || {
                    op_started_bg.store(true, Ordering::Release);
                    let mut released = stall_bg.0.lock().unwrap();
                    let dl = Instant::now() + Duration::from_secs(5);
                    while !*released {
                        let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        let (next, res) = stall_bg.1.wait_timeout(released, rem).unwrap();
                        released = next;
                        if res.timed_out() {
                            break;
                        }
                    }
                    ((), Ok(()))
                },
                &mut mod_tracker,
                || focus_lost = true,
                &emitter,
                &mut x11_connection_lost,
                &mut exit_fallback_detail,
                &cancel,
            );

            assert_eq!(
                outcome,
                x11_backend::X11LiveOpOutcome::Cancelled,
                "R7-P1-02 ({scenario}): parent cancel must interrupt stalled live X11 I/O immediately"
            );
            assert!(focus_lost, "R7-P1-02 ({scenario}): FocusLost must fire on cancelled stall");
            assert_eq!(mod_tracker.mask(), 0, "R7-P1-02 ({scenario}): modifiers must clear");
            assert_eq!(exit_fallback_detail, "parent_eof");

            // Now run the complete post-loop exit sequence anchored to ONE shared `exit_deadline`!
            let exit_deadline = exit_tracker.exit_deadline();
            let shutdown_budget = compute_shutdown_wait_budget(exit_deadline);
            assert!(
                shutdown_budget <= WINDOW_SHUTDOWN_WAIT,
                "R7-P1-02 ({scenario}): shutdown budget must stay <= 350 ms"
            );
            // Simulate coordinator completing shutdown + pushing terminal Closed within budget.
            tokio::time::sleep(Duration::from_millis(40)).await;
            ev_tx.send_lifecycle(ViewerEvent::State {
                state: ViewerState::Closed,
                detail: "parent_eof".into(),
            });
            drop(ev_tx);

            let final_res = finalize_viewer_shutdown_with_deadline(
                Ok(()),
                &mut ev_rx,
                &emitter,
                None,
                None,
                exit_fallback_detail,
                exit_deadline,
            );
            assert!(final_res.is_ok(), "R7-P1-02 ({scenario}): finalize failed: {final_res:?}");
            assert!(emitter.has_emitted_closed());

            // Teardown MUST skip blocking flush when cancelled!
            let teardown_ran = x11_backend::run_x11_teardown_within_deadline(
                exit_deadline,
                cancel.is_cancelled(),
                || std::thread::sleep(Duration::from_secs(5)),
            );
            assert!(!teardown_ran);

            let _ = trig_thread.join();
            let cancel_instant = cancel_at.lock().unwrap().expect("cancel fired");
            let total_from_cancel = cancel_instant.elapsed();
            assert!(
                total_from_cancel < PARENT_DEATH_EXIT_BUDGET,
                "R7-P1-02 ({scenario}): complete exit from parent cancel must finish strictly < 450 ms (took {total_from_cancel:?})"
            );

            // Release simulated X11 stall so worker thread exits cleanly.
            {
                let mut g = stall_gate.0.lock().unwrap();
                *g = true;
                stall_gate.1.notify_all();
            }
            drop(x11_io);
        }
    }

    #[tokio::test]
    async fn r7_p1_02_parent_cancel_with_50k_lifecycle_backlog_finishes_within_450ms_and_preserves_closed() {
        // R7-P1-02 (b) regression test:
        // 1. Success shutdown path with 50,000 queued non-terminal lifecycle events + terminal
        //    `Error` + terminal `Closed`: finishes strictly within `<= 450 ms` under ONE shared
        //    `exit_deadline` while preserving genuine `Error` and `Closed` reporting!
        // 2. Failure shutdown path with 50,000 queued non-terminal events + ordinary `Closed`
        //    and only `100 ms` remaining before `exit_deadline` (simulating a full 350 ms
        //    shutdown wait already elapsed): finishes strictly within the remaining budget
        //    while emitting `shutdown_error` and suppressing ordinary `Closed`!
        // 3. Budget-exhausted drain guard: an already-expired `exit_deadline` breaks in < 20 ms!
        use std::io::Write;

        struct SharedBuf(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let rt_handle = tokio::runtime::Handle::current();

        // --- Case 1: Success path with 50,000 non-terminal events + terminal Error + Closed ---
        {
            let cancel = CancellationToken::new();
            let exit_tracker = ExitDeadlineTracker::start(&cancel, &rt_handle);
            let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
            let emitter = StdoutEmitter::from_writer(SharedBuf(shared.clone()));
            let (ev_tx, mut ev_rx) =
                meshharbor_rc_viewer_core::session::ViewerEventSender::channel();

            for i in 0..50_000u32 {
                ev_tx.send_lifecycle(ViewerEvent::State {
                    state: ViewerState::Connected,
                    detail: format!("backlog-{i}"),
                });
            }
            ev_tx.send_lifecycle(ViewerEvent::Error {
                code: "peer_closed".into(),
                message: "remote host closed".into(),
            });
            ev_tx.send_lifecycle(ViewerEvent::State {
                state: ViewerState::Closed,
                detail: "peer_closed".into(),
            });
            drop(ev_tx);

            let t0 = Instant::now();
            cancel.cancel();
            let exit_deadline = exit_tracker.exit_deadline();
            let res = finalize_viewer_shutdown_with_deadline(
                Ok(()),
                &mut ev_rx,
                &emitter,
                None,
                None,
                "exited",
                exit_deadline,
            );
            let elapsed = t0.elapsed();
            assert!(res.is_ok(), "R7-P1-02: 50k backlog success finalize failed: {res:?}");
            assert!(emitter.has_emitted_closed());
            assert!(
                elapsed < PARENT_DEATH_EXIT_BUDGET,
                "R7-P1-02: 50k lifecycle backlog drain + flush must finish strictly <= 450 ms (took {elapsed:?})"
            );

            let output = String::from_utf8(shared.lock().clone()).unwrap();
            let lines: Vec<serde_json::Value> = output
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let closed_lines: Vec<&serde_json::Value> = lines
                .iter()
                .filter(|v| v["event"] == "state" && v["state"] == "closed")
                .collect();
            assert_eq!(closed_lines.len(), 1);
            assert_eq!(
                closed_lines[0]["detail"], "peer_closed",
                "R7-P1-02: genuine Closed reason behind 50k backlog must be preserved"
            );
            assert!(
                lines
                    .iter()
                    .any(|v| v["event"] == "error" && v["code"] == "peer_closed"),
                "R7-P1-02: terminal Error behind 50k backlog must be preserved"
            );
        }

        // --- Case 2: Failure path with 50,000 events and ONLY 100 ms remaining before exit_deadline ---
        {
            let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
            let emitter = StdoutEmitter::from_writer(SharedBuf(shared.clone()));
            let (ev_tx, mut ev_rx) =
                meshharbor_rc_viewer_core::session::ViewerEventSender::channel();

            for i in 0..50_000u32 {
                ev_tx.send_lifecycle(ViewerEvent::State {
                    state: ViewerState::Connected,
                    detail: format!("err-backlog-{i}"),
                });
            }
            ev_tx.send_lifecycle(ViewerEvent::State {
                state: ViewerState::Closed,
                detail: "cancelled".into(),
            });
            drop(ev_tx);

            // Simulate 350 ms shutdown wait already consumed -> exactly 100 ms remaining!
            let t0 = Instant::now();
            let exit_deadline = t0 + STDOUT_FINAL_FLUSH_TIMEOUT;
            let res = finalize_viewer_shutdown_with_deadline(
                Err(ViewerError::Timeout("shutdown timed out".into())),
                &mut ev_rx,
                &emitter,
                None,
                None,
                "exited",
                exit_deadline,
            );
            let elapsed = t0.elapsed();
            assert!(res.is_err(), "R7-P1-02: shutdown error must propagate Err");
            assert!(emitter.has_emitted_closed());
            assert!(
                elapsed <= STDOUT_FINAL_FLUSH_TIMEOUT + Duration::from_millis(20),
                "R7-P1-02: failure drain + flush inside final 100 ms budget took {elapsed:?}"
            );

            let output = String::from_utf8(shared.lock().clone()).unwrap();
            let lines: Vec<serde_json::Value> = output
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert!(
                lines
                    .iter()
                    .any(|v| v["event"] == "error" && v["code"] == "shutdown_error"),
                "R7-P1-02: shutdown_error event must be emitted"
            );
            let closed_lines: Vec<&serde_json::Value> = lines
                .iter()
                .filter(|v| v["event"] == "state" && v["state"] == "closed")
                .collect();
            assert_eq!(closed_lines.len(), 1);
            assert!(
                closed_lines[0]["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with("shutdown_error:"),
                "R7-P1-02: ordinary Closed must be suppressed on shutdown error"
            );
        }

        // --- Case 3: Budget arithmetic & already-expired deadline immediate cutoff ---
        {
            let full_dl = Instant::now() + PARENT_DEATH_EXIT_BUDGET;
            let budget = compute_shutdown_wait_budget(full_dl);
            assert!(budget <= WINDOW_SHUTDOWN_WAIT);
            assert!(budget + STDOUT_FINAL_FLUSH_TIMEOUT <= PARENT_DEATH_EXIT_BUDGET);

            let expired_dl = Instant::now();
            assert_eq!(compute_shutdown_wait_budget(expired_dl), Duration::ZERO);

            let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
            let emitter = StdoutEmitter::from_writer(SharedBuf(shared));
            let (ev_tx, mut ev_rx) =
                meshharbor_rc_viewer_core::session::ViewerEventSender::channel();
            for i in 0..50_000u32 {
                ev_tx.send_lifecycle(ViewerEvent::State {
                    state: ViewerState::Connected,
                    detail: format!("expired-{i}"),
                });
            }
            drop(ev_tx);

            let t0 = Instant::now();
            let _ = drain_lifecycle_events_until(&mut ev_rx, &emitter, None, None, expired_dl, false);
            assert!(
                t0.elapsed() < Duration::from_millis(20),
                "R7-P1-02: already-expired drain deadline must stop immediately (took {:?})",
                t0.elapsed()
            );
        }
    }

    #[test]
    fn fatal_handshake_errors_trigger_error_card_instead_of_silent_exit() {
        // Error close details map to user-visible errors, while normal exits stay clean!
        assert!(classify_closed_detail_as_error("no_common_codec").is_some());
        assert!(classify_closed_detail_as_error("zone_requires_mesh_controller").is_some());
        assert!(classify_closed_detail_as_error("user_denied").is_some());
        assert!(classify_closed_detail_as_error("consent_timeout").is_some());
        assert!(classify_closed_detail_as_error("error").is_some());
        assert!(classify_closed_detail_as_error("cancelled").is_none());
        assert!(classify_closed_detail_as_error("session_ended").is_none());
        assert!(classify_closed_detail_as_error("exited").is_none());
        assert!(classify_closed_detail_as_error("parent_eof").is_none());

        // Interactive GUI mode keeps the window open on FatalError (and emits stdout error
        // without premature `Closed`!).
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct SharedBuf(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let emitter = StdoutEmitter::from_writer(SharedBuf(shared.clone()));
        let mut should_terminate = false;

        // 1. Error followed by Closed("no_common_codec") keeps window on error card without
        //    premature Closed emission!
        emitter.emit(&ViewerStdoutEvent::error(
            "no_common_codec",
            "offered [H264] vs h265",
        ));
        let mut fatal_error: Option<(String, String)> = Some((
            "no_common_codec".into(),
            "offered [H264] vs h265".into(),
        ));
        handle_closed_lifecycle_event(
            "no_common_codec".into(),
            &emitter,
            &mut fatal_error,
            &mut should_terminate,
        );
        assert!(!should_terminate);
        assert_eq!(
            fatal_error.as_ref().map(|(c, _)| c.as_str()),
            Some("no_common_codec")
        );
        assert!(
            !emitter.has_queued_closed(),
            "fatal error displayed in GUI error card must not prematurely emit Closed"
        );
        emitter.flush(Duration::from_millis(200));
        let out = String::from_utf8(shared.lock().clone()).unwrap();
        assert!(out.contains("\"event\":\"error\""));
        assert!(out.contains("\"code\":\"no_common_codec\""));

        // 2. Closed-only `no_common_codec` (as emitted by `rc:terminate` without prior `rc:error`)
        //    also enters FatalError instead of silent Terminate!
        let shared2 = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        let emitter2 = StdoutEmitter::from_writer(SharedBuf(shared2.clone()));
        let mut fatal2 = None;
        let mut term2 = false;
        handle_closed_lifecycle_event(
            "no_common_codec".into(),
            &emitter2,
            &mut fatal2,
            &mut term2,
        );
        assert!(!term2);
        assert_eq!(
            fatal2.as_ref().map(|(c, _)| c.as_str()),
            Some("no_common_codec")
        );
        assert!(!emitter2.has_queued_closed());

        // 3. Clean `Closed("cancelled")` exits normally with `should_terminate == true`.
        let shared3 = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        let emitter3 = StdoutEmitter::from_writer(SharedBuf(shared3));
        let mut fatal3 = None;
        let mut term3 = false;
        handle_closed_lifecycle_event("cancelled".into(), &emitter3, &mut fatal3, &mut term3);
        assert!(term3);
        assert!(fatal3.is_none());
        assert!(emitter3.has_queued_closed());
    }

    #[test]
    fn p1_4_retry_restores_native_focus_syncs_hud_capture_and_notifies_replacement_session() {
        let now = Instant::now();
        let esc = EscapeHotkey::default();
        let mut router = InputRouter::new(esc.clone(), true);
        let mut hotkey_grab = HotkeyGrabController::new(esc.clone(), 0, true, None);
        let mut host_caps = HostInputCaps {
            sas: false,
            mouse_rel: true,
        };
        let mut hud = HudController::new(
            Permissions::VIEW | Permissions::INPUT,
            host_caps,
            esc.display_label.clone(),
            true,
            (1280, 720),
            1.0,
            now,
        );

        // User starts focused; disconnect clears router focus AND fatal error card captures HUD.
        router.on_focus_gained();
        assert!(router.is_focused());
        let _ = router.on_disconnect();
        assert!(!router.is_focused());
        hud.show_fatal_error("transport_disconnected", "dropped", now);
        let _ = router.set_hud_capture(true, true);
        assert!(router.is_hud_capturing());
        // While disconnected/unfocused, keyboard and mouse input are dropped!
        assert!(router.on_key(InputSource::NativeWindow, 4, true, now).is_empty());
        assert!(router.on_mouse_move(0.5, 0.5, 0).is_none());

        // Retry succeeds while the native window is STILL focused (`actual_focused == true`),
        // with cursor away from the top HUD capsule `(640, 400)`.
        let mut notified_focus: Option<bool> = None;
        restore_focus_and_hud_capture_for_replacement_session(
            true,
            (640.0, 400.0),
            Permissions::VIEW | Permissions::INPUT,
            HostInputCaps {
                sas: true,
                mouse_rel: true,
            },
            &mut host_caps,
            &mut hotkey_grab,
            &mut router,
            &mut hud,
            |focused| notified_focus = Some(focused),
            now + Duration::from_millis(50),
        );

        assert_eq!(notified_focus, Some(true));
        assert!(router.is_focused());
        assert!(!router.is_hud_capturing());
        assert!(!hud.has_fatal_error());
        assert!(host_caps.sas);
        // Keyboard & mouse events forward immediately without requiring a focus toggle!
        assert!(
            !router
                .on_key(InputSource::NativeWindow, 4, true, now + Duration::from_millis(60))
                .is_empty()
        );
        assert!(router.on_mouse_move(0.5, 0.5, 0).is_some());

        // Conversely, if the user alt-tabbed away during async Retry (`actual_focused == false`),
        // focus remains off and the replacement session is notified with `false`.
        let mut notified_unfocused: Option<bool> = None;
        restore_focus_and_hud_capture_for_replacement_session(
            false,
            (640.0, 400.0),
            Permissions::VIEW | Permissions::INPUT,
            host_caps,
            &mut host_caps,
            &mut hotkey_grab,
            &mut router,
            &mut hud,
            |focused| notified_unfocused = Some(focused),
            now + Duration::from_millis(100),
        );
        assert_eq!(notified_unfocused, Some(false));
        assert!(!router.is_focused());
        assert!(router.on_mouse_move(0.5, 0.5, 0).is_none());
    }

    #[cfg(all(target_os = "linux", not(feature = "native-window-gtk")))]
    #[test]
    fn p1_5_x11_fatal_error_ungrabs_pointer_before_clearing_confinement_state() {
        let esc = EscapeHotkey::default();
        let mut router = InputRouter::new(esc, true);
        router.on_focus_gained();
        assert!(router.set_pointer_locked(true));

        let mut confined = true;
        let mut anchor = Some((120.0, 240.0));
        let mut ungrab_called = false;
        let out = x11_backend::release_x11_pointer_confinement_with(
            &mut confined,
            &mut anchor,
            &mut router,
            || {
                ungrab_called = true;
                x11_backend::X11LiveOpOutcome::Ok(())
            },
        );
        assert_eq!(out, x11_backend::X11LiveOpOutcome::Ok(()));
        assert!(ungrab_called, "P1-5: native X11 ungrab MUST run before clearing confinement");
        assert!(!confined);
        assert_eq!(anchor, None);
        assert!(!router.is_pointer_locked());

        // When ungrab is cancelled or fails to flush, confinement stays true (never falsely cleared)
        // and the failure outcome propagates so the loop breaks cleanly.
        let mut confined2 = true;
        let mut anchor2 = Some((10.0, 20.0));
        let out2 = x11_backend::release_x11_pointer_confinement_with(
            &mut confined2,
            &mut anchor2,
            &mut router,
            || x11_backend::X11LiveOpOutcome::Cancelled,
        );
        assert_eq!(out2, x11_backend::X11LiveOpOutcome::Cancelled);
        assert!(confined2);
        assert_eq!(anchor2, None);

        // X11 focus resolution helper handles direct match, PointerRoot, and unfocused windows.
        assert!(x11_backend::resolve_x11_focus_state(42, 42, false));
        assert!(x11_backend::resolve_x11_focus_state(1, 42, true));
        assert!(!x11_backend::resolve_x11_focus_state(1, 42, false));
        assert!(!x11_backend::resolve_x11_focus_state(99, 42, true));
        assert!(!x11_backend::resolve_x11_focus_state(0, 42, true));
    }

    #[tokio::test]
    async fn p1_6_async_retry_attempt_is_non_blocking_and_cancels_instantly_on_close_or_parent_eof() {
        use std::io::BufReader;
        use std::io::Cursor;
        use tokio::net::TcpListener;

        // Bind a local listener that accepts TCP connections and intentionally stalls the
        // WebSocket upgrade (simulating a 15-30 s signaling hang!).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stall_server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let raw_grant = format!(
            "{{\"schema_version\":1,\"server_url\":\"http://{addr}\",\"ws_token\":\"tok\",\"tenant_id\":\"65f100000000000000000001\",\"agent_id\":\"65f100000000000000000002\",\"agent_name\":\"StalledHost\",\"permissions\":\"VIEW\"}}\n"
        );
        let mut reader = BufReader::new(Cursor::new(raw_grant.as_bytes()));
        let grant = crate::ipc::read_launch_grant(&mut reader).unwrap();
        let launch = ValidatedViewerLaunch::from_grant(&grant).unwrap();

        struct SinkBuf;
        impl std::io::Write for SinkBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let parent_cancel = CancellationToken::new();
        let session_slot = Arc::new(parking_lot::Mutex::new(None));
        let emitter = StdoutEmitter::from_writer(SinkBuf);
        let woken = Arc::new(AtomicBool::new(false));
        let woken_clone = woken.clone();

        // Spawning a Retry against a stalled signaling server returns immediately (0 ms block!).
        let t0 = Instant::now();
        let mut pending = PendingSessionAttempt::spawn_rebind(
            launch.clone(),
            GpuDecodeContext::None,
            session_slot.clone(),
            emitter.clone(),
            parent_cancel.clone(),
            tokio::runtime::Handle::current(),
            Some(Arc::new(move || woken_clone.store(true, Ordering::Release))),
        );
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "PendingSessionAttempt::spawn_rebind must never block the UI thread"
        );
        // Polling while stalled returns None immediately without blocking!
        assert!(pending.try_poll().is_none());

        // Cancelling on user Close aborts the in-flight attempt instantaneously (< 50 ms)
        // WITHOUT cancelling `parent_cancel`!
        let t_cancel = Instant::now();
        pending.cancel_now();
        assert!(t_cancel.elapsed() < Duration::from_millis(50));
        assert!(!parent_cancel.is_cancelled());

        // Spawning a second Retry and firing parent EOF (`parent_cancel.cancel()`) delivers
        // `ParentCancelled` rapidly (< 250 ms) and triggers the UI wakeup callback!
        woken.store(false, Ordering::Release);
        let woken_clone2 = woken.clone();
        let mut pending2 = PendingSessionAttempt::spawn_rebind(
            launch,
            GpuDecodeContext::None,
            session_slot,
            emitter,
            parent_cancel.clone(),
            tokio::runtime::Handle::current(),
            Some(Arc::new(move || woken_clone2.store(true, Ordering::Release))),
        );
        let t_eof = Instant::now();
        parent_cancel.cancel();
        let outcome = loop {
            if let Some(res) = pending2.try_poll() {
                break res;
            }
            assert!(
                t_eof.elapsed() < Duration::from_millis(400),
                "parent EOF must abort in-flight Retry well within 450 ms SLA"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(matches!(outcome, AsyncSessionAttemptResult::ParentCancelled));
        assert!(woken.load(Ordering::Acquire));

        stall_server.abort();
    }

    #[test]
    fn p1_r2_1_pending_session_attempt_disarms_cancel_on_successful_handoff_and_cancels_abandoned() {
        let parent_cancel = CancellationToken::new();

        // 1. Successful handoff: `try_poll()` extracts `Started(session_cancel)` and disarms
        //    `PendingSessionAttempt` so clearing `pending_retry = None` (Drop) keeps the
        //    replacement session's cancellation token UNCANCELLED!
        let attempt_cancel = parent_cancel.child_token();
        let session_cancel = attempt_cancel.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(AsyncSessionAttemptResult::Started(session_cancel.clone()))
            .ok();
        let mut pending_retry = Some(PendingSessionAttempt::from_parts(attempt_cancel, rx));
        let outcome = pending_retry
            .as_mut()
            .and_then(PendingSessionAttempt::try_poll)
            .expect("completed attempt must deliver Started");
        // Exact native event-loop pattern: clear `pending_retry` immediately after polling!
        drop(pending_retry.take());
        assert!(pending_retry.is_none());
        let handed_off_token = match outcome {
            AsyncSessionAttemptResult::Started(tok) => tok,
            _ => panic!("expected Started outcome"),
        };
        assert!(
            !handed_off_token.is_cancelled(),
            "P1-R2-1: dropping PendingSessionAttempt after Started handoff MUST NOT cancel replacement session"
        );
        assert!(!parent_cancel.is_cancelled());

        // 2. Abandoned in-flight attempt: dropping without `Started` handoff MUST cancel it!
        let abandoned_cancel = parent_cancel.child_token();
        let (_tx2, rx2) =
            tokio::sync::oneshot::channel::<AsyncSessionAttemptResult<CancellationToken>>();
        let pending_abandoned = PendingSessionAttempt::from_parts(abandoned_cancel.clone(), rx2);
        assert!(!abandoned_cancel.is_cancelled());
        drop(pending_abandoned);
        assert!(
            abandoned_cancel.is_cancelled(),
            "P1-R2-1: dropping an in-flight/abandoned PendingSessionAttempt MUST cancel its token"
        );
        assert!(
            !handed_off_token.is_cancelled(),
            "dropping an unrelated abandoned attempt must not affect the live replacement session"
        );

        // 3. Unpolled completed attempt dropped on close/shutdown MUST still cancel its token!
        let unpolled_cancel = parent_cancel.child_token();
        let (tx3, rx3) = tokio::sync::oneshot::channel();
        tx3.send(AsyncSessionAttemptResult::Started(unpolled_cancel.clone()))
            .ok();
        let pending_unpolled = PendingSessionAttempt::from_parts(unpolled_cancel.clone(), rx3);
        drop(pending_unpolled);
        assert!(
            unpolled_cancel.is_cancelled(),
            "dropping an unpolled attempt before ownership transfer must still cancel its token"
        );

        // 4. Parent-EOF cancellation STILL cascades cleanly to the handed-off replacement session!
        parent_cancel.cancel();
        assert!(
            handed_off_token.is_cancelled(),
            "parent cancellation must still cascade to the handed-off replacement session"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p1_r2_2_retry_probe_runs_off_ui_thread_and_cancels_cleanly_while_probe_stalls() {
        use std::io::{BufReader, Cursor};

        struct SinkBuf;
        impl std::io::Write for SinkBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let raw_grant = "{\"schema_version\":1,\"server_url\":\"http://127.0.0.1:9\",\"ws_token\":\"tok\",\"tenant_id\":\"65f100000000000000000001\",\"agent_id\":\"65f100000000000000000002\",\"agent_name\":\"SlowProbeHost\",\"permissions\":\"VIEW\"}\n";
        let mut reader = BufReader::new(Cursor::new(raw_grant.as_bytes()));
        let grant = crate::ipc::read_launch_grant(&mut reader).unwrap();
        let launch = ValidatedViewerLaunch::from_grant(&grant).unwrap();

        let parent_cancel = CancellationToken::new();
        let session_slot = Arc::new(parking_lot::Mutex::new(None));
        let emitter = StdoutEmitter::from_writer(SinkBuf);

        // 1. Stall the decoder capability probe synchronously inside `spawn_blocking`:
        //    spawning Retry MUST return immediately (never blocking the caller/UI thread!),
        //    and Close (`cancel_now`) MUST cancel immediately without waiting for the probe!
        let (probe_entered_tx, probe_entered_rx) = tokio::sync::oneshot::channel();
        let (release_probe_tx, release_probe_rx) = std::sync::mpsc::channel::<()>();
        let t0 = Instant::now();
        let mut pending = PendingSessionAttempt::spawn_with_binder(
            launch.clone(),
            Some((
                GpuDecodeContext::None,
                move |l: &mut ValidatedViewerLaunch, ctx: GpuDecodeContext| {
                    let _ = probe_entered_tx.send(());
                    let _ = release_probe_rx.recv();
                    l.set_gpu_context_only(ctx);
                },
            )),
            session_slot.clone(),
            emitter.clone(),
            parent_cancel.clone(),
            tokio::runtime::Handle::current(),
            None,
        );
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "P1-R2-2: Retry startup MUST return immediately even when decoder probe stalls"
        );
        tokio::time::timeout(Duration::from_secs(2), probe_entered_rx)
            .await
            .expect("probe must begin on spawn_blocking worker")
            .unwrap();
        assert!(pending.try_poll().is_none());

        let t_close = Instant::now();
        pending.cancel_now();
        assert!(
            t_close.elapsed() < Duration::from_millis(50),
            "P1-R2-2: Close/Esc cancel must never block on a stalled decoder probe"
        );
        assert!(!parent_cancel.is_cancelled());

        // 2. Parent EOF during a stalled probe MUST deliver `ParentCancelled` rapidly and
        //    trigger the UI wakeup callback even while the probe thread is STILL blocked!
        let (probe2_entered_tx, probe2_entered_rx) = tokio::sync::oneshot::channel();
        let (release_probe2_tx, release_probe2_rx) = std::sync::mpsc::channel::<()>();
        let woken = Arc::new(AtomicBool::new(false));
        let woken_c = woken.clone();
        let mut pending2 = PendingSessionAttempt::spawn_with_binder(
            launch,
            Some((
                GpuDecodeContext::None,
                move |l: &mut ValidatedViewerLaunch, ctx: GpuDecodeContext| {
                    let _ = probe2_entered_tx.send(());
                    let _ = release_probe2_rx.recv();
                    l.set_gpu_context_only(ctx);
                },
            )),
            session_slot,
            emitter,
            parent_cancel.clone(),
            tokio::runtime::Handle::current(),
            Some(Arc::new(move || woken_c.store(true, Ordering::Release))),
        );
        tokio::time::timeout(Duration::from_secs(2), probe2_entered_rx)
            .await
            .expect("second probe must begin on spawn_blocking worker")
            .unwrap();

        let t_eof = Instant::now();
        parent_cancel.cancel();
        let outcome = loop {
            if let Some(res) = pending2.try_poll() {
                break res;
            }
            assert!(
                t_eof.elapsed() < Duration::from_millis(400),
                "P1-R2-2: parent EOF must deliver ParentCancelled immediately even while probe stalls"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(matches!(outcome, AsyncSessionAttemptResult::ParentCancelled));
        assert!(woken.load(Ordering::Acquire));

        // Unblock both test probe threads so the runtime shuts down cleanly.
        let _ = release_probe_tx.send(());
        let _ = release_probe2_tx.send(());
    }

    #[test]
    fn p1_r2_3_closed_no_common_codec_triggers_one_shot_h264_rtp_compat_downgrade() {
        use std::io::{BufReader, Cursor};

        let raw_grant = "{\"schema_version\":1,\"server_url\":\"https://www.itachi.fans/meshharbor\",\"ws_token\":\"tok\",\"tenant_id\":\"65f100000000000000000001\",\"agent_id\":\"65f100000000000000000002\",\"agent_name\":\"OlderDaemonHost\",\"permissions\":\"VIEW\"}\n";
        let mut reader = BufReader::new(Cursor::new(raw_grant.as_bytes()));
        let grant = crate::ipc::read_launch_grant(&mut reader).unwrap();
        let mut launch = ValidatedViewerLaunch::from_grant(&grant).unwrap();
        // Simulate an implicit zero-flag HEVC DataChannel launch against an older daemon.
        launch.config.preferred_transport = Some("data-channel-hevc".to_string());
        launch.config.browser_caps = vec![
            "h265".to_string(),
            "h264".to_string(),
            "ext:lossless-tiles".to_string(),
        ];

        // Older daemon sent `Terminate { reason: "error", limit: Some("no_common_codec") }`,
        // which `rc-viewer-core::session` preserves as `ViewerState::Closed { detail: "no_common_codec" }`.
        let (code, message) = classify_closed_detail_as_error("no_common_codec")
            .expect("no_common_codec must classify as a fatal error");
        assert!(
            is_codec_setup_compat_error(&code, &message),
            "P1-R2-3: preserved no_common_codec detail must match is_codec_setup_compat_error"
        );
        let presenter = ActivePresenter::Software(RgbaCompositor::new());
        let compat_launch = prepare_h264_compat_launch_for_presenter(launch, &presenter)
            .expect("P1-R2-3: implicit DC-HEVC launch must downgrade to H.264 RTP compat");
        assert_eq!(compat_launch.config.preferred_transport, None);
        assert!(
            compat_launch
                .config
                .browser_caps
                .iter()
                .any(|c| c.eq_ignore_ascii_case("h264"))
        );
        assert!(
            !compat_launch
                .config
                .browser_caps
                .iter()
                .any(|c| c.eq_ignore_ascii_case("h265"))
        );
        // Bounded 1-shot: an already-downgraded H.264 RTP launch does NOT downgrade again.
        assert!(
            prepare_h264_compat_launch_for_presenter(compat_launch, &presenter).is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn p1_7_and_p1_8_gpu_fallback_rebinds_retry_launch_and_software_propagates_rejections() {
        use std::io::{BufReader, Cursor};
        use meshharbor_rc_viewer_core::decode::{
            ColorRange, ColorSpace, DecodedFrameBacking, DmaBufSurfaceLease, PixelLayout,
            RawPixelFormat, RawPlaneView,
        };
        use meshharbor_rc_viewer_core::{HudRenderPacket, PresentedFrameSummary};

        struct MockGpuPresenter {
            stream_gen: u64,
            resets: u32,
        }
        impl CoreVideoPresenter for MockGpuPresenter {
            fn gpu_decode_context(&self) -> GpuDecodeContext {
                GpuDecodeContext::EglDmaBuf {
                    supported_modifiers: Arc::new(Vec::new()),
                }
            }
            fn present_frame(&mut self, frame: &DecodedVideoFrame) -> PresenterStepOutcome {
                if frame.stream_gen < self.stream_gen {
                    return PresenterStepOutcome::DroppedStaleGeneration {
                        expected: self.stream_gen,
                        got: frame.stream_gen,
                    };
                }
                self.stream_gen = frame.stream_gen;
                PresenterStepOutcome::Accepted
            }
            fn apply_lossless_tiles(&mut self, _batch: &LosslessTileBatch) {}
            fn update_cursor(&mut self, _msg: CursorMsg) {}
            fn set_scaling_mode(&mut self, _mode: ScalingMode) {}
            fn resize(&mut self, _w: u32, _h: u32, _s: f64) {}
            fn render(&mut self, _hud: Option<&HudRenderPacket>) -> PresenterRenderOutcome {
                PresenterRenderOutcome::Presented { present_ms: 0.1 }
            }
            fn summary(&self) -> PresentedFrameSummary {
                PresentedFrameSummary {
                    stream_gen: self.stream_gen,
                    ..Default::default()
                }
            }
        }
        impl SessionResettablePresenter for MockGpuPresenter {
            fn reset_for_new_session(&mut self) {
                self.stream_gen = 0;
                self.resets += 1;
            }
        }

        let raw_grant = r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"GpuBox","permissions":"VIEW"}
"#;
        let mut r = BufReader::new(Cursor::new(raw_grant.as_bytes()));
        let grant = crate::ipc::read_launch_grant(&mut r).unwrap();
        let launch_template = ValidatedViewerLaunch::from_grant(&grant).unwrap();
        let parent_cancel = CancellationToken::new();
        let attempt_cancel = parent_cancel.child_token();
        let rt_handle = tokio::runtime::Handle::current();

        // 1. Start on GPU presenter -> async cancelable bind attaches live GPU decode context.
        let mut presenter = ActivePresenter::Gpu(Box::new(MockGpuPresenter {
            stream_gen: 3,
            resets: 0,
        }));
        let initial_launch = bind_gpu_context_cancelable(
            launch_template.clone(),
            presenter.gpu_decode_context(),
            &parent_cancel,
            &attempt_cancel,
            &rt_handle,
            ValidatedViewerLaunch::bind_gpu_context,
        )
        .await
        .unwrap();
        assert!(initial_launch.options.gpu_context.is_gpu_enabled());

        // 2. Session-boundary reset clears `stream_gen` fence (`3 -> 0`) on GPU presenter!
        presenter.reset_for_new_session();
        let rgba = [0u8, 255, 0, 255].repeat(4 * 4);
        let gen1_cpu = DecodedVideoFrame::from_raw_planes(
            RawPixelFormat::Rgba,
            ColorSpace::Bt709,
            ColorRange::Full,
            4,
            4,
            1000,
            &[RawPlaneView {
                data: &rgba,
                offset: 0,
                stride: 16,
            }],
        )
        .unwrap()
        .with_stream_gen(1);
        assert_eq!(presenter.present_frame(&gen1_cpu), PresenterStepOutcome::Accepted);

        // 3. Mid-session fallback to software presenter: async Retry MUST rebind launch
        //    to `GpuDecodeContext::None` instead of reusing the obsolete GPU context (`P1-8`)!
        presenter.switch_to_software();
        assert!(!presenter.is_gpu());
        let retry_launch = bind_gpu_context_cancelable(
            initial_launch,
            presenter.gpu_decode_context(),
            &parent_cancel,
            &attempt_cancel,
            &rt_handle,
            ValidatedViewerLaunch::bind_gpu_context,
        )
        .await
        .unwrap();
        assert!(
            !retry_launch.options.gpu_context.is_gpu_enabled(),
            "P1-8: Retry after GPU->software fallback must rebind launch to GpuDecodeContext::None"
        );

        // 4. Software wrapper MUST propagate BOTH GPU-backing errors and stale-generation
        //    drops instead of discarding them and returning `Accepted` (`P1-8`)!
        let gen2_cpu = gen1_cpu.clone().with_stream_gen(2);
        assert_eq!(presenter.present_frame(&gen2_cpu), PresenterStepOutcome::Accepted);
        assert_eq!(
            presenter.present_frame(&gen1_cpu),
            PresenterStepOutcome::DroppedStaleGeneration {
                expected: 2,
                got: 1,
            }
        );

        let lease = DmaBufSurfaceLease::new(
            u32::from_le_bytes(*b"NV12"),
            0,
            4,
            4,
            0,
            0,
            4,
            4,
            Vec::new(),
            Vec::new(),
            None,
        );
        let gpu_only_frame = DecodedVideoFrame::from_gpu_backing(
            4,
            4,
            PixelLayout::Nv12,
            ColorSpace::Bt709,
            ColorRange::Limited,
            2000,
            0,
            DecodedFrameBacking::DmaBuf(lease),
        )
        .with_stream_gen(2);
        assert!(
            matches!(
                presenter.present_frame(&gpu_only_frame),
                PresenterStepOutcome::Error(_)
            ),
            "P1-8: ActivePresenter::Software must propagate GPU-backing Error instead of Accepted"
        );

        // 5. After `reset_for_new_session()`, ActivePresenter::Software accepts gen=1 again (`P1-7`)!
        presenter.reset_for_new_session();
        assert_eq!(presenter.dimensions(), (0, 0));
        assert_eq!(presenter.present_frame(&gen1_cpu), PresenterStepOutcome::Accepted);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p1_r3_1_initial_startup_is_non_blocking_while_decoder_stalls_and_cancels_on_close_esc_or_parent_eof()
    {
        use std::io::{BufReader, Cursor};

        struct SinkBuf;
        impl std::io::Write for SinkBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // Verify `Esc` key cancellation predicate used by BOTH `tao_backend` and `x11_backend`
        // during non-blocking initial startup before `active_session` is installed.
        assert!(is_initial_startup_cancel_key(41, true));
        assert!(!is_initial_startup_cancel_key(41, false));
        assert!(!is_initial_startup_cancel_key(40, true));

        let raw_grant = "{\"schema_version\":1,\"server_url\":\"http://127.0.0.1:9\",\"ws_token\":\"tok\",\"tenant_id\":\"65f100000000000000000001\",\"agent_id\":\"65f100000000000000000002\",\"agent_name\":\"InitialStartupStallHost\",\"permissions\":\"VIEW\"}\n";
        let mut reader = BufReader::new(Cursor::new(raw_grant.as_bytes()));
        let grant = crate::ipc::read_launch_grant(&mut reader).unwrap();
        let launch = ValidatedViewerLaunch::from_grant(&grant).unwrap();

        let parent_cancel = CancellationToken::new();
        let session_slot = Arc::new(parking_lot::Mutex::new(None));
        let emitter = StdoutEmitter::from_writer(SinkBuf);

        // 1. Initial startup enters the UI loop asynchronously without blocking while
        //    decoder probing/init stalls, and cancels instantaneously on Close / `Esc`
        //    without cancelling `parent_cancel`!
        let (probe_entered_tx, probe_entered_rx) = tokio::sync::oneshot::channel();
        let (release_probe_tx, release_probe_rx) = std::sync::mpsc::channel::<()>();
        let t0 = Instant::now();
        let mut initial_attempt = PendingSessionAttempt::spawn_with_binder(
            launch.clone(),
            Some((
                GpuDecodeContext::None,
                move |l: &mut ValidatedViewerLaunch, ctx: GpuDecodeContext| {
                    let _ = probe_entered_tx.send(());
                    let _ = release_probe_rx.recv();
                    l.set_gpu_context_only(ctx);
                },
            )),
            session_slot.clone(),
            emitter.clone(),
            parent_cancel.clone(),
            tokio::runtime::Handle::current(),
            None,
        );
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "P1-R3-1: initial startup MUST return immediately into the UI event loop even while decoder init stalls"
        );
        tokio::time::timeout(Duration::from_secs(2), probe_entered_rx)
            .await
            .expect("initial startup decoder probe must run on spawn_blocking worker")
            .unwrap();
        assert!(initial_attempt.try_poll().is_none());

        let t_close = Instant::now();
        initial_attempt.cancel_now();
        assert!(
            t_close.elapsed() < Duration::from_millis(50),
            "P1-R3-1: Close / Esc during stalled initial startup must cancel instantaneously"
        );
        assert!(!parent_cancel.is_cancelled());

        // 2. Parent EOF during stalled initial startup delivers `ParentCancelled`
        //    immediately and triggers the UI wakeup callback!
        let (probe2_entered_tx, probe2_entered_rx) = tokio::sync::oneshot::channel();
        let (release_probe2_tx, release_probe2_rx) = std::sync::mpsc::channel::<()>();
        let woken = Arc::new(AtomicBool::new(false));
        let woken_c = woken.clone();
        let mut initial_attempt2 = PendingSessionAttempt::spawn_with_binder(
            launch,
            Some((
                GpuDecodeContext::None,
                move |l: &mut ValidatedViewerLaunch, ctx: GpuDecodeContext| {
                    let _ = probe2_entered_tx.send(());
                    let _ = release_probe2_rx.recv();
                    l.set_gpu_context_only(ctx);
                },
            )),
            session_slot,
            emitter,
            parent_cancel.clone(),
            tokio::runtime::Handle::current(),
            Some(Arc::new(move || woken_c.store(true, Ordering::Release))),
        );
        tokio::time::timeout(Duration::from_secs(2), probe2_entered_rx)
            .await
            .expect("second initial startup probe must enter spawn_blocking worker")
            .unwrap();

        let t_eof = Instant::now();
        parent_cancel.cancel();
        let outcome = loop {
            if let Some(res) = initial_attempt2.try_poll() {
                break res;
            }
            assert!(
                t_eof.elapsed() < Duration::from_millis(400),
                "P1-R3-1: parent EOF must abort stalled initial startup within 450 ms SLA"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        assert!(matches!(outcome, AsyncSessionAttemptResult::ParentCancelled));
        assert!(woken.load(Ordering::Acquire));

        let _ = release_probe_tx.send(());
        let _ = release_probe2_tx.send(());
    }
}
