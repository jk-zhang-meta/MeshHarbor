// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Platform-native IME adapter (`Windows Imm32 + SetWindowSubclass`, `macOS NSTextInputClient/TSM`,
//! `Linux X11 XIM/compose guard`), exact wheel polarity converters, relative-mouse sub-pixel
//! accumulator, Windows extended scan-code & AltGr normalizer, and the single deduplicated
//! [`InputRouter`] for `meshharbor-viewer`.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use meshharbor_rc_viewer_core::datachannels::{InputMsg, MouseButton, WheelMode};
use meshharbor_rc_viewer_core::input_state::EscapeHotkey;
#[cfg(test)]
use meshharbor_rc_viewer_core::input_state::MOD_ALT;
use parking_lot::Mutex;

use crate::window::{ModifierKeyTracker, hid_modifier_bit};

/// Deduplication window between low-level OS hotkey hook events and native window
/// keyboard events so a single physical key press never double-fires on the remote host.
pub const HOOK_WINDOW_DEDUP_WINDOW: Duration = Duration::from_millis(30);
/// Deduplication window between Win32 subclass `GCS_RESULTSTR` and `tao` `ReceivedImeText`.
pub const IME_COMMIT_DEDUP_WINDOW: Duration = Duration::from_millis(50);
/// Maximum timestamp gap for pairing Windows synthetic AltGr `LCtrl` + `RAlt`.
pub const ALTGR_PAIR_WINDOW: Duration = Duration::from_millis(20);
/// Maximum UTF-8 bytes forwarded in a single `InputMsg::KeyText` message (strictly < 4096 B).
pub const MAX_KEY_TEXT_CHUNK_BYTES: usize = 1024;
/// Windows synthetic `VK_LCONTROL` scan code emitted by European AltGr keyboards.
#[allow(dead_code)]
pub const WIN32_SCANCODE_ALTGR_SYNTHETIC_LCTRL: u16 = 0x021D;

/// Origin of a keyboard transition submitted to [`InputRouter`].
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSource {
    /// Delivered by the native window event loop (`tao` or `x11rb`).
    NativeWindow,
    /// Intercepted directly by the low-level OS system hotkey grabber.
    OsHotkeyHook,
}

/// Origin of a committed IME text string (used to deduplicate ONLY across opposite
/// sources, e.g. Win32 subclass `GCS_RESULTSTR` vs `tao` `ReceivedImeText`, so rapid
/// identical same-source commits like "哈哈" are NEVER dropped!).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImeCommitSource {
    PlatformAdapter,
    WindowImeText,
}

/// Platform IME composition lifecycle events.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImeEvent {
    StartComposition,
    Preedit(String),
    Commit {
        text: String,
        source: ImeCommitSource,
    },
    EndComposition,
}

/// Outbound actions produced by [`InputRouter`] after applying escape-hatch priority,
/// HUD capture suspension, IME preedit suppression, hook/window deduplication, and
/// AltGr normalization.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum InputRouterAction {
    SendKey {
        hid_code: u32,
        down: bool,
        mods: u8,
    },
    SendText {
        text: String,
    },
    SendMouseMove {
        x: f32,
        y: f32,
        mon: u8,
    },
    SendMouseButton {
        btn: MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    },
    SendMouseRel {
        dx: i32,
        dy: i32,
    },
    SendMouseWheel {
        dx: f32,
        dy: f32,
        mode: WheelMode,
    },
    /// Un-interceptable escape hotkey (`Ctrl+Alt+Shift+Q`) fired locally:
    /// unlock pointer, disable hotkey grab, exit fullscreen, release all held inputs.
    EscapeTriggered,
    /// Local HUD keyboard focus shortcut (`Ctrl+Alt+Shift+H`) toggled.
    ToggleHudFocus,
    /// Guaranteed release of all currently held keys & mouse buttons (blur, HUD capture,
    /// escape, or disconnect).
    ReleaseAll {
        keys: Vec<u32>,
        buttons: Vec<MouseButton>,
    },
}

// ────────────────────────────────────────────────────────────────────────────
// Exact Wheel Polarity Conversion (Locked to `enigo_backend.rs:1178`)
// ────────────────────────────────────────────────────────────────────────────

/// Convert a `tao::event::MouseScrollDelta::LineDelta(x, y)` into MeshHarbor wire
/// [`InputMsg::MouseWheel`] deltas matching `agents/meshharbord/src/input/enigo_backend.rs:1178`:
/// - Wire `dy > 0.0` = scroll **DOWN** (content moves up)
/// - Wire `dy < 0.0` = scroll **UP**
/// - Wire `dx > 0.0` = scroll **RIGHT**
/// - Wire `dx < 0.0` = scroll **LEFT**
///
/// In `tao 0.35.3`: `LineDelta(x, y)` uses `y > 0` = forward/UP and `x > 0` = rightwards
/// (both Windows `WM_MOUSEWHEEL`/`WM_MOUSEHWHEEL` and macOS `scrollingDeltaX * -1.0`),
/// so vertical `y` is negated and horizontal `x` is preserved.
#[inline]
pub fn tao_line_delta_to_wire(x: f32, y: f32) -> Option<(f32, f32, WheelMode)> {
    if !x.is_finite() || !y.is_finite() {
        return None;
    }
    let dx = normalize_signed_zero(x);
    let dy = normalize_signed_zero(-y);
    if dx == 0.0 && dy == 0.0 {
        return None;
    }
    Some((dx, dy, WheelMode::Line))
}

/// Convert a `tao::event::MouseScrollDelta::PixelDelta(PhysicalPosition { x, y })` divided
/// by window HiDPI `scale_factor` into logical pixel deltas matching `enigo_backend.rs:1178`
/// (`dy > 0.0` = scroll DOWN, `dx > 0.0` = scroll RIGHT).
#[allow(dead_code)]
#[inline]
pub fn tao_pixel_delta_to_wire(
    phys_x: f64,
    phys_y: f64,
    scale_factor: f64,
) -> Option<(f32, f32, WheelMode)> {
    if !phys_x.is_finite() || !phys_y.is_finite() {
        return None;
    }
    let scale = if scale_factor.is_finite() && scale_factor > 0.01 {
        scale_factor
    } else {
        1.0
    };
    let dx = normalize_signed_zero((phys_x / scale) as f32);
    let dy = normalize_signed_zero(-(phys_y / scale) as f32);
    if !dx.is_finite() || !dy.is_finite() || (dx == 0.0 && dy == 0.0) {
        return None;
    }
    Some((dx, dy, WheelMode::Pixel))
}

/// Convert an X11 core wheel button press (`4`=Up, `5`=Down, `6`=Left, `7`=Right)
/// into MeshHarbor wire [`InputMsg::MouseWheel`] deltas (`dy > 0` = DOWN, `dx > 0` = RIGHT).
#[inline]
pub fn x11_button_to_wheel(detail: u8) -> Option<(f32, f32, WheelMode)> {
    match detail {
        4 => Some((0.0, -1.0, WheelMode::Line)), // Scroll UP
        5 => Some((0.0, 1.0, WheelMode::Line)),  // Scroll DOWN
        6 => Some((-1.0, 0.0, WheelMode::Line)), // Scroll LEFT
        7 => Some((1.0, 0.0, WheelMode::Line)),  // Scroll RIGHT
        _ => None,
    }
}

/// Accumulator for high-resolution X11 smooth scroll deltas (e.g. touchpad / XI2 valuators)
/// normalizing into finite wire `WheelMode::Pixel` or `WheelMode::Line` messages.
#[allow(dead_code)]
#[derive(Debug, Default, Clone)]
pub struct X11SmoothScrollAccumulator {
    rem_x: f64,
    rem_y: f64,
}

#[allow(dead_code)]
impl X11SmoothScrollAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.rem_x = 0.0;
        self.rem_y = 0.0;
    }

    /// Push fractional smooth scroll deltas in DOM polarity (`dy > 0` DOWN, `dx > 0` RIGHT)
    /// and emit a `WheelMode::Pixel` delta once magnitude reaches >= 1.0 logical pixel.
    pub fn push_pixel(&mut self, dx: f64, dy: f64) -> Option<(f32, f32, WheelMode)> {
        if !dx.is_finite() || !dy.is_finite() {
            return None;
        }
        self.rem_x += dx;
        self.rem_y += dy;
        let out_x = self.rem_x.trunc();
        let out_y = self.rem_y.trunc();
        if out_x == 0.0 && out_y == 0.0 {
            return None;
        }
        self.rem_x -= out_x;
        self.rem_y -= out_y;
        Some((
            normalize_signed_zero(out_x as f32),
            normalize_signed_zero(out_y as f32),
            WheelMode::Pixel,
        ))
    }
}

#[inline]
fn normalize_signed_zero(v: f32) -> f32 {
    if v == 0.0 { 0.0 } else { v }
}

// ────────────────────────────────────────────────────────────────────────────
// Relative Mouse Sub-Pixel Residual Accumulator
// ────────────────────────────────────────────────────────────────────────────

/// Sub-pixel `f64` residual accumulator converting `DeviceEvent::MouseMotion` deltas into
/// lossless integer `InputMsg::MouseRel { dx, dy }` steps without dropping micro-movements.
#[derive(Debug, Default, Clone)]
pub struct RelativeMouseAccumulator {
    rem_x: f64,
    rem_y: f64,
}

#[allow(dead_code)]
impl RelativeMouseAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.rem_x = 0.0;
        self.rem_y = 0.0;
    }

    /// Accumulate a raw relative mouse delta `(dx, dy)` and emit integer pixel steps when
    /// at least one axis reaches `|delta| >= 1.0`. Non-finite inputs are ignored safely.
    pub fn accumulate(&mut self, dx: f64, dy: f64) -> Option<(i32, i32)> {
        if !dx.is_finite() || !dy.is_finite() {
            return None;
        }
        self.rem_x += dx;
        self.rem_y += dy;
        let ix = self.rem_x.trunc().clamp(i32::MIN as f64, i32::MAX as f64) as i32;
        let iy = self.rem_y.trunc().clamp(i32::MIN as f64, i32::MAX as f64) as i32;
        if ix == 0 && iy == 0 {
            return None;
        }
        self.rem_x -= f64::from(ix);
        self.rem_y -= f64::from(iy);
        if self.rem_x.abs() < 1e-9 {
            self.rem_x = 0.0;
        }
        if self.rem_y.abs() < 1e-9 {
            self.rem_y = 0.0;
        }
        Some((ix, iy))
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Windows Extended Scan Codes (`LLKHF_EXTENDED`) & AltGr Filtering
// ────────────────────────────────────────────────────────────────────────────

/// Map a Windows Set 1 hardware scan code + `LLKHF_EXTENDED` (`0x01`) flag to a canonical
/// USB HID Usage Page 0x07 key code matching `meshharbord`.
///
/// Crucially distinguishes extended vs non-extended scan codes (`LCtrl`/`RCtrl`,
/// `LAlt`/`RAlt`, `Enter`/`NumpadEnter`, `Slash`/`NumpadDivide`, `Numpad*`/`PrintScreen`,
/// Numpad digits vs Navigation/Arrow cluster, `LWin`/`RWin`/`ContextMenu`).
/// Returns `None` for the synthetic Windows AltGr `LCtrl` sentinel (`0x021D`).
#[allow(dead_code)]
pub fn win32_scancode_to_hid(scan_code: u16, extended: bool) -> Option<u32> {
    if scan_code == WIN32_SCANCODE_ALTGR_SYNTHETIC_LCTRL {
        return None;
    }
    let sc = scan_code & 0x00FF;
    if extended {
        return match sc {
            0x1C => Some(88),  // NumpadEnter
            0x1D => Some(228), // ControlRight
            0x35 => Some(84),  // NumpadDivide
            0x36 => Some(229), // ShiftRight (some drivers tag RShift extended)
            0x37 => Some(70),  // PrintScreen
            0x38 => Some(230), // AltRight (AltGr)
            0x45 => Some(83),  // NumLock (in WH_KEYBOARD_LL, NumLock carries LLKHF_EXTENDED)
            0x47 => Some(74),  // Home
            0x48 => Some(82),  // ArrowUp
            0x49 => Some(75),  // PageUp
            0x4B => Some(80),  // ArrowLeft
            0x4D => Some(79),  // ArrowRight
            0x4F => Some(77),  // End
            0x50 => Some(81),  // ArrowDown
            0x51 => Some(78),  // PageDown
            0x52 => Some(73),  // Insert
            0x53 => Some(76),  // Delete
            0x5B => Some(227), // SuperLeft (LWin)
            0x5C => Some(231), // SuperRight (RWin)
            0x5D => Some(101), // ContextMenu (Apps)
            _ => None,
        };
    }

    match sc {
        0x01 => Some(41),  // Escape
        0x02 => Some(30),  // Digit1
        0x03 => Some(31),  // Digit2
        0x04 => Some(32),  // Digit3
        0x05 => Some(33),  // Digit4
        0x06 => Some(34),  // Digit5
        0x07 => Some(35),  // Digit6
        0x08 => Some(36),  // Digit7
        0x09 => Some(37),  // Digit8
        0x0A => Some(38),  // Digit9
        0x0B => Some(39),  // Digit0
        0x0C => Some(45),  // Minus
        0x0D => Some(46),  // Equal
        0x0E => Some(42),  // Backspace
        0x0F => Some(43),  // Tab
        0x10 => Some(20),  // KeyQ
        0x11 => Some(26),  // KeyW
        0x12 => Some(8),   // KeyE
        0x13 => Some(21),  // KeyR
        0x14 => Some(23),  // KeyT
        0x15 => Some(28),  // KeyY
        0x16 => Some(24),  // KeyU
        0x17 => Some(12),  // KeyI
        0x18 => Some(18),  // KeyO
        0x19 => Some(19),  // KeyP
        0x1A => Some(47),  // BracketLeft
        0x1B => Some(48),  // BracketRight
        0x1C => Some(40),  // Enter
        0x1D => Some(224), // ControlLeft
        0x1E => Some(4),   // KeyA
        0x1F => Some(22),  // KeyS
        0x20 => Some(7),   // KeyD
        0x21 => Some(9),   // KeyF
        0x22 => Some(10),  // KeyG
        0x23 => Some(11),  // KeyH
        0x24 => Some(13),  // KeyJ
        0x25 => Some(14),  // KeyK
        0x26 => Some(15),  // KeyL
        0x27 => Some(51),  // Semicolon
        0x28 => Some(52),  // Quote
        0x29 => Some(53),  // Backquote
        0x2A => Some(225), // ShiftLeft
        0x2B => Some(49),  // Backslash
        0x2C => Some(29),  // KeyZ
        0x2D => Some(27),  // KeyX
        0x2E => Some(6),   // KeyC
        0x2F => Some(25),  // KeyV
        0x30 => Some(5),   // KeyB
        0x31 => Some(17),  // KeyN
        0x32 => Some(16),  // KeyM
        0x33 => Some(54),  // Comma
        0x34 => Some(55),  // Period
        0x35 => Some(56),  // Slash
        0x36 => Some(229), // ShiftRight
        0x37 => Some(85),  // NumpadMultiply
        0x38 => Some(226), // AltLeft
        0x39 => Some(44),  // Space
        0x3A => Some(57),  // CapsLock
        0x3B => Some(58),  // F1
        0x3C => Some(59),  // F2
        0x3D => Some(60),  // F3
        0x3E => Some(61),  // F4
        0x3F => Some(62),  // F5
        0x40 => Some(63),  // F6
        0x41 => Some(64),  // F7
        0x42 => Some(65),  // F8
        0x43 => Some(66),  // F9
        0x44 => Some(67),  // F10
        0x45 => Some(72),  // Pause (non-extended 0x45)
        0x46 => Some(71),  // ScrollLock
        0x47 => Some(95),  // Numpad7
        0x48 => Some(96),  // Numpad8
        0x49 => Some(97),  // Numpad9
        0x4A => Some(86),  // NumpadSubtract
        0x4B => Some(92),  // Numpad4
        0x4C => Some(93),  // Numpad5
        0x4D => Some(94),  // Numpad6
        0x4E => Some(87),  // NumpadAdd
        0x4F => Some(89),  // Numpad1
        0x50 => Some(90),  // Numpad2
        0x51 => Some(91),  // Numpad3
        0x52 => Some(98),  // Numpad0
        0x53 => Some(99),  // NumpadDecimal
        0x56 => Some(100), // IntlBackslash
        0x57 => Some(68),  // F11
        0x58 => Some(69),  // F12
        _ => None,
    }
}

/// Detects and neutralizes Windows European-layout synthetic `LCtrl` + `RAlt` AltGr pairs
/// so `AltGr` delivers clean `AltRight` (HID 230) without leaving a phantom `LCtrl` stuck.
///
/// Restricted to Windows (or explicit test mode) so macOS/Linux rapid `LCtrl`+`RAlt` chords
/// are never altered, and clears pending synthetic-release suppression if a fresh physical
/// `LCtrl` press occurs while `RAlt` stays held.
#[derive(Debug, Default)]
struct AltGrFilter {
    enabled: bool,
    last_lctrl_down: Option<Instant>,
    altgr_synthetic_active: bool,
}

impl AltGrFilter {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            last_lctrl_down: None,
            altgr_synthetic_active: false,
        }
    }

    fn reset(&mut self) {
        self.last_lctrl_down = None;
        self.altgr_synthetic_active = false;
    }

    /// Inspect an incoming physical key transition. Returns:
    /// - `suppress_this`: true if this event is a synthetic AltGr `LCtrl` release to drop
    /// - `release_synthetic_lctrl`: true if a just-sent `LCtrl` was actually AltGr's prefix
    ///   and must be released immediately before sending `RAlt` down.
    fn inspect(&mut self, hid_code: u32, down: bool, now: Instant) -> (bool, bool) {
        if !self.enabled {
            return (false, false);
        }
        match (hid_code, down) {
            (224, true) => {
                // Fresh physical LCtrl press invalidates any prior synthetic-release expectation
                // so releasing physical LCtrl while RAlt remains held is NEVER swallowed!
                self.altgr_synthetic_active = false;
                self.last_lctrl_down = Some(now);
                (false, false)
            }
            (230, true) => {
                // RAlt down right after LCtrl down -> synthetic Windows AltGr pair!
                if let Some(t_ctrl) = self.last_lctrl_down.take()
                    && now.saturating_duration_since(t_ctrl) <= ALTGR_PAIR_WINDOW
                {
                    self.altgr_synthetic_active = true;
                    return (false, true);
                }
                (false, false)
            }
            (224, false) => {
                self.last_lctrl_down = None;
                if self.altgr_synthetic_active {
                    self.altgr_synthetic_active = false;
                    // Absorb paired synthetic LCtrl up (we already released LCtrl when RAlt hit).
                    return (true, false);
                }
                (false, false)
            }
            (230, false) => {
                self.altgr_synthetic_active = false;
                (false, false)
            }
            _ => {
                // Any intervening key cancels pending LCtrl->RAlt pairing.
                self.last_lctrl_down = None;
                (false, false)
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Single Deduplicated Input Router
// ────────────────────────────────────────────────────────────────────────────

/// Single-owner input router coordinating:
/// - Un-interceptable local escape (`Ctrl+Alt+Shift+Q`) evaluated FIRST;
/// - HUD keyboard shortcut (`Ctrl+Alt+Shift+H`);
/// - HUD capture input suspension (zero mouse/wheel/key leak into remote desktop!);
/// - IME composition preedit suppression & `KeyText` commit deduplication;
/// - Low-level OS hotkey hook vs `tao` window event deduplication;
/// - Windows AltGr synthetic `LCtrl` cleanup;
/// - Relative mouse `f64` sub-pixel accumulation gated on `host_mouse_rel && pointer_locked`;
/// - Guaranteed release-all-keys & release-all-buttons on blur, HUD capture, escape, or disconnect.
#[allow(dead_code)]
pub struct InputRouter {
    escape_hotkey: EscapeHotkey,
    hud_focus_hotkey: EscapeHotkey,
    focused: bool,
    hud_capturing_pointer: bool,
    hud_capturing_keyboard: bool,
    ime_composing: bool,
    pointer_locked: bool,
    host_mouse_rel: bool,
    held_keys: BTreeSet<u32>,
    held_buttons: BTreeSet<MouseButton>,
    suppressed_keys: BTreeSet<u32>,
    recent_hook_events: VecDeque<(u32, bool, Instant)>,
    recent_ime_commits: VecDeque<(String, ImeCommitSource, Instant)>,
    mod_tracker: ModifierKeyTracker,
    rel_mouse: RelativeMouseAccumulator,
    altgr: AltGrFilter,
}

#[allow(dead_code)]
impl InputRouter {
    pub fn new(escape_hotkey: EscapeHotkey, host_mouse_rel: bool) -> Self {
        Self::new_with_altgr(escape_hotkey, host_mouse_rel, cfg!(target_os = "windows"))
    }

    pub fn new_with_altgr(
        escape_hotkey: EscapeHotkey,
        host_mouse_rel: bool,
        win32_altgr_normalization: bool,
    ) -> Self {
        let hud_focus_hotkey =
            EscapeHotkey::parse("Ctrl+Alt+Shift+H").expect("HUD focus hotkey is valid");
        Self {
            escape_hotkey,
            hud_focus_hotkey,
            focused: false,
            hud_capturing_pointer: false,
            hud_capturing_keyboard: false,
            ime_composing: false,
            pointer_locked: false,
            host_mouse_rel,
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
            suppressed_keys: BTreeSet::new(),
            recent_hook_events: VecDeque::with_capacity(32),
            recent_ime_commits: VecDeque::with_capacity(8),
            mod_tracker: ModifierKeyTracker::new(),
            rel_mouse: RelativeMouseAccumulator::new(),
            altgr: AltGrFilter::new(win32_altgr_normalization),
        }
    }

    pub fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn is_ime_composing(&self) -> bool {
        self.ime_composing
    }

    pub fn is_pointer_locked(&self) -> bool {
        self.pointer_locked
    }

    pub fn is_hud_capturing(&self) -> bool {
        self.hud_capturing_pointer || self.hud_capturing_keyboard
    }

    pub fn held_keys(&self) -> &BTreeSet<u32> {
        &self.held_keys
    }

    pub fn held_buttons(&self) -> &BTreeSet<MouseButton> {
        &self.held_buttons
    }

    pub fn modifier_mask(&self) -> u8 {
        self.mod_tracker.mask()
    }

    pub fn is_hud_capturing_pointer(&self) -> bool {
        self.hud_capturing_pointer
    }

    /// True iff `(hid_code, mods)` matches a local un-interceptable shortcut
    /// (escape hatch `Ctrl+Alt+Shift+Q` or HUD focus toggle `Ctrl+Alt+Shift+H`).
    #[allow(dead_code)]
    pub fn is_local_global_hotkey(&self, hid_code: u32, mods: u8) -> bool {
        self.escape_hotkey.matches(hid_code, mods) || self.hud_focus_hotkey.matches(hid_code, mods)
    }

    pub fn sync_os_modifiers(&mut self, os_mask: u8) {
        self.mod_tracker.sync_os_modifiers(os_mask);
    }

    pub fn sync_x11_pre_event_modifiers(&mut self, os_mask: u8, released_hid: Option<u32>) {
        self.mod_tracker
            .sync_x11_pre_event_state(os_mask, released_hid);
    }

    pub fn set_host_mouse_rel(&mut self, supported: bool) {
        self.host_mouse_rel = supported;
        if !supported {
            self.pointer_locked = false;
            self.rel_mouse.reset();
        }
    }

    /// Enable or disable pointer lock (only succeeds when host advertises `mouse-rel`
    /// and HUD is not actively capturing pointer input).
    pub fn set_pointer_locked(&mut self, locked: bool) -> bool {
        if locked && self.host_mouse_rel && !self.hud_capturing_pointer && self.focused {
            self.pointer_locked = true;
            self.rel_mouse.reset();
            true
        } else {
            self.pointer_locked = false;
            self.rel_mouse.reset();
            false
        }
    }

    pub fn on_focus_gained(&mut self) {
        self.focused = true;
    }

    /// Window lost focus: reset local input state and release ALL held remote keys & buttons.
    pub fn on_blur(&mut self) -> Vec<InputRouterAction> {
        self.focused = false;
        self.ime_composing = false;
        self.pointer_locked = false;
        self.rel_mouse.reset();
        self.altgr.reset();
        self.mod_tracker.clear();
        self.suppressed_keys.clear();
        self.recent_hook_events.clear();
        self.drain_release_all()
    }

    /// Disconnect or shutdown: release ALL held remote keys & buttons immediately.
    pub fn on_disconnect(&mut self) -> Vec<InputRouterAction> {
        self.on_blur()
    }

    /// Update HUD capture ownership independently for pointer vs keyboard channels!
    ///
    /// - Acquiring pointer capture releases held mouse buttons & suspends pointer lock.
    /// - Acquiring keyboard capture (e.g. opening a popover while already hovering the HUD!)
    ///   releases all held remote keys so keys pressed during hover NEVER strand on remote!
    pub fn set_hud_capture(
        &mut self,
        pointer_captured: bool,
        keyboard_captured: bool,
    ) -> Vec<InputRouterAction> {
        let ptr_acquired = !self.hud_capturing_pointer && pointer_captured;
        let kbd_acquired = !self.hud_capturing_keyboard && keyboard_captured;
        self.hud_capturing_pointer = pointer_captured;
        self.hud_capturing_keyboard = keyboard_captured;

        let mut keys = Vec::new();
        let mut buttons = Vec::new();
        if ptr_acquired {
            self.pointer_locked = false;
            self.rel_mouse.reset();
            buttons.extend(std::mem::take(&mut self.held_buttons));
        }
        if kbd_acquired {
            self.mod_tracker.clear();
            keys.extend(std::mem::take(&mut self.held_keys));
        }
        if keys.is_empty() && buttons.is_empty() {
            Vec::new()
        } else {
            vec![InputRouterAction::ReleaseAll { keys, buttons }]
        }
    }

    /// Trigger the un-interceptable local escape hatch immediately (e.g. from OS hook).
    pub fn on_escape_triggered(&mut self) -> Vec<InputRouterAction> {
        self.pointer_locked = false;
        self.rel_mouse.reset();
        self.ime_composing = false;
        self.altgr.reset();
        self.mod_tracker.clear();
        let mut actions = self.drain_release_all();
        actions.push(InputRouterAction::EscapeTriggered);
        actions
    }

    /// Process a platform IME lifecycle event (`StartComposition`, `Preedit`, `Commit`, `EndComposition`).
    pub fn on_ime_event(&mut self, event: ImeEvent, now: Instant) -> Vec<InputRouterAction> {
        self.prune_recent(now);
        match event {
            ImeEvent::StartComposition => {
                self.ime_composing = true;
                Vec::new()
            }
            ImeEvent::Preedit(s) => {
                self.ime_composing = !s.is_empty();
                Vec::new()
            }
            ImeEvent::Commit { text, source } => {
                if text.is_empty() || !self.focused || self.hud_capturing_keyboard {
                    return Vec::new();
                }
                // Deduplicate identical commits arriving within 50 ms ONLY across OPPOSITE
                // sources (e.g. Win32 subclass `GCS_RESULTSTR` vs `tao` `ReceivedImeText`)
                // so rapid repeated characters from the same source are NEVER dropped!
                if let Some(pos) = self
                    .recent_ime_commits
                    .iter()
                    .position(|(prev_txt, prev_src, _)| prev_txt == &text && *prev_src != source)
                {
                    self.recent_ime_commits.remove(pos);
                    return Vec::new();
                }
                if self.recent_ime_commits.len() >= 8 {
                    self.recent_ime_commits.pop_front();
                }
                self.recent_ime_commits.push_back((text.clone(), source, now));

                split_utf8_chunks(&text, MAX_KEY_TEXT_CHUNK_BYTES)
                    .into_iter()
                    .map(|chunk| InputRouterAction::SendText { text: chunk })
                    .collect()
            }
            ImeEvent::EndComposition => {
                self.ime_composing = false;
                Vec::new()
            }
        }
    }

    /// Process a physical key event from either `NativeWindow` or `OsHotkeyHook`.
    pub fn on_key(
        &mut self,
        source: InputSource,
        hid_code: u32,
        down: bool,
        now: Instant,
    ) -> Vec<InputRouterAction> {
        self.prune_recent(now);

        // 1. Deduplicate identical (hid, down) transitions between OsHotkeyHook & NativeWindow.
        //    Invalidate opposite transitions for `hid_code` so rapid taps never match stale entries!
        match source {
            InputSource::OsHotkeyHook => {
                self.recent_hook_events
                    .retain(|(h, d, _)| !(*h == hid_code && *d != down));
                if self.recent_hook_events.len() >= 32 {
                    self.recent_hook_events.pop_front();
                }
                self.recent_hook_events.push_back((hid_code, down, now));
            }
            InputSource::NativeWindow => {
                if let Some(pos) = self
                    .recent_hook_events
                    .iter()
                    .position(|(h, d, _)| *h == hid_code && *d == down)
                {
                    self.recent_hook_events.remove(pos);
                    return Vec::new();
                }
                self.recent_hook_events
                    .retain(|(h, d, _)| !(*h == hid_code && *d != down));
            }
        }

        // 2. Track modifiers & AltGr normalization BEFORE checking hotkeys.
        let (suppress_altgr_ctrl_up, release_synthetic_lctrl) =
            self.altgr.inspect(hid_code, down, now);
        if suppress_altgr_ctrl_up {
            self.mod_tracker.on_key(224, false);
            return Vec::new();
        }

        let mut actions = Vec::new();
        if release_synthetic_lctrl {
            self.mod_tracker.on_key(224, false);
            if self.held_keys.remove(&224) {
                actions.push(InputRouterAction::SendKey {
                    hid_code: 224,
                    down: false,
                    mods: self.mod_tracker.mask(),
                });
            }
        }

        let mods = self.mod_tracker.on_key(hid_code, down);

        // 3. Un-interceptable local Escape Hatch evaluated FIRST (even during IME/HUD/grab!).
        if down && self.escape_hotkey.matches(hid_code, mods) {
            self.suppressed_keys.insert(hid_code);
            let mut esc_actions = self.on_escape_triggered();
            actions.append(&mut esc_actions);
            return actions;
        }

        // 4. Local HUD keyboard focus toggle (`Ctrl+Alt+Shift+H`).
        if down && self.hud_focus_hotkey.matches(hid_code, mods) {
            self.suppressed_keys.insert(hid_code);
            let mut rel = self.drain_release_all();
            actions.append(&mut rel);
            actions.push(InputRouterAction::ToggleHudFocus);
            return actions;
        }

        // Absorb key-up (or repeats) of locally consumed escape/HUD/IME keys.
        if !down && self.suppressed_keys.remove(&hid_code) {
            return actions;
        }
        if down && self.suppressed_keys.contains(&hid_code) {
            return actions;
        }

        if !self.focused || self.hud_capturing_keyboard {
            return actions;
        }

        // 5. Suppress raw physical non-modifier keys while IME preedit composition is active
        //    so raw Latin characters NEVER leak to the remote desktop during CJK input —
        //    EXCEPT always allow key-ups for keys that were ALREADY forwarded to remote
        //    before composition began (and NEVER insert already-held keys into `suppressed_keys`
        //    on OS autorepeat, which would swallow their eventual key-up!).
        if self.ime_composing && hid_modifier_bit(hid_code) == 0 {
            if down {
                if !self.held_keys.contains(&hid_code) {
                    self.suppressed_keys.insert(hid_code);
                }
                return actions;
            } else if !self.held_keys.contains(&hid_code) {
                return actions;
            }
        }

        if down {
            self.held_keys.insert(hid_code);
        } else {
            self.held_keys.remove(&hid_code);
        }
        actions.push(InputRouterAction::SendKey {
            hid_code,
            down,
            mods,
        });
        actions
    }

    /// Process absolute cursor motion (suppressed while HUD captures pointer OR pointer is locked).
    pub fn on_mouse_move(&mut self, x: f32, y: f32, mon: u8) -> Option<InputRouterAction> {
        if !self.focused || self.hud_capturing_pointer || self.pointer_locked {
            return None;
        }
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        Some(InputRouterAction::SendMouseMove {
            x: x.clamp(0.0, 1.0),
            y: y.clamp(0.0, 1.0),
            mon,
        })
    }

    /// Process relative raw mouse motion (`DeviceEvent::MouseMotion`) gated on
    /// `host_mouse_rel && pointer_locked && !hud_capturing_pointer`.
    pub fn on_relative_mouse_motion(&mut self, dx: f64, dy: f64) -> Option<InputRouterAction> {
        if !self.focused
            || !self.host_mouse_rel
            || !self.pointer_locked
            || self.hud_capturing_pointer
        {
            return None;
        }
        let (ix, iy) = self.rel_mouse.accumulate(dx, dy)?;
        Some(InputRouterAction::SendMouseRel { dx: ix, dy: iy })
    }

    /// Process mouse button press/release (suppressed while HUD captures pointer).
    pub fn on_mouse_button(
        &mut self,
        btn: MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    ) -> Option<InputRouterAction> {
        if !self.focused || self.hud_capturing_pointer {
            return None;
        }
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        if down {
            self.held_buttons.insert(btn);
        } else {
            self.held_buttons.remove(&btn);
        }
        Some(InputRouterAction::SendMouseButton {
            btn,
            down,
            x: x.clamp(0.0, 1.0),
            y: y.clamp(0.0, 1.0),
            mon,
        })
    }

    /// Process wheel deltas already converted to MeshHarbor wire polarity (`dy > 0` = DOWN,
    /// `dx > 0` = RIGHT); suppressed while HUD captures pointer!
    pub fn on_mouse_wheel(
        &mut self,
        dx: f32,
        dy: f32,
        mode: WheelMode,
    ) -> Option<InputRouterAction> {
        if !self.focused || self.hud_capturing_pointer {
            return None;
        }
        if !dx.is_finite() || !dy.is_finite() || (dx == 0.0 && dy == 0.0) {
            return None;
        }
        Some(InputRouterAction::SendMouseWheel { dx, dy, mode })
    }

    fn drain_release_all(&mut self) -> Vec<InputRouterAction> {
        if self.held_keys.is_empty() && self.held_buttons.is_empty() {
            return Vec::new();
        }
        let keys: Vec<u32> = std::mem::take(&mut self.held_keys).into_iter().collect();
        let buttons: Vec<MouseButton> =
            std::mem::take(&mut self.held_buttons).into_iter().collect();
        vec![InputRouterAction::ReleaseAll { keys, buttons }]
    }

    fn prune_recent(&mut self, now: Instant) {
        while let Some(&(_, _, ts)) = self.recent_hook_events.front() {
            if now.saturating_duration_since(ts) > HOOK_WINDOW_DEDUP_WINDOW {
                self.recent_hook_events.pop_front();
            } else {
                break;
            }
        }
        while let Some((_, _, ts)) = self.recent_ime_commits.front() {
            if now.saturating_duration_since(*ts) > IME_COMMIT_DEDUP_WINDOW {
                self.recent_ime_commits.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Split UTF-8 text strictly on scalar character boundaries so every `InputMsg::KeyText`
/// fits cleanly inside `MAX_KEY_TEXT_CHUNK_BYTES`.
pub fn split_utf8_chunks(text: &str, max_bytes: usize) -> Vec<String> {
    let cap = max_bytes.max(4);
    if text.len() <= cap {
        return vec![text.to_string()];
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + cap).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            end = text[start..]
                .char_indices()
                .nth(1)
                .map(|(i, _)| start + i)
                .unwrap_or(text.len());
        }
        out.push(text[start..end].to_string());
        start = end;
    }
    out
}

/// Convert an [`InputRouterAction`] key-text/wheel/mouse-rel into a direct wire [`InputMsg`].
#[allow(dead_code)]
pub fn action_to_direct_input_msg(action: &InputRouterAction) -> Option<InputMsg> {
    match action {
        InputRouterAction::SendText { text } => Some(InputMsg::KeyText {
            text: text.clone(),
            seq: None,
        }),
        InputRouterAction::SendMouseRel { dx, dy } => Some(InputMsg::MouseRel {
            dx: *dx,
            dy: *dy,
            seq: None,
        }),
        InputRouterAction::SendMouseWheel { dx, dy, mode } => Some(InputMsg::MouseWheel {
            dx: *dx,
            dy: *dy,
            mode: *mode,
            seq: None,
        }),
        _ => None,
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Platform-Native IME Adapter (Windows Imm32 / macOS AppKit / Linux XIM)
// ────────────────────────────────────────────────────────────────────────────

/// Cross-platform native IME adapter attaching to the viewer's OS window handle.
pub struct PlatformImeAdapter {
    events: Arc<Mutex<VecDeque<ImeEvent>>>,
    composing: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    win32: Option<win32_ime::Win32ImeSubclass>,
    #[cfg(target_os = "macos")]
    ns_view: usize,
    #[cfg(target_os = "linux")]
    pending_dead_keysym: Option<u32>,
    #[cfg(target_os = "linux")]
    consumed_x11_keycodes: std::collections::HashSet<u8>,
}

impl PlatformImeAdapter {
    /// Construct a no-op/headless IME adapter (used in tests or when no native handle exists).
    #[allow(dead_code)]
    pub fn headless() -> Self {
        Self {
            events: Arc::new(Mutex::new(VecDeque::new())),
            composing: Arc::new(AtomicBool::new(false)),
            #[cfg(target_os = "windows")]
            win32: None,
            #[cfg(target_os = "macos")]
            ns_view: 0,
            #[cfg(target_os = "linux")]
            pending_dead_keysym: None,
            #[cfg(target_os = "linux")]
            consumed_x11_keycodes: std::collections::HashSet::new(),
        }
    }

    /// Attach Windows `SetWindowSubclass` + `Imm32` composition monitoring to `hwnd`.
    #[cfg(target_os = "windows")]
    pub fn attach_hwnd(hwnd: isize) -> Self {
        let events = Arc::new(Mutex::new(VecDeque::new()));
        let composing = Arc::new(AtomicBool::new(false));
        let win32 = win32_ime::Win32ImeSubclass::install(hwnd, events.clone(), composing.clone());
        Self {
            events,
            composing,
            win32,
        }
    }

    /// Attach macOS AppKit `NSTextInputClient` / TSM marked-text guard to `ns_view`.
    #[cfg(target_os = "macos")]
    pub fn attach_ns_view(ns_view: usize) -> Self {
        Self {
            events: Arc::new(Mutex::new(VecDeque::new())),
            composing: Arc::new(AtomicBool::new(false)),
            ns_view,
        }
    }

    /// Attach Linux X11 compose / Unicode-keysym IME adapter.
    #[cfg(target_os = "linux")]
    pub fn attach_x11() -> Self {
        Self {
            events: Arc::new(Mutex::new(VecDeque::new())),
            composing: Arc::new(AtomicBool::new(false)),
            pending_dead_keysym: None,
            consumed_x11_keycodes: std::collections::HashSet::new(),
        }
    }

    /// Enable or disable OS IME association (e.g. disable while pointer-locked or HUD focused).
    pub fn set_ime_enabled(&self, enabled: bool) {
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win32 {
            w.set_enabled(enabled);
        }
        #[cfg(not(target_os = "windows"))]
        let _ = enabled;
    }

    /// Position the OS IME candidate window near `(x, y)` in client pixels.
    #[allow(dead_code)]
    pub fn set_cursor_spot(&self, x: i32, y: i32) {
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win32 {
            w.set_composition_spot(x, y);
        }
        #[cfg(not(target_os = "windows"))]
        let _ = (x, y);
    }

    /// Return `true` if the OS IME currently has an active preedit composition string.
    #[allow(dead_code)]
    pub fn is_composing(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.ns_view != 0 && macos_ime::view_has_marked_text(self.ns_view) {
            return true;
        }
        #[cfg(target_os = "linux")]
        if self.pending_dead_keysym.is_some() {
            return true;
        }
        self.composing.load(Ordering::Acquire)
    }

    /// Drain all queued [`ImeEvent`]s captured by the platform IME adapter.
    pub fn drain_events(&self) -> Vec<ImeEvent> {
        let mut q = self.events.lock();
        q.drain(..).collect()
    }

    /// Push a synthetic/external IME event.
    #[allow(dead_code)]
    pub fn push_event(&self, ev: ImeEvent) {
        match &ev {
            ImeEvent::StartComposition => self.composing.store(true, Ordering::Release),
            ImeEvent::EndComposition => self.composing.store(false, Ordering::Release),
            _ => {}
        }
        let mut q = self.events.lock();
        if q.len() < 64 {
            q.push_back(ev);
        }
    }

    /// Cancel any active Linux X11 dead-key composition cleanly (e.g. before executing
    /// `Ctrl+Alt+Shift+Q` or a shortcut chord) while retaining `consumed_x11_keycodes` so
    /// already-suppressed physical presses still absorb their matching releases.
    #[cfg(target_os = "linux")]
    pub fn cancel_composition(&mut self) {
        if self.pending_dead_keysym.take().is_some() {
            self.push_event(ImeEvent::EndComposition);
        }
    }

    /// Reset all Linux X11 composition & consumed-keycode state (e.g. on `FocusOut`).
    #[cfg(target_os = "linux")]
    pub fn reset_linux_state(&mut self) {
        self.cancel_composition();
        self.consumed_x11_keycodes.clear();
    }

    /// Linux X11 compose & direct-Unicode keysym processor:
    /// - Tracks exact `consumed_x11_keycodes` so `KeyRelease` ONLY swallows keys whose
    ///   `KeyPress` was consumed by composition/IME (never swallowing releases of previously
    ///   forwarded keys AND never leaking unmatched base-character releases after compose!).
    /// - Dead keys (`0xFE50..=0xFE93` / `Multi_key` `0xFF20`) start composition;
    /// - Direct X11 Unicode keysyms (`0x0100_0020..=0x0110_FFFF`) commit straight via
    ///   `ImeEvent::Commit` and clear any stale `pending_dead_keysym` + emit `EndComposition`;
    /// - Follow-up base characters compose into UTF-8 (`dead_acute + 'e' -> 'é'`) and emit
    ///   `ImeEvent::Commit` + `ImeEvent::EndComposition`.
    ///
    /// Returns `true` iff this X11 key transition was consumed by composition/IME and MUST
    /// NOT be forwarded as a raw physical HID key!
    #[cfg(target_os = "linux")]
    pub fn process_x11_keysym(&mut self, x11_keycode: u8, keysym: u32, down: bool) -> bool {
        if !down {
            return self.consumed_x11_keycodes.remove(&x11_keycode);
        }

        let is_dead = (0xFE50..=0xFE93).contains(&keysym) || keysym == 0xFF20;
        if is_dead {
            self.pending_dead_keysym = Some(keysym);
            self.consumed_x11_keycodes.insert(x11_keycode);
            self.push_event(ImeEvent::StartComposition);
            return true;
        }

        // Direct X11 Unicode keysym (0x0100_0000 | codepoint) used by XIM/IBus/Fcitx/non-Latin layouts.
        if (0x0100_0020..=0x0110_FFFF).contains(&keysym) {
            let had_dead = self.pending_dead_keysym.take().is_some();
            self.consumed_x11_keycodes.insert(x11_keycode);
            if let Some(ch) = char::from_u32(keysym & 0x00FF_FFFF) {
                let mut s = String::new();
                s.push(ch);
                self.push_event(ImeEvent::Commit {
                    text: s,
                    source: ImeCommitSource::PlatformAdapter,
                });
            }
            if had_dead {
                self.push_event(ImeEvent::EndComposition);
            }
            return true;
        }

        if let Some(dead) = self.pending_dead_keysym {
            // Modifier keysyms (Shift/Alt/Ctrl/Super: 0xFFE1..=0xFFEE) do not terminate dead-key compose.
            if (0xFFE1..=0xFFEE).contains(&keysym) {
                return false;
            }
            self.pending_dead_keysym = None;
            self.consumed_x11_keycodes.insert(x11_keycode);
            let base = if (0x0020..=0x007E).contains(&keysym) {
                char::from_u32(keysym)
            } else {
                None
            };
            if let Some(composed) = base.and_then(|b| compose_x11_dead_key(dead, b)) {
                self.push_event(ImeEvent::Commit {
                    text: composed.to_string(),
                    source: ImeCommitSource::PlatformAdapter,
                });
            } else if let Some(b) = base {
                self.push_event(ImeEvent::Commit {
                    text: b.to_string(),
                    source: ImeCommitSource::PlatformAdapter,
                });
            }
            self.push_event(ImeEvent::EndComposition);
            return true;
        }

        false
    }
}

#[cfg(target_os = "linux")]
fn compose_x11_dead_key(dead_keysym: u32, base: char) -> Option<char> {
    match (dead_keysym, base) {
        // dead_grave (0xFE50)
        (0xFE50, 'a') => Some('à'),
        (0xFE50, 'e') => Some('è'),
        (0xFE50, 'i') => Some('ì'),
        (0xFE50, 'o') => Some('ò'),
        (0xFE50, 'u') => Some('ù'),
        (0xFE50, 'A') => Some('À'),
        (0xFE50, 'E') => Some('È'),
        (0xFE50, 'I') => Some('Ì'),
        (0xFE50, 'O') => Some('Ò'),
        (0xFE50, 'U') => Some('Ù'),
        (0xFE50, ' ') => Some('`'),
        // dead_acute (0xFE51)
        (0xFE51, 'a') => Some('á'),
        (0xFE51, 'e') => Some('é'),
        (0xFE51, 'i') => Some('í'),
        (0xFE51, 'o') => Some('ó'),
        (0xFE51, 'u') => Some('ú'),
        (0xFE51, 'y') => Some('ý'),
        (0xFE51, 'A') => Some('Á'),
        (0xFE51, 'E') => Some('É'),
        (0xFE51, 'I') => Some('Í'),
        (0xFE51, 'O') => Some('Ó'),
        (0xFE51, 'U') => Some('Ú'),
        (0xFE51, ' ') => Some('\''),
        // dead_circumflex (0xFE52)
        (0xFE52, 'a') => Some('â'),
        (0xFE52, 'e') => Some('ê'),
        (0xFE52, 'i') => Some('î'),
        (0xFE52, 'o') => Some('ô'),
        (0xFE52, 'u') => Some('û'),
        (0xFE52, ' ') => Some('^'),
        // dead_tilde (0xFE53)
        (0xFE53, 'a') => Some('ã'),
        (0xFE53, 'n') => Some('ñ'),
        (0xFE53, 'o') => Some('õ'),
        (0xFE53, 'A') => Some('Ã'),
        (0xFE53, 'N') => Some('Ñ'),
        (0xFE53, 'O') => Some('Õ'),
        (0xFE53, ' ') => Some('~'),
        // dead_diaeresis (0xFE57)
        (0xFE57, 'a') => Some('ä'),
        (0xFE57, 'e') => Some('ë'),
        (0xFE57, 'i') => Some('ï'),
        (0xFE57, 'o') => Some('ö'),
        (0xFE57, 'u') => Some('ü'),
        (0xFE57, 'A') => Some('Ä'),
        (0xFE57, 'O') => Some('Ö'),
        (0xFE57, 'U') => Some('Ü'),
        (0xFE57, ' ') => Some('"'),
        // dead_cedilla (0xFE5B)
        (0xFE5B, 'c') => Some('ç'),
        (0xFE5B, 'C') => Some('Ç'),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
mod win32_ime {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::AtomicI32;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
    use windows_sys::Win32::UI::Input::Ime::{
        CFS_POINT, COMPOSITIONFORM, GCS_RESULTSTR, IACE_DEFAULT, ImmAssociateContextEx,
        ImmGetCompositionStringW, ImmGetContext, ImmReleaseContext, ImmSetCompositionWindow,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsWindow, WM_IME_COMPOSITION, WM_IME_ENDCOMPOSITION, WM_IME_STARTCOMPOSITION,
        WM_NCDESTROY,
    };

    const SUBCLASS_ID: usize = 0x4D48_0960;

    type SubclassProc = unsafe extern "system" fn(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        uid_subclass: usize,
        dw_ref_data: usize,
    ) -> LRESULT;

    type FnSetWindowSubclass =
        unsafe extern "system" fn(HWND, SubclassProc, usize, usize) -> i32;
    type FnRemoveWindowSubclass = unsafe extern "system" fn(HWND, SubclassProc, usize) -> i32;
    type FnDefSubclassProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

    struct SubclassState {
        events: Arc<Mutex<VecDeque<ImeEvent>>>,
        composing: Arc<AtomicBool>,
        removed: AtomicBool,
        spot_x: AtomicI32,
        spot_y: AtomicI32,
        def_proc: FnDefSubclassProc,
        remove_fn: FnRemoveWindowSubclass,
    }

    /// Thread-affine (`!Send`) Win32 IME window subclass handle owned strictly by the UI thread.
    pub struct Win32ImeSubclass {
        hwnd: HWND,
        remove_fn: FnRemoveWindowSubclass,
        state_ptr: *mut SubclassState,
    }

    impl Win32ImeSubclass {
        pub fn install(
            hwnd_raw: isize,
            events: Arc<Mutex<VecDeque<ImeEvent>>>,
            composing: Arc<AtomicBool>,
        ) -> Option<Self> {
            if hwnd_raw == 0 {
                return None;
            }
            let hwnd = hwnd_raw as HWND;
            unsafe {
                let hmod = LoadLibraryA(c"comctl32.dll".as_ptr() as *const u8);
                if hmod.is_null() {
                    return None;
                }
                let set_sym = GetProcAddress(hmod, c"SetWindowSubclass".as_ptr() as *const u8)?;
                let rem_sym = GetProcAddress(hmod, c"RemoveWindowSubclass".as_ptr() as *const u8)?;
                let def_sym = GetProcAddress(hmod, c"DefSubclassProc".as_ptr() as *const u8)?;

                let set_fn: FnSetWindowSubclass = std::mem::transmute(set_sym);
                let remove_fn: FnRemoveWindowSubclass = std::mem::transmute(rem_sym);
                let def_proc: FnDefSubclassProc = std::mem::transmute(def_sym);

                let boxed = Box::new(SubclassState {
                    events,
                    composing,
                    removed: AtomicBool::new(false),
                    spot_x: AtomicI32::new(64),
                    spot_y: AtomicI32::new(64),
                    def_proc,
                    remove_fn,
                });
                let state_ptr = Box::into_raw(boxed);

                if set_fn(hwnd, ime_subclass_proc, SUBCLASS_ID, state_ptr as usize) == 0 {
                    drop(Box::from_raw(state_ptr));
                    return None;
                }

                // Ensure default IME context is associated with our HWND.
                let _ = ImmAssociateContextEx(hwnd, std::ptr::null_mut(), IACE_DEFAULT);

                Some(Self {
                    hwnd,
                    remove_fn,
                    state_ptr,
                })
            }
        }

        pub fn set_enabled(&self, enabled: bool) {
            unsafe {
                let flags = if enabled { IACE_DEFAULT } else { 0 };
                let _ = ImmAssociateContextEx(self.hwnd, std::ptr::null_mut(), flags);
            }
        }

        pub fn set_composition_spot(&self, x: i32, y: i32) {
            unsafe {
                let st = &*self.state_ptr;
                st.spot_x.store(x, Ordering::Release);
                st.spot_y.store(y, Ordering::Release);
                let himc = ImmGetContext(self.hwnd);
                if !himc.is_null() {
                    let form = COMPOSITIONFORM {
                        dwStyle: CFS_POINT,
                        ptCurrentPos: POINT { x, y },
                        rcArea: std::mem::zeroed(),
                    };
                    let _ = ImmSetCompositionWindow(himc, &form);
                    let _ = ImmReleaseContext(self.hwnd, himc);
                }
            }
        }
    }

    impl Drop for Win32ImeSubclass {
        fn drop(&mut self) {
            unsafe {
                if self.state_ptr.is_null() {
                    return;
                }
                let already_removed = (*self.state_ptr).removed.load(Ordering::Acquire);
                let removed_now = if already_removed {
                    true
                } else {
                    (self.remove_fn)(self.hwnd, ime_subclass_proc, SUBCLASS_ID) != 0
                };
                // Free SubclassState ONLY after subclass removal succeeded OR the HWND is
                // confirmed destroyed; never risk UAF if removal failed on a live window!
                if removed_now || IsWindow(self.hwnd) == 0 {
                    drop(Box::from_raw(self.state_ptr));
                }
                self.state_ptr = std::ptr::null_mut();
            }
        }
    }

    unsafe extern "system" fn ime_subclass_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _uid_subclass: usize,
        dw_ref_data: usize,
    ) -> LRESULT {
        if dw_ref_data == 0 {
            return 0;
        }
        let state = unsafe { &*(dw_ref_data as *const SubclassState) };
        match msg {
            WM_NCDESTROY => {
                unsafe {
                    let _ = (state.remove_fn)(hwnd, ime_subclass_proc, SUBCLASS_ID);
                }
                state.removed.store(true, Ordering::Release);
                state.composing.store(false, Ordering::Release);
            }
            WM_IME_STARTCOMPOSITION => {
                state.composing.store(true, Ordering::Release);
                unsafe {
                    let himc = ImmGetContext(hwnd);
                    if !himc.is_null() {
                        let form = COMPOSITIONFORM {
                            dwStyle: CFS_POINT,
                            ptCurrentPos: POINT {
                                x: state.spot_x.load(Ordering::Acquire),
                                y: state.spot_y.load(Ordering::Acquire),
                            },
                            rcArea: std::mem::zeroed(),
                        };
                        let _ = ImmSetCompositionWindow(himc, &form);
                        let _ = ImmReleaseContext(hwnd, himc);
                    }
                }
                let mut q = state.events.lock();
                if q.len() < 64 {
                    q.push_back(ImeEvent::StartComposition);
                }
            }
            WM_IME_COMPOSITION if (lparam as u32 & GCS_RESULTSTR) != 0 => {
                unsafe {
                    let himc = ImmGetContext(hwnd);
                    if !himc.is_null() {
                        let bytes = ImmGetCompositionStringW(
                            himc,
                            GCS_RESULTSTR,
                            std::ptr::null_mut(),
                            0,
                        );
                        if bytes > 0 && bytes <= 16_384 {
                            let u16_len = (bytes as usize) / 2;
                            let mut buf = vec![0u16; u16_len];
                            let read = ImmGetCompositionStringW(
                                himc,
                                GCS_RESULTSTR,
                                buf.as_mut_ptr() as *mut c_void,
                                bytes as u32,
                            );
                            if read > 0 {
                                let valid_u16 = ((read as usize) / 2).min(buf.len());
                                let text = String::from_utf16_lossy(&buf[..valid_u16]);
                                if !text.is_empty() {
                                    let mut q = state.events.lock();
                                    if q.len() < 64 {
                                        q.push_back(ImeEvent::Commit {
                                            text,
                                            source: ImeCommitSource::PlatformAdapter,
                                        });
                                    }
                                }
                            }
                        }
                        let _ = ImmReleaseContext(hwnd, himc);
                    }
                }
            }
            WM_IME_ENDCOMPOSITION => {
                state.composing.store(false, Ordering::Release);
                let mut q = state.events.lock();
                if q.len() < 64 {
                    q.push_back(ImeEvent::EndComposition);
                }
            }
            _ => {}
        }
        unsafe { (state.def_proc)(hwnd, msg, wparam, lparam) }
    }
}

#[cfg(target_os = "macos")]
mod macos_ime {
    use objc2::msg_send;
    use objc2::runtime::AnyObject;

    /// Query AppKit `NSTextInputClient::hasMarkedText` on the `NSView` so raw physical keys
    /// are suppressed cleanly during active macOS TSM/IME composition.
    pub fn view_has_marked_text(ns_view: usize) -> bool {
        if ns_view == 0 {
            return false;
        }
        unsafe {
            let obj = &*(ns_view as *const AnyObject);
            let responds: bool =
                msg_send![obj, respondsToSelector: objc2::sel!(hasMarkedText)];
            if !responds {
                return false;
            }
            let marked: bool = msg_send![obj, hasMarkedText];
            marked
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wheel_polarity_matches_enigo_backend_dom_convention_on_all_backends() {
        // Locked to `agents/meshharbord/src/input/enigo_backend.rs:1178`:
        //   Wire dy > 0.0 => scroll DOWN (enigo Windows inverts: -win_dy -> negative WHEEL_DELTA)
        //   Wire dy < 0.0 => scroll UP
        //   Wire dx > 0.0 => scroll RIGHT
        //   Wire dx < 0.0 => scroll LEFT
        //
        // 1. tao LineDelta: y > 0 is UP/away from user -> wire dy MUST be negative!
        assert_eq!(
            tao_line_delta_to_wire(0.0, 3.0),
            Some((0.0, -3.0, WheelMode::Line))
        );
        // tao LineDelta: y < 0 is DOWN/toward user -> wire dy MUST be positive!
        assert_eq!(
            tao_line_delta_to_wire(0.0, -3.0),
            Some((0.0, 3.0, WheelMode::Line))
        );
        // tao LineDelta: x > 0 is RIGHT -> wire dx MUST be positive!
        assert_eq!(
            tao_line_delta_to_wire(2.0, 0.0),
            Some((2.0, 0.0, WheelMode::Line))
        );
        assert_eq!(
            tao_line_delta_to_wire(-2.0, 0.0),
            Some((-2.0, 0.0, WheelMode::Line))
        );
        assert_eq!(tao_line_delta_to_wire(f32::NAN, 1.0), None);

        // 2. tao PixelDelta divides physical pixels by scale_factor and inverts Y!
        assert_eq!(
            tao_pixel_delta_to_wire(24.0, -48.0, 2.0),
            Some((12.0, 24.0, WheelMode::Pixel))
        );
        assert_eq!(
            tao_pixel_delta_to_wire(-10.0, 20.0, 2.0),
            Some((-5.0, -10.0, WheelMode::Pixel))
        );

        // 3. X11 buttons 4/5/6/7 match exact same wire polarity:
        assert_eq!(x11_button_to_wheel(4), Some((0.0, -1.0, WheelMode::Line))); // Up
        assert_eq!(x11_button_to_wheel(5), Some((0.0, 1.0, WheelMode::Line))); // Down
        assert_eq!(x11_button_to_wheel(6), Some((-1.0, 0.0, WheelMode::Line))); // Left
        assert_eq!(x11_button_to_wheel(7), Some((1.0, 0.0, WheelMode::Line))); // Right
        assert_eq!(x11_button_to_wheel(1), None);

        // 4. X11 smooth scroll sub-pixel accumulation preserves fractional movement:
        let mut smooth = X11SmoothScrollAccumulator::new();
        assert_eq!(smooth.push_pixel(0.4, 0.6), None);
        assert_eq!(
            smooth.push_pixel(0.7, 0.6),
            Some((1.0, 1.0, WheelMode::Pixel))
        );
    }

    #[test]
    fn win32_extended_scancodes_and_altgr_normalization_work_accurately() {
        // Non-extended vs extended scan codes MUST map distinctly!
        assert_eq!(win32_scancode_to_hid(0x1D, false), Some(224)); // LCtrl
        assert_eq!(win32_scancode_to_hid(0x1D, true), Some(228)); // RCtrl
        assert_eq!(win32_scancode_to_hid(0x38, false), Some(226)); // LAlt
        assert_eq!(win32_scancode_to_hid(0x38, true), Some(230)); // RAlt / AltGr
        assert_eq!(win32_scancode_to_hid(0x1C, false), Some(40)); // Enter
        assert_eq!(win32_scancode_to_hid(0x1C, true), Some(88)); // NumpadEnter
        assert_eq!(win32_scancode_to_hid(0x48, false), Some(96)); // Numpad8
        assert_eq!(win32_scancode_to_hid(0x48, true), Some(82)); // ArrowUp
        assert_eq!(win32_scancode_to_hid(0x53, false), Some(99)); // NumpadDecimal
        assert_eq!(win32_scancode_to_hid(0x53, true), Some(76)); // Delete
        assert_eq!(win32_scancode_to_hid(0x37, false), Some(85)); // NumpadMultiply
        assert_eq!(win32_scancode_to_hid(0x37, true), Some(70)); // PrintScreen
        assert_eq!(win32_scancode_to_hid(0x5B, true), Some(227)); // LWin
        assert_eq!(win32_scancode_to_hid(0x5C, true), Some(231)); // RWin
        // Synthetic AltGr LCtrl sentinel (0x021D) MUST return None!
        assert_eq!(
            win32_scancode_to_hid(WIN32_SCANCODE_ALTGR_SYNTHETIC_LCTRL, false),
            None
        );

        // Timestamp-paired AltGr (Windows mode: LCtrl down followed 2ms later by RAlt down)
        // must release the synthetic LCtrl immediately and absorb its paired LCtrl up!
        let mut router = InputRouter::new_with_altgr(EscapeHotkey::default(), false, true);
        router.on_focus_gained();
        let t0 = Instant::now();
        let a1 = router.on_key(InputSource::NativeWindow, 224, true, t0);
        assert_eq!(a1.len(), 1);
        let a2 = router.on_key(
            InputSource::NativeWindow,
            230,
            true,
            t0 + Duration::from_millis(2),
        );
        // Must synthesize LCtrl UP before RAlt DOWN, with MOD_ALT only (no stuck MOD_CTRL)!
        assert_eq!(
            a2,
            vec![
                InputRouterAction::SendKey {
                    hid_code: 224,
                    down: false,
                    mods: 0,
                },
                InputRouterAction::SendKey {
                    hid_code: 230,
                    down: true,
                    mods: MOD_ALT,
                },
            ]
        );
        // Paired synthetic LCtrl release MUST be absorbed cleanly!
        let a3 = router.on_key(
            InputSource::NativeWindow,
            224,
            false,
            t0 + Duration::from_millis(40),
        );
        assert!(a3.is_empty());
        // Pressing & releasing a fresh genuine physical LCtrl while RAlt remains held
        // MUST NOT swallow the physical LCtrl release!
        let p_ctrl_down = router.on_key(
            InputSource::NativeWindow,
            224,
            true,
            t0 + Duration::from_millis(42),
        );
        assert_eq!(p_ctrl_down.len(), 1);
        let p_ctrl_up = router.on_key(
            InputSource::NativeWindow,
            224,
            false,
            t0 + Duration::from_millis(45),
        );
        assert_eq!(p_ctrl_up.len(), 1);
        // RAlt release forwards normally.
        let a4 = router.on_key(
            InputSource::NativeWindow,
            230,
            false,
            t0 + Duration::from_millis(50),
        );
        assert_eq!(
            a4,
            vec![InputRouterAction::SendKey {
                hid_code: 230,
                down: false,
                mods: 0,
            }]
        );
        assert!(router.held_keys().is_empty());
    }

    #[test]
    fn input_router_suppresses_ime_preedit_deduplicates_hook_and_releases_all_on_blur() {
        let mut router = InputRouter::new(EscapeHotkey::default(), true);
        router.on_focus_gained();
        let t0 = Instant::now();

        // 0. Key pressed BEFORE composition starts MUST still release cleanly during composition!
        let _ = router.on_key(InputSource::NativeWindow, 5, true, t0); // 'b' down pre-IME
        assert!(router.on_ime_event(ImeEvent::StartComposition, t0).is_empty());
        assert!(router.is_ime_composing());
        let pre_ime_rel = router.on_key(InputSource::NativeWindow, 5, false, t0);
        assert_eq!(pre_ime_rel.len(), 1, "pre-IME held key release must not be dropped");

        // 1. IME preedit suppresses raw physical keys (and their key-ups), deduplicates ONLY
        //    opposite sources, and preserves rapid repeated same-source commits!
        assert!(
            router
                .on_key(InputSource::NativeWindow, 17, true, t0) // 'n'
                .is_empty()
        );
        assert!(
            router
                .on_key(InputSource::NativeWindow, 17, false, t0)
                .is_empty()
        );
        let commit1 = router.on_ime_event(
            ImeEvent::Commit {
                text: "你好".into(),
                source: ImeCommitSource::PlatformAdapter,
            },
            t0,
        );
        assert_eq!(
            commit1,
            vec![InputRouterAction::SendText {
                text: "你好".into()
            }]
        );
        // Duplicate ReceivedImeText from opposite source within 50ms MUST be deduplicated!
        let commit2 = router.on_ime_event(
            ImeEvent::Commit {
                text: "你好".into(),
                source: ImeCommitSource::WindowImeText,
            },
            t0 + Duration::from_millis(10),
        );
        assert!(commit2.is_empty());
        // Rapid repeated identical commit from the SAME source MUST NOT be dropped!
        let commit3 = router.on_ime_event(
            ImeEvent::Commit {
                text: "哈".into(),
                source: ImeCommitSource::WindowImeText,
            },
            t0 + Duration::from_millis(12),
        );
        let commit4 = router.on_ime_event(
            ImeEvent::Commit {
                text: "哈".into(),
                source: ImeCommitSource::WindowImeText,
            },
            t0 + Duration::from_millis(14),
        );
        assert_eq!(commit3.len(), 1);
        assert_eq!(commit4.len(), 1);
        assert!(
            router
                .on_ime_event(ImeEvent::EndComposition, t0 + Duration::from_millis(15))
                .is_empty()
        );
        assert!(!router.is_ime_composing());

        // 1b. Independent pointer vs keyboard HUD capture drains newly captured channel!
        let _ = router.on_key(InputSource::NativeWindow, 6, true, t0 + Duration::from_millis(20));
        assert!(router.set_hud_capture(true, false).is_empty()); // pointer only -> key still held
        let kbd_cap = router.set_hud_capture(true, true); // popover opens -> MUST release key 6!
        assert_eq!(
            kbd_cap,
            vec![InputRouterAction::ReleaseAll {
                keys: vec![6],
                buttons: vec![],
            }]
        );
        let _ = router.set_hud_capture(false, false);

        // 1c. Linux X11 dead-key compose produces committed UTF-8 without leaking physical strokes.
        #[cfg(target_os = "linux")]
        {
            let mut x11_ime = PlatformImeAdapter::attach_x11();
            assert!(x11_ime.process_x11_keysym(48, 0xFE51, true)); // dead_acute
            assert!(x11_ime.process_x11_keysym(26, b'e' as u32, true));
            let evs = x11_ime.drain_events();
            assert!(evs.iter().any(|e| matches!(
                e,
                ImeEvent::Commit { text, .. } if text == "é"
            )));
        }

        // 2. Hook/Window deduplication prevents double-firing of intercepted OS hotkeys!
        let t1 = t0 + Duration::from_millis(100);
        let hook_ev = router.on_key(InputSource::OsHotkeyHook, 43, true, t1); // Tab
        assert_eq!(hook_ev.len(), 1);
        let dup_win = router.on_key(
            InputSource::NativeWindow,
            43,
            true,
            t1 + Duration::from_millis(5),
        );
        assert!(dup_win.is_empty(), "duplicate tao key event must be dropped");

        // 3. Relative mouse accumulates sub-pixel f64 deltas only while pointer locked!
        assert!(router.on_relative_mouse_motion(1.5, -2.5).is_none());
        assert!(router.set_pointer_locked(true));
        assert_eq!(router.on_relative_mouse_motion(0.4, -0.6), None);
        assert_eq!(
            router.on_relative_mouse_motion(0.7, -0.5),
            Some(InputRouterAction::SendMouseRel { dx: 1, dy: -1 })
        );
        // Absolute mouse move is suppressed while pointer locked!
        assert!(router.on_mouse_move(0.5, 0.5, 0).is_none());

        // 4. Press mouse button + another key, then blur -> MUST release ALL held keys & buttons!
        let _ = router.on_key(InputSource::NativeWindow, 4, true, t1 + Duration::from_millis(20));
        let _ = router.on_mouse_button(MouseButton::Left, true, 0.5, 0.5, 0);
        let blur = router.on_blur();
        assert_eq!(
            blur,
            vec![InputRouterAction::ReleaseAll {
                keys: vec![4, 43],
                buttons: vec![MouseButton::Left],
            }]
        );
        assert!(router.held_keys().is_empty());
        assert!(router.held_buttons().is_empty());
        assert!(!router.is_pointer_locked());
    }

    #[test]
    fn escape_hotkey_works_even_during_ime_and_hud_capture() {
        let mut router = InputRouter::new(EscapeHotkey::default(), true);
        router.on_focus_gained();
        router.set_pointer_locked(true);
        let t0 = Instant::now();
        let _ = router.on_ime_event(ImeEvent::StartComposition, t0);
        let _ = router.set_hud_capture(true, true);

        // Press Ctrl + Alt + Shift + Q -> MUST still trigger EscapeTriggered immediately!
        let _ = router.on_key(InputSource::OsHotkeyHook, 224, true, t0);
        let _ = router.on_key(InputSource::OsHotkeyHook, 226, true, t0);
        let _ = router.on_key(InputSource::OsHotkeyHook, 225, true, t0);
        let esc = router.on_key(InputSource::OsHotkeyHook, 20, true, t0);
        assert!(esc.contains(&InputRouterAction::EscapeTriggered));
        assert!(!router.is_pointer_locked());
        assert!(!router.is_ime_composing());
    }

    #[test]
    fn ime_autorepeat_does_not_strand_previously_held_key_and_x11_compose_tracks_keycodes() {
        let t0 = Instant::now();
        let mut router = InputRouter::new(EscapeHotkey::default(), false);
        router.on_focus_gained();

        // Key 'A' pressed BEFORE IME composition begins -> forwarded and tracked in held_keys.
        let down = router.on_key(InputSource::NativeWindow, 4, true, t0);
        assert_eq!(down.len(), 1);
        assert!(router.held_keys().contains(&4));

        // IME preedit starts, then OS autorepeat fires `down=true` for 'A'.
        let _ = router.on_ime_event(ImeEvent::StartComposition, t0);
        let repeat = router.on_key(InputSource::NativeWindow, 4, true, t0);
        assert!(repeat.is_empty());

        // Releasing 'A' MUST still emit remote key-up instead of stranding 'A'!
        let up = router.on_key(InputSource::NativeWindow, 4, false, t0);
        assert_eq!(
            up,
            vec![InputRouterAction::SendKey {
                hid_code: 4,
                down: false,
                mods: 0,
            }]
        );
        assert!(router.held_keys().is_empty());

        // Linux X11 compose invariants:
        #[cfg(target_os = "linux")]
        {
            let mut ime = PlatformImeAdapter::attach_x11();
            // 1. Dead acute (kc=48, 0xFE51) starts composition.
            assert!(ime.process_x11_keysym(48, 0xFE51, true));
            assert!(ime.is_composing());
            // Releasing an unrelated key (kc=38, 'a') pressed BEFORE dead key MUST NOT be swallowed!
            assert!(!ime.process_x11_keysym(38, 0x0061, false));
            // Dead key release IS swallowed.
            assert!(ime.process_x11_keysym(48, 0xFE51, false));
            // Base key 'e' (kc=26, 0x0065) composes to 'é' and ends composition.
            assert!(ime.process_x11_keysym(26, 0x0065, true));
            assert!(!ime.is_composing());
            // Base key 'e' release MUST ALSO be absorbed (no unmatched HID key-up!).
            assert!(ime.process_x11_keysym(26, 0x0065, false));
            let evs = ime.drain_events();
            assert!(evs.iter().any(|e| matches!(
                e,
                ImeEvent::Commit { text, .. } if text == "é"
            )));

            // 2. Dead key followed by direct Unicode keysym MUST clear pending_dead_keysym
            //    and emit EndComposition so the next ordinary char isn't accented!
            assert!(ime.process_x11_keysym(48, 0xFE51, true));
            assert!(ime.process_x11_keysym(50, 0x0100_4E2D, true)); // '中'
            assert!(!ime.is_composing());
            assert!(ime.process_x11_keysym(50, 0x0100_4E2D, false));
            // Next ordinary ASCII 'e' is NOT consumed as composed!
            assert!(!ime.process_x11_keysym(26, 0x0065, true));
        }
    }
}
