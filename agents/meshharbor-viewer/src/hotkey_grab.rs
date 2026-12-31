// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Opt-in, focus-scoped OS system hotkey grabber (`MeshHarbor 9.6.0`).
//!
//! Safety & UX invariants:
//! - **Default OFF**; active ONLY when user enables it AND window is focused AND
//!   `Permissions::INPUT` is granted AND the floating HUD is NOT capturing input.
//! - **Un-interceptable Escape Hatch (`Ctrl+Alt+Shift+Q` or configured `EscapeHotkey`)**
//!   is evaluated **FIRST** inside the low-level OS hook callback — atomically disabling
//!   grab (`grab_active = false`), swallowing the escape chord, and waking the event loop
//!   to release all held inputs and exit fullscreen/pointer lock.
//! - **Windows**: dedicated lightweight Win32 message-pump thread running
//!   `SetWindowsHookExW(WH_KEYBOARD_LL)` checking foreground `HWND` and `!LLKHF_INJECTED`,
//!   mapping `(scanCode, LLKHF_EXTENDED)` to USB HID Usage 0x07.
//! - **macOS**: checks `CGPreflightListenEventAccess()` first (calm hint on denial, never
//!   crash); dedicated `CFRunLoop` thread running `CGEventTapCreate(kCGHIDEventTap, ...)`,
//!   auto-reenabling on `kCGEventTapDisabledByTimeout`, clean teardown on drop.
//! - **Linux X11**: focus-scoped `XGrabKeyboard` with immediate `XUngrabKeyboard` on
//!   escape, blur, HUD capture, or disable.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};

use meshharbor_rc_viewer_core::input_state::{
    EscapeHotkey, MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT,
};
use parking_lot::Mutex;

#[cfg(target_os = "macos")]
use crate::window::hid_modifier_bit;

/// Shared hook runtime state accessed lock-free by OS low-level hooks.
#[allow(dead_code)]
struct SharedHookState {
    focused: AtomicBool,
    grab_active: AtomicBool,
    target_window: AtomicIsize,
    escape_hotkey: EscapeHotkey,
    hook_mods: HookModifierBits,
    swallowed: SwallowedKeySet,
    events: Mutex<VecDeque<HotkeyGrabEvent>>,
    wake: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Events dispatched asynchronously from the OS low-level hotkey hook to the native event loop.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotkeyGrabEvent {
    /// A system shortcut key was swallowed from the local OS and must be forwarded to remote.
    InterceptedKey {
        hid_code: u32,
        down: bool,
        mods: u8,
    },
    /// Un-interceptable escape hotkey fired inside the low-level hook (`grab_active` is
    /// already atomically cleared to `false`).
    EscapeHotkeyTriggered,
    /// Platform requires user permission (e.g. macOS Input Monitoring) before hotkey grab
    /// can activate — surfaced calmly in the HUD without crashing.
    PermissionRequired(String),
}

/// Decision returned by the pure low-level hook evaluator.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDecision {
    /// Pass key through untouched to the local OS / normal window queue.
    PassThrough,
    /// Swallow key from the local OS and forward to the remote desktop via `InputRouter`.
    SwallowAndForward {
        hid_code: u32,
        down: bool,
        mods: u8,
    },
    /// Un-interceptable local escape hatch fired: swallow key, disable grab atomically,
    /// and notify the UI loop to release all held inputs & exit capture/fullscreen.
    EscapeTriggered,
}

/// Pure policy check determining whether OS system hotkey interception may be active right now.
#[inline]
pub const fn should_grab_active(
    enabled: bool,
    focused: bool,
    has_input_perm: bool,
    hud_capturing: bool,
) -> bool {
    enabled && focused && has_input_perm && !hud_capturing
}

/// Returns `true` if `(hid_code, mods)` is a local OS system shortcut that should be
/// swallowed from the host OS and forwarded directly to the remote desktop when hotkey grab
/// is active.
///
/// - Windows/Linux: `Win`/`Super` (`227`/`231`), `Alt+Tab`, `Alt+Esc`, `Ctrl+Esc`,
///   `Alt+F4`, `PrintScreen` (`70`), `Win+<key>`.
/// - macOS: `Cmd+Tab`, `Cmd+Space`, `Cmd+H`, `Cmd+Q`, `Cmd+W`, `Cmd+M`, `Cmd+Option+Esc`.
#[allow(dead_code)]
#[inline]
pub fn is_system_hotkey_combo(hid_code: u32, mods: u8) -> bool {
    let has_ctrl = (mods & MOD_CTRL) != 0;
    let has_alt = (mods & MOD_ALT) != 0;
    let has_meta = (mods & MOD_META) != 0;

    // Bare Win/Super/Cmd keys or PrintScreen.
    if matches!(hid_code, 227 | 231 | 70) {
        return true;
    }
    // Windows / Linux window-manager shortcuts:
    if has_alt && matches!(hid_code, 43 /* Tab */ | 41 /* Esc */ | 61 /* F4 */) {
        return true;
    }
    if has_ctrl && hid_code == 41 /* Ctrl+Esc (Start menu) */ {
        return true;
    }
    // macOS / Super-key combos (Cmd+Tab, Cmd+Space, Cmd+H, Cmd+Q, Cmd+W, Win+L/D/R/E/etc.):
    if has_meta
        && matches!(
            hid_code,
            43 /* Tab */
                | 44 /* Space */
                | 11 /* H */
                | 20 /* Q */
                | 26 /* W */
                | 16 /* M */
                | 41 /* Esc */
                | 7  /* D */
                | 8  /* E */
                | 15 /* L */
                | 21 /* R */
                | 22 /* S */
                | 27 /* X */
        )
    {
        return true;
    }
    false
}

/// Lock-free tracking of physical modifiers inside the low-level OS hook so escape-hatch
/// evaluation (`Ctrl+Alt+Shift+Q`) NEVER relies on stale window state or locks a mutex.
#[derive(Debug, Default)]
pub struct HookModifierBits {
    /// Bit `hid - 224` (`0..=7`) for physical HID modifier keys `224..=231`.
    bits: AtomicU8,
}

#[allow(dead_code)]
impl HookModifierBits {
    pub const fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    pub fn clear(&self) {
        self.bits.store(0, Ordering::Release);
    }

    pub fn update(&self, hid_code: u32, down: bool) -> u8 {
        if (224..=231).contains(&hid_code) {
            let side = 1u8 << (hid_code - 224);
            if down {
                self.bits.fetch_or(side, Ordering::AcqRel);
            } else {
                self.bits.fetch_and(!side, Ordering::AcqRel);
            }
        }
        self.mask()
    }

    /// Reconcile a macOS `flagsChanged` modifier transition side-independently using
    /// Apple's per-side device-dependent mask bits when present, and clearing both sides
    /// of a class whenever its aggregate modifier flag clears.
    #[cfg(any(target_os = "macos", test))]
    pub fn update_macos_side(&self, hid_code: u32, down: bool, aggregate_mods: u8) -> u8 {
        if (224..=231).contains(&hid_code) {
            let side = 1u8 << (hid_code - 224);
            if down {
                self.bits.fetch_or(side, Ordering::AcqRel);
            } else {
                self.bits.fetch_and(!side, Ordering::AcqRel);
            }
        }
        // Reconcile against authoritative aggregate flags so releasing both sides never leaks!
        let mut clear_mask = 0u8;
        if (aggregate_mods & MOD_CTRL) == 0 {
            clear_mask |= (1 << 0) | (1 << 4);
        }
        if (aggregate_mods & MOD_SHIFT) == 0 {
            clear_mask |= (1 << 1) | (1 << 5);
        }
        if (aggregate_mods & MOD_ALT) == 0 {
            clear_mask |= (1 << 2) | (1 << 6);
        }
        if (aggregate_mods & MOD_META) == 0 {
            clear_mask |= (1 << 3) | (1 << 7);
        }
        if clear_mask != 0 {
            self.bits.fetch_and(!clear_mask, Ordering::AcqRel);
        }
        self.mask() | aggregate_mods
    }

    pub fn mask(&self) -> u8 {
        let b = self.bits.load(Ordering::Acquire);
        let mut m = 0u8;
        if (b & ((1 << 0) | (1 << 4))) != 0 {
            m |= MOD_CTRL;
        }
        if (b & ((1 << 1) | (1 << 5))) != 0 {
            m |= MOD_SHIFT;
        }
        if (b & ((1 << 2) | (1 << 6))) != 0 {
            m |= MOD_ALT;
        }
        if (b & ((1 << 3) | (1 << 7))) != 0 {
            m |= MOD_META;
        }
        m
    }
}

/// Tracks up to 256 HID keys whose key-down was swallowed by the OS hook so the matching
/// key-up is ALSO swallowed cleanly even if modifiers were released first (preventing
/// stuck keys on the local OS!).
#[derive(Debug)]
pub struct SwallowedKeySet {
    words: [std::sync::atomic::AtomicU64; 4],
}

impl Default for SwallowedKeySet {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)]
impl SwallowedKeySet {
    pub const fn new() -> Self {
        Self {
            words: [
                std::sync::atomic::AtomicU64::new(0),
                std::sync::atomic::AtomicU64::new(0),
                std::sync::atomic::AtomicU64::new(0),
                std::sync::atomic::AtomicU64::new(0),
            ],
        }
    }

    pub fn insert(&self, hid: u32) {
        if let Some((idx, bit)) = Self::slot(hid) {
            self.words[idx].fetch_or(bit, Ordering::AcqRel);
        }
    }

    pub fn take(&self, hid: u32) -> bool {
        if let Some((idx, bit)) = Self::slot(hid) {
            (self.words[idx].fetch_and(!bit, Ordering::AcqRel) & bit) != 0
        } else {
            false
        }
    }

    pub fn clear(&self) {
        for w in &self.words {
            w.store(0, Ordering::Release);
        }
    }

    #[inline]
    fn slot(hid: u32) -> Option<(usize, u64)> {
        if hid >= 256 {
            return None;
        }
        Some(((hid / 64) as usize, 1u64 << (hid % 64)))
    }
}

/// Pure, lock-free low-level hook decision function:
/// 1. Evaluates the un-interceptable escape hotkey **FIRST** (even before `is_system_hotkey_combo`
///    and regardless of modifier order) — atomically clearing `grab_active` to `false`!
/// 2. If `!grab_active`, passes through untouched (unless releasing a previously swallowed key).
/// 3. If `(hid_code, mods)` is a system hotkey combo, swallows & forwards cleanly!
#[allow(dead_code)]
pub fn evaluate_low_level_key(
    hid_code: u32,
    down: bool,
    mods: u8,
    escape: &EscapeHotkey,
    grab_active: &AtomicBool,
    swallowed: &SwallowedKeySet,
) -> HookDecision {
    // 1. UN-INTERCEPTABLE ESCAPE HATCH EVALUATED FIRST!
    if down && escape.matches(hid_code, mods) {
        grab_active.store(false, Ordering::SeqCst);
        swallowed.clear();
        return HookDecision::EscapeTriggered;
    }

    // 2. If key-up corresponds to a key whose key-down we previously swallowed, swallow
    //    its key-up too so the local OS never sees an orphaned key-up!
    if !down && swallowed.take(hid_code) {
        return HookDecision::SwallowAndForward {
            hid_code,
            down: false,
            mods,
        };
    }

    if !grab_active.load(Ordering::Acquire) {
        return HookDecision::PassThrough;
    }

    // 3. Intercept system hotkey combos (and bare Win/Super/PrintScreen).
    if is_system_hotkey_combo(hid_code, mods) {
        if down {
            swallowed.insert(hid_code);
        }
        return HookDecision::SwallowAndForward {
            hid_code,
            down,
            mods,
        };
    }

    HookDecision::PassThrough
}

/// Map a macOS Carbon/AppKit virtual key code (`kCGKeyboardEventKeycode`) to a USB HID
/// Usage Page 0x07 code.
#[allow(dead_code)]
pub fn macos_vk_to_hid(vk: u16) -> Option<u32> {
    match vk {
        0x00 => Some(4),   // A
        0x01 => Some(22),  // S
        0x02 => Some(7),   // D
        0x03 => Some(9),   // F
        0x04 => Some(11),  // H
        0x05 => Some(10),  // G
        0x06 => Some(29),  // Z
        0x07 => Some(27),  // X
        0x08 => Some(6),   // C
        0x09 => Some(25),  // V
        0x0A => Some(100), // IntlBackslash
        0x0B => Some(5),   // B
        0x0C => Some(20),  // Q
        0x0D => Some(26),  // W
        0x0E => Some(8),   // E
        0x0F => Some(21),  // R
        0x10 => Some(28),  // Y
        0x11 => Some(23),  // T
        0x12 => Some(30),  // 1
        0x13 => Some(31),  // 2
        0x14 => Some(32),  // 3
        0x15 => Some(33),  // 4
        0x16 => Some(35),  // 6
        0x17 => Some(34),  // 5
        0x18 => Some(46),  // Equal
        0x19 => Some(38),  // 9
        0x1A => Some(36),  // 7
        0x1B => Some(45),  // Minus
        0x1C => Some(37),  // 8
        0x1D => Some(39),  // 0
        0x1E => Some(48),  // BracketRight
        0x1F => Some(18),  // O
        0x20 => Some(24),  // U
        0x21 => Some(47),  // BracketLeft
        0x22 => Some(12),  // I
        0x23 => Some(19),  // P
        0x24 => Some(40),  // Return
        0x25 => Some(15),  // L
        0x26 => Some(13),  // J
        0x27 => Some(52),  // Quote
        0x28 => Some(14),  // K
        0x29 => Some(51),  // Semicolon
        0x2A => Some(49),  // Backslash
        0x2B => Some(54),  // Comma
        0x2C => Some(56),  // Slash
        0x2D => Some(17),  // N
        0x2E => Some(16),  // M
        0x2F => Some(55),  // Period
        0x30 => Some(43),  // Tab
        0x31 => Some(44),  // Space
        0x32 => Some(53),  // Backquote
        0x33 => Some(42),  // Backspace
        0x35 => Some(41),  // Escape
        0x36 => Some(231), // RightCommand
        0x37 => Some(227), // LeftCommand
        0x38 => Some(225), // LeftShift
        0x39 => Some(57),  // CapsLock
        0x3A => Some(226), // LeftOption
        0x3B => Some(224), // LeftControl
        0x3C => Some(229), // RightShift
        0x3D => Some(230), // RightOption
        0x3E => Some(228), // RightControl
        0x60 => Some(62),  // F5
        0x61 => Some(63),  // F6
        0x62 => Some(64),  // F7
        0x63 => Some(60),  // F3
        0x64 => Some(65),  // F8
        0x65 => Some(66),  // F9
        0x67 => Some(68),  // F11
        0x6D => Some(67),  // F10
        0x6F => Some(69),  // F12
        0x73 => Some(74),  // Home
        0x74 => Some(75),  // PageUp
        0x75 => Some(76),  // ForwardDelete
        0x76 => Some(61),  // F4
        0x77 => Some(77),  // End
        0x78 => Some(59),  // F2
        0x79 => Some(78),  // PageDown
        0x7A => Some(58),  // F1
        0x7B => Some(80),  // LeftArrow
        0x7C => Some(79),  // RightArrow
        0x7D => Some(81),  // DownArrow
        0x7E => Some(82),  // UpArrow
        _ => None,
    }
}

#[allow(dead_code)]
impl SharedHookState {
    fn push_event(&self, ev: HotkeyGrabEvent) {
        {
            let mut q = self.events.lock();
            if q.len() >= 128 {
                q.pop_front();
            }
            q.push_back(ev);
        }
        if let Some(ref w) = self.wake {
            (w)();
        }
    }
}

/// Controller owning the opt-in focus-scoped OS system hotkey grab lifecycle.
pub struct HotkeyGrabController {
    enabled: bool,
    focused: bool,
    has_input_perm: bool,
    hud_capturing: bool,
    shared: Arc<SharedHookState>,
    #[cfg(target_os = "windows")]
    backend: Option<win32_hook::Win32HotkeyHook>,
    #[cfg(target_os = "macos")]
    backend: Option<macos_tap::MacOsEventTap>,
    #[cfg(target_os = "linux")]
    x11_grabbed: bool,
}

impl HotkeyGrabController {
    /// Create a new controller with OS hotkey grab **OFF by default**.
    pub fn new(
        escape_hotkey: EscapeHotkey,
        target_window: isize,
        has_input_perm: bool,
        wake: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        Self {
            enabled: false,
            focused: false,
            has_input_perm,
            hud_capturing: false,
            shared: Arc::new(SharedHookState {
                focused: AtomicBool::new(false),
                grab_active: AtomicBool::new(false),
                target_window: AtomicIsize::new(target_window),
                escape_hotkey,
                hook_mods: HookModifierBits::new(),
                swallowed: SwallowedKeySet::new(),
                events: Mutex::new(VecDeque::with_capacity(64)),
                wake,
            }),
            #[cfg(target_os = "windows")]
            backend: None,
            #[cfg(target_os = "macos")]
            backend: None,
            #[cfg(target_os = "linux")]
            x11_grabbed: false,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[allow(dead_code)]
    pub fn is_active(&self) -> bool {
        self.shared.grab_active.load(Ordering::Acquire)
    }

    pub fn escape_label(&self) -> &str {
        &self.shared.escape_hotkey.display_label
    }

    /// Update the target native window identifier (e.g. Win32 `HWND`).
    #[allow(dead_code)]
    pub fn set_target_window(&self, handle: isize) {
        self.shared.target_window.store(handle, Ordering::Release);
    }

    /// User toggled System Hotkey Grab ON or OFF from the floating HUD.
    /// Returns `true` if hotkey grab is now enabled (may remain `false` if permission denied).
    pub fn set_enabled(&mut self, enabled: bool) -> bool {
        if !enabled {
            self.enabled = false;
            self.shared.grab_active.store(false, Ordering::SeqCst);
            self.shared.hook_mods.clear();
            self.shared.swallowed.clear();
            self.stop_platform_hook();
            return false;
        }
        if !self.has_input_perm {
            self.enabled = false;
            self.shared.grab_active.store(false, Ordering::SeqCst);
            return false;
        }
        if !self.ensure_platform_hook_started() {
            self.enabled = false;
            self.shared.grab_active.store(false, Ordering::SeqCst);
            return false;
        }
        self.enabled = true;
        self.recompute_active();
        true
    }

    pub fn set_focused(&mut self, focused: bool) {
        self.focused = focused;
        self.shared.focused.store(focused, Ordering::SeqCst);
        if !focused {
            self.shared.hook_mods.clear();
            self.shared.swallowed.clear();
        }
        self.recompute_active();
    }

    pub fn set_input_permission(&mut self, allowed: bool) {
        self.has_input_perm = allowed;
        if !allowed && self.enabled {
            self.set_enabled(false);
            return;
        }
        self.recompute_active();
    }

    pub fn set_hud_capturing(&mut self, capturing: bool) {
        self.hud_capturing = capturing;
        self.recompute_active();
    }

    /// Immediately disable hotkey grab (e.g. when `Ctrl+Alt+Shift+Q` escape fires).
    pub fn force_disable_on_escape(&mut self) {
        self.set_enabled(false);
    }

    /// Drain all queued events produced by the OS low-level hook.
    #[allow(dead_code)]
    pub fn drain_events(&mut self) -> Vec<HotkeyGrabEvent> {
        let drained: Vec<HotkeyGrabEvent> = {
            let mut q = self.shared.events.lock();
            q.drain(..).collect()
        };
        if drained
            .iter()
            .any(|e| matches!(e, HotkeyGrabEvent::EscapeHotkeyTriggered))
        {
            self.enabled = false;
            self.shared.grab_active.store(false, Ordering::SeqCst);
            self.stop_platform_hook();
        }
        drained
    }

    fn recompute_active(&mut self) {
        let active = should_grab_active(
            self.enabled,
            self.focused,
            self.has_input_perm,
            self.hud_capturing,
        );
        self.shared.grab_active.store(active, Ordering::SeqCst);
        if !active {
            self.shared.swallowed.clear();
        }
    }

    /// Linux X11 helper: synchronize `XGrabKeyboard` / `XUngrabKeyboard` transitions cleanly
    /// (returns `Some(true)` to call `grab_keyboard`, `Some(false)` to call `ungrab_keyboard`,
    /// or `None` when X11 grab state is already synchronized).
    #[cfg(target_os = "linux")]
    pub fn poll_x11_grab_transition(&mut self) -> Option<bool> {
        let want = self.is_active();
        if want != self.x11_grabbed {
            self.x11_grabbed = want;
            Some(want)
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn note_x11_ungrabbed(&mut self) {
        self.x11_grabbed = false;
    }

    /// Called when the X11 server rejects `XGrabKeyboard` (`status != GrabStatus::SUCCESS`)
    /// so the controller and HUD immediately reset instead of falsely reporting grab active.
    #[cfg(target_os = "linux")]
    pub fn on_x11_grab_rejected(&mut self) {
        self.x11_grabbed = false;
        self.enabled = false;
        self.shared.grab_active.store(false, Ordering::SeqCst);
    }

    fn ensure_platform_hook_started(&mut self) -> bool {
        #[cfg(target_os = "windows")]
        {
            if self.backend.is_none() {
                match win32_hook::Win32HotkeyHook::start(self.shared.clone()) {
                    Ok(h) => self.backend = Some(h),
                    Err(msg) => {
                        self.shared
                            .push_event(HotkeyGrabEvent::PermissionRequired(msg));
                        return false;
                    }
                }
            }
            true
        }
        #[cfg(target_os = "macos")]
        {
            if self.backend.is_none() {
                match macos_tap::MacOsEventTap::start(self.shared.clone()) {
                    Ok(t) => self.backend = Some(t),
                    Err(msg) => {
                        self.shared
                            .push_event(HotkeyGrabEvent::PermissionRequired(msg));
                        return false;
                    }
                }
            }
            true
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            true
        }
    }

    fn stop_platform_hook(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.backend = None;
        }
        #[cfg(target_os = "macos")]
        {
            self.backend = None;
        }
    }
}

impl Drop for HotkeyGrabController {
    fn drop(&mut self) {
        self.enabled = false;
        self.shared.grab_active.store(false, Ordering::SeqCst);
        self.stop_platform_hook();
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Windows WH_KEYBOARD_LL Dedicated Thread
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
mod win32_hook {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize};
    use std::sync::mpsc;
    use std::thread::JoinHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LPARAM, LRESULT, WAIT_OBJECT_0, WPARAM};
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, INFINITE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GetForegroundWindow, HHOOK, KBDLLHOOKSTRUCT,
        LLKHF_EXTENDED, LLKHF_INJECTED, MSG, MsgWaitForMultipleObjects, PM_REMOVE, PeekMessageW,
        PostThreadMessageW, QS_ALLINPUT, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx,
        WH_KEYBOARD_LL, WM_KEYDOWN, WM_KEYUP, WM_QUIT, WM_SYSKEYDOWN, WM_SYSKEYUP,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateEventW(
            attrs: *const std::ffi::c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> HANDLE;
        fn SetEvent(handle: HANDLE) -> i32;
    }

    use crate::ime_adapter::win32_scancode_to_hid;

    static ACTIVE_STATE: Mutex<Option<Arc<SharedHookState>>> = Mutex::new(None);

    pub struct Win32HotkeyHook {
        thread_id: Arc<AtomicU32>,
        stop_event: AtomicUsize,
        thread: Option<JoinHandle<()>>,
    }

    impl Win32HotkeyHook {
        pub fn start(shared: Arc<SharedHookState>) -> Result<Self, String> {
            // Manual-reset kernel event guarantees wake even if PostThreadMessageW fails!
            let stop_handle: HANDLE =
                unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if stop_handle.is_null() {
                return Err("Failed to create Windows hotkey hook stop event".into());
            }
            let stop_raw = stop_handle as usize;

            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
            let thread_id = Arc::new(AtomicU32::new(0));
            let tid_bg = thread_id.clone();

            *ACTIVE_STATE.lock() = Some(shared);

            let handle = match std::thread::Builder::new()
                .name("mh-win-hotkey-hook".into())
                .spawn(move || unsafe {
                    let tid = GetCurrentThreadId();
                    tid_bg.store(tid, Ordering::Release);

                    let hhook: HHOOK = SetWindowsHookExW(
                        WH_KEYBOARD_LL,
                        Some(ll_keyboard_proc),
                        std::ptr::null_mut(),
                        0,
                    );
                    if hhook.is_null() {
                        let _ = ready_tx
                            .send(Err("Failed to install Windows keyboard shortcut hook".into()));
                        return;
                    }
                    let mut msg: MSG = std::mem::zeroed();
                    let _ = ready_tx.send(Ok(()));

                    let wait_handles = [stop_raw as HANDLE];
                    loop {
                        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                            if msg.message == WM_QUIT {
                                let _ = UnhookWindowsHookEx(hhook);
                                return;
                            }
                            TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                        let wait_res = MsgWaitForMultipleObjects(
                            1,
                            wait_handles.as_ptr(),
                            0,
                            INFINITE,
                            QS_ALLINPUT,
                        );
                        if wait_res == WAIT_OBJECT_0 || wait_res == 0xFFFF_FFFF {
                            break;
                        }
                    }
                    let _ = UnhookWindowsHookEx(hhook);
                }) {
                Ok(h) => h,
                Err(e) => {
                    *ACTIVE_STATE.lock() = None;
                    unsafe {
                        let _ = CloseHandle(stop_handle);
                    }
                    return Err(format!("failed to spawn hotkey hook thread: {e}"));
                }
            };

            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    thread_id,
                    stop_event: AtomicUsize::new(stop_raw),
                    thread: Some(handle),
                }),
                Ok(Err(e)) => {
                    *ACTIVE_STATE.lock() = None;
                    let _ = handle.join();
                    unsafe {
                        let _ = CloseHandle(stop_handle);
                    }
                    Err(e)
                }
                Err(_) => {
                    *ACTIVE_STATE.lock() = None;
                    let _ = handle.join();
                    unsafe {
                        let _ = CloseHandle(stop_handle);
                    }
                    Err("Windows hotkey hook thread exited unexpectedly".into())
                }
            }
        }
    }

    impl Drop for Win32HotkeyHook {
        fn drop(&mut self) {
            let stop_raw = self.stop_event.swap(0, Ordering::AcqRel);
            if stop_raw != 0 {
                unsafe {
                    let _ = SetEvent(stop_raw as HANDLE);
                }
            }
            let tid = self.thread_id.load(Ordering::Acquire);
            if tid != 0 {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
                }
            }
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
            if stop_raw != 0 {
                unsafe {
                    let _ = CloseHandle(stop_raw as HANDLE);
                }
            }
            *ACTIVE_STATE.lock() = None;
        }
    }

    unsafe extern "system" fn ll_keyboard_proc(
        n_code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if n_code < 0 || lparam == 0 {
            return unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) };
        }
        let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
        // Ignore injected synthetic input (prevents feedback loops & respects automation).
        if (kb.flags & LLKHF_INJECTED) != 0 {
            return unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) };
        }
        let down = match wparam as u32 {
            WM_KEYDOWN | WM_SYSKEYDOWN => true,
            WM_KEYUP | WM_SYSKEYUP => false,
            _ => return unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) },
        };

        let Some(state) = ACTIVE_STATE.try_lock().and_then(|g| g.clone()) else {
            return unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) };
        };

        // Strictly scope interception to our own foreground HWND!
        let target_hwnd = state.target_window.load(Ordering::Acquire);
        let fg = unsafe { GetForegroundWindow() } as isize;
        if target_hwnd == 0 || fg != target_hwnd {
            return unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) };
        }

        let extended = (kb.flags & LLKHF_EXTENDED) != 0;
        let Some(hid_code) = win32_scancode_to_hid(kb.scanCode as u16, extended) else {
            return unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) };
        };
        let mods = state.hook_mods.update(hid_code, down);

        match evaluate_low_level_key(
            hid_code,
            down,
            mods,
            &state.escape_hotkey,
            &state.grab_active,
            &state.swallowed,
        ) {
            HookDecision::PassThrough => {
                unsafe { CallNextHookEx(std::ptr::null_mut(), n_code, wparam, lparam) }
            }
            HookDecision::SwallowAndForward {
                hid_code,
                down,
                mods,
            } => {
                state.push_event(HotkeyGrabEvent::InterceptedKey {
                    hid_code,
                    down,
                    mods,
                });
                1
            }
            HookDecision::EscapeTriggered => {
                state.push_event(HotkeyGrabEvent::EscapeHotkeyTriggered);
                1
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// macOS CGEventTap Dedicated CFRunLoop Thread
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
mod macos_tap {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    type CGEventTapProxy = *mut c_void;
    type CGEventRef = *mut c_void;
    type CFMachPortRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFRunLoopRef = *mut c_void;
    type CFStringRef = *const c_void;
    type CGEventType = u32;
    type CGEventMask = u64;
    type CGEventFlags = u64;

    const K_CG_HID_EVENT_TAP: u32 = 0;
    const K_CG_HEAD_INSERT_EVENT_TAP: u32 = 0;
    const K_CG_EVENT_TAP_OPTION_DEFAULT: u32 = 0;
    const K_CG_EVENT_KEY_DOWN: CGEventType = 10;
    const K_CG_EVENT_KEY_UP: CGEventType = 11;
    const K_CG_EVENT_FLAGS_CHANGED: CGEventType = 12;
    const K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT: CGEventType = 0xFFFF_FFFE;
    const K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT: CGEventType = 0xFFFF_FFFF;
    const K_CG_KEYBOARD_EVENT_KEYCODE: u32 = 9;
    /// macOS SDK `kCGEventTargetUnixProcessID = 40` (field 41 is SourceUnixProcessID).
    const K_CG_EVENT_TARGET_UNIX_PROCESS_ID: u32 = 40;

    // macOS IOKit/AppKit device-dependent per-side modifier flags in lower 16 bits of CGEventFlags:
    const NX_DEVICELCTLKEYMASK: CGEventFlags = 0x0000_0001;
    const NX_DEVICELSHIFTKEYMASK: CGEventFlags = 0x0000_0002;
    const NX_DEVICERSHIFTKEYMASK: CGEventFlags = 0x0000_0004;
    const NX_DEVICELCMDKEYMASK: CGEventFlags = 0x0000_0008;
    const NX_DEVICERCMDKEYMASK: CGEventFlags = 0x0000_0010;
    const NX_DEVICELALTKEYMASK: CGEventFlags = 0x0000_0020;
    const NX_DEVICERALTKEYMASK: CGEventFlags = 0x0000_0040;
    const NX_DEVICERCTLKEYMASK: CGEventFlags = 0x0000_2000;
    const NX_DEVICE_MOD_ANY: CGEventFlags = NX_DEVICELCTLKEYMASK
        | NX_DEVICELSHIFTKEYMASK
        | NX_DEVICERSHIFTKEYMASK
        | NX_DEVICELCMDKEYMASK
        | NX_DEVICERCMDKEYMASK
        | NX_DEVICELALTKEYMASK
        | NX_DEVICERALTKEYMASK
        | NX_DEVICERCTLKEYMASK;

    const K_CG_EVENT_FLAG_MASK_SHIFT: CGEventFlags = 0x0002_0000;
    const K_CG_EVENT_FLAG_MASK_CONTROL: CGEventFlags = 0x0004_0000;
    const K_CG_EVENT_FLAG_MASK_ALTERNATE: CGEventFlags = 0x0008_0000;
    const K_CG_EVENT_FLAG_MASK_COMMAND: CGEventFlags = 0x0010_0000;

    type CGEventTapCallBack = unsafe extern "C" fn(
        proxy: CGEventTapProxy,
        event_type: CGEventType,
        event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightListenEventAccess() -> bool;
        fn CGEventTapCreate(
            tap: u32,
            place: u32,
            options: u32,
            events_of_interest: CGEventMask,
            callback: CGEventTapCallBack,
            user_info: *mut c_void,
        ) -> CFMachPortRef;
        fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
        fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
        fn CGEventGetFlags(event: CGEventRef) -> CGEventFlags;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFRunLoopCommonModes: CFStringRef;
        static kCFRunLoopDefaultMode: CFStringRef;
        fn CFMachPortCreateRunLoopSource(
            allocator: *const c_void,
            port: CFMachPortRef,
            order: isize,
        ) -> CFRunLoopSourceRef;
        fn CFMachPortInvalidate(port: CFMachPortRef);
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
        fn CFRunLoopRunInMode(
            mode: CFStringRef,
            seconds: f64,
            return_after_source_handled: bool,
        ) -> i32;
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn CFRelease(cf: *const c_void);
    }

    struct TapContext {
        shared: Arc<SharedHookState>,
        tap_port: AtomicUsize,
        shutting_down: Arc<AtomicBool>,
        self_pid: u32,
    }

    pub struct MacOsEventTap {
        run_loop: Arc<AtomicUsize>,
        ctx_shutting_down: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl MacOsEventTap {
        pub fn start(shared: Arc<SharedHookState>) -> Result<Self, String> {
            // Check permission calmly first — never crash or hang if denied!
            let granted = unsafe { CGPreflightListenEventAccess() };
            if !granted {
                return Err(
                    "Enable Input Monitoring in System Settings > Privacy & Security to capture macOS system shortcuts."
                        .into(),
                );
            }

            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
            let run_loop = Arc::new(AtomicUsize::new(0));
            let rl_bg = run_loop.clone();
            let shutting_down = Arc::new(AtomicBool::new(false));
            let shutting_down_bg = shutting_down.clone();
            let self_pid = std::process::id();

            let handle = std::thread::Builder::new()
                .name("mh-macos-hotkey-tap".into())
                .spawn(move || unsafe {
                    let mask: CGEventMask = (1u64 << K_CG_EVENT_KEY_DOWN)
                        | (1u64 << K_CG_EVENT_KEY_UP)
                        | (1u64 << K_CG_EVENT_FLAGS_CHANGED);

                    let ctx = Box::new(TapContext {
                        shared,
                        tap_port: AtomicUsize::new(0),
                        shutting_down: shutting_down_bg.clone(),
                        self_pid,
                    });
                    let ctx_ptr = Box::into_raw(ctx);

                    let port = CGEventTapCreate(
                        K_CG_HID_EVENT_TAP,
                        K_CG_HEAD_INSERT_EVENT_TAP,
                        K_CG_EVENT_TAP_OPTION_DEFAULT,
                        mask,
                        event_tap_callback,
                        ctx_ptr as *mut c_void,
                    );
                    if port.is_null() {
                        drop(Box::from_raw(ctx_ptr));
                        let _ = ready_tx.send(Err(
                            "macOS refused shortcut capture; verify Input Monitoring permission."
                                .into(),
                        ));
                        return;
                    }
                    (*ctx_ptr).tap_port.store(port as usize, Ordering::Release);

                    let source = CFMachPortCreateRunLoopSource(std::ptr::null(), port, 0);
                    if source.is_null() {
                        CGEventTapEnable(port, false);
                        CFMachPortInvalidate(port);
                        CFRelease(port);
                        drop(Box::from_raw(ctx_ptr));
                        let _ = ready_tx
                            .send(Err("Failed to create macOS CFRunLoop source".into()));
                        return;
                    }

                    let rl = CFRunLoopGetCurrent();
                    rl_bg.store(rl as usize, Ordering::Release);
                    CFRunLoopAddSource(rl, source, kCFRunLoopCommonModes);
                    CGEventTapEnable(port, true);
                    let _ = ready_tx.send(Ok(()));

                    // Bounded CFRunLoopRunInMode iterations prevent any startup/Drop race
                    // where CFRunLoopStop fires before CFRunLoopRun begins!
                    while !shutting_down_bg.load(Ordering::Acquire) {
                        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
                    }

                    // Detach and invalidate run-loop source + mach port BEFORE freeing TapContext!
                    rl_bg.store(0, Ordering::SeqCst);
                    CGEventTapEnable(port, false);
                    CFRunLoopRemoveSource(rl, source, kCFRunLoopCommonModes);
                    CFRunLoopSourceInvalidate(source);
                    CFMachPortInvalidate(port);
                    CFRelease(source);
                    CFRelease(port);
                    drop(Box::from_raw(ctx_ptr));
                })
                .map_err(|e| format!("failed to spawn macOS hotkey tap thread: {e}"))?;

            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    run_loop,
                    ctx_shutting_down: shutting_down,
                    thread: Some(handle),
                }),
                Ok(Err(e)) => {
                    let _ = handle.join();
                    Err(e)
                }
                Err(_) => {
                    let _ = handle.join();
                    Err("macOS hotkey tap thread exited unexpectedly".into())
                }
            }
        }
    }

    impl Drop for MacOsEventTap {
        fn drop(&mut self) {
            self.ctx_shutting_down.store(true, Ordering::SeqCst);
            let rl = self.run_loop.load(Ordering::Acquire);
            if rl != 0 {
                unsafe {
                    CFRunLoopStop(rl as CFRunLoopRef);
                }
            }
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
        }
    }

    fn cg_flags_to_mods(flags: CGEventFlags) -> u8 {
        let mut m = 0u8;
        if (flags & K_CG_EVENT_FLAG_MASK_CONTROL) != 0 {
            m |= MOD_CTRL;
        }
        if (flags & K_CG_EVENT_FLAG_MASK_SHIFT) != 0 {
            m |= MOD_SHIFT;
        }
        if (flags & K_CG_EVENT_FLAG_MASK_ALTERNATE) != 0 {
            m |= MOD_ALT;
        }
        if (flags & K_CG_EVENT_FLAG_MASK_COMMAND) != 0 {
            m |= MOD_META;
        }
        m
    }

    fn macos_side_modifier_is_down(hid_code: u32, flags: CGEventFlags, cg_mods: u8) -> bool {
        if (flags & NX_DEVICE_MOD_ANY) != 0 {
            let side_mask = match hid_code {
                224 => NX_DEVICELCTLKEYMASK,
                225 => NX_DEVICELSHIFTKEYMASK,
                226 => NX_DEVICELALTKEYMASK,
                227 => NX_DEVICELCMDKEYMASK,
                228 => NX_DEVICERCTLKEYMASK,
                229 => NX_DEVICERSHIFTKEYMASK,
                230 => NX_DEVICERALTKEYMASK,
                231 => NX_DEVICERCMDKEYMASK,
                _ => 0,
            };
            if side_mask != 0 {
                return (flags & side_mask) != 0;
            }
        }
        let bit = hid_modifier_bit(hid_code);
        bit != 0 && (cg_mods & bit) != 0
    }

    unsafe extern "C" fn event_tap_callback(
        _proxy: CGEventTapProxy,
        event_type: CGEventType,
        event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef {
        if user_info.is_null() {
            return event;
        }
        let ctx = unsafe { &*(user_info as *const TapContext) };
        if event_type == K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT
            || event_type == K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT
        {
            if !ctx.shutting_down.load(Ordering::Acquire) {
                let port = ctx.tap_port.load(Ordering::Acquire);
                if port != 0 {
                    unsafe {
                        CGEventTapEnable(port as CFMachPortRef, true);
                    }
                }
            }
            return event;
        }
        if event.is_null() || ctx.shutting_down.load(Ordering::Acquire) {
            return event;
        }
        // Strictly verify foreground viewer focus & target PID (SDK field 40) BEFORE any
        // interception — including escape handling — so background viewer never steals keys!
        if !ctx.shared.focused.load(Ordering::Acquire) {
            return event;
        }
        let target_pid =
            unsafe { CGEventGetIntegerValueField(event, K_CG_EVENT_TARGET_UNIX_PROCESS_ID) };
        if target_pid > 0 && target_pid as u32 != ctx.self_pid {
            return event;
        }

        let vk = unsafe { CGEventGetIntegerValueField(event, K_CG_KEYBOARD_EVENT_KEYCODE) };
        let Some(hid_code) = macos_vk_to_hid(vk as u16) else {
            return event;
        };
        let raw_flags = unsafe { CGEventGetFlags(event) };
        let cg_mods = cg_flags_to_mods(raw_flags);

        let down = match event_type {
            K_CG_EVENT_KEY_DOWN => true,
            K_CG_EVENT_KEY_UP => false,
            K_CG_EVENT_FLAGS_CHANGED => {
                if hid_modifier_bit(hid_code) == 0 {
                    return event;
                }
                macos_side_modifier_is_down(hid_code, raw_flags, cg_mods)
            }
            _ => return event,
        };

        let mods = ctx
            .shared
            .hook_mods
            .update_macos_side(hid_code, down, cg_mods);
        match evaluate_low_level_key(
            hid_code,
            down,
            mods,
            &ctx.shared.escape_hotkey,
            &ctx.shared.grab_active,
            &ctx.shared.swallowed,
        ) {
            HookDecision::PassThrough => event,
            HookDecision::SwallowAndForward {
                hid_code,
                down,
                mods,
            } => {
                ctx.shared.push_event(HotkeyGrabEvent::InterceptedKey {
                    hid_code,
                    down,
                    mods,
                });
                std::ptr::null_mut()
            }
            HookDecision::EscapeTriggered => {
                ctx.shared
                    .push_event(HotkeyGrabEvent::EscapeHotkeyTriggered);
                std::ptr::null_mut()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grab_policy_defaults_off_and_requires_enabled_focused_input_and_no_hud_capture() {
        assert!(!should_grab_active(false, true, true, false));
        assert!(!should_grab_active(true, false, true, false));
        assert!(!should_grab_active(true, true, false, false));
        assert!(!should_grab_active(true, true, true, true));
        assert!(should_grab_active(true, true, true, false));

        let mut ctrl = HotkeyGrabController::new(EscapeHotkey::default(), 0, true, None);
        assert!(!ctrl.is_enabled());
        assert!(!ctrl.is_active());

        // Focus alone does not activate grab when disabled.
        ctrl.set_focused(true);
        assert!(!ctrl.is_active());
    }

    #[test]
    fn escape_hotkey_is_evaluated_first_and_atomically_disables_grab() {
        let escape = EscapeHotkey::default(); // Ctrl+Alt+Shift+Q (HID 20)
        let grab_active = AtomicBool::new(true);
        let swallowed = SwallowedKeySet::new();
        let mods = HookModifierBits::new();

        // While grab is active, Alt+Tab is swallowed & forwarded.
        let m_alt = mods.update(226, true);
        assert_eq!(
            evaluate_low_level_key(43, true, m_alt, &escape, &grab_active, &swallowed),
            HookDecision::SwallowAndForward {
                hid_code: 43,
                down: true,
                mods: MOD_ALT,
            }
        );
        // Even if Alt is released first, Tab key-up MUST still be swallowed!
        let m_none = mods.update(226, false);
        assert_eq!(
            evaluate_low_level_key(43, false, m_none, &escape, &grab_active, &swallowed),
            HookDecision::SwallowAndForward {
                hid_code: 43,
                down: false,
                mods: 0,
            }
        );

        // Press Ctrl+Alt+Shift+Q -> MUST trigger EscapeTriggered AND atomically flip grab_active = false!
        let _ = mods.update(224, true);
        let _ = mods.update(226, true);
        let m_esc = mods.update(225, true);
        assert_eq!(
            evaluate_low_level_key(20, true, m_esc, &escape, &grab_active, &swallowed),
            HookDecision::EscapeTriggered
        );
        assert!(
            !grab_active.load(Ordering::Acquire),
            "escape hatch MUST atomically clear grab_active inside low-level hook"
        );

        // Subsequent Alt+Tab MUST pass through to local OS now that grab_active == false!
        assert_eq!(
            evaluate_low_level_key(43, true, MOD_ALT, &escape, &grab_active, &swallowed),
            HookDecision::PassThrough
        );
    }

    #[test]
    fn system_hotkey_combos_match_windows_macos_and_linux_shortcuts() {
        assert!(is_system_hotkey_combo(227, MOD_META)); // LWin / LCmd
        assert!(is_system_hotkey_combo(70, 0)); // PrintScreen
        assert!(is_system_hotkey_combo(43, MOD_ALT)); // Alt+Tab
        assert!(is_system_hotkey_combo(41, MOD_ALT)); // Alt+Esc
        assert!(is_system_hotkey_combo(41, MOD_CTRL)); // Ctrl+Esc
        assert!(is_system_hotkey_combo(61, MOD_ALT)); // Alt+F4
        assert!(is_system_hotkey_combo(43, MOD_META)); // Cmd+Tab
        assert!(is_system_hotkey_combo(44, MOD_META)); // Cmd+Space
        assert!(is_system_hotkey_combo(20, MOD_META)); // Cmd+Q
        assert!(is_system_hotkey_combo(26, MOD_META)); // Cmd+W
        assert!(is_system_hotkey_combo(11, MOD_META)); // Cmd+H
        // Ordinary typing keys MUST pass through!
        assert!(!is_system_hotkey_combo(4, 0)); // 'A'
        assert!(!is_system_hotkey_combo(6, MOD_CTRL)); // Ctrl+C
    }

    #[test]
    fn macos_side_modifier_reconciliation_tracks_left_and_right_command_independently() {
        let bits = HookModifierBits::new();
        // Press Left Command (227), then Right Command (231)
        assert_eq!(bits.update_macos_side(227, true, MOD_META), MOD_META);
        assert_eq!(bits.update_macos_side(231, true, MOD_META), MOD_META);
        // Release Left Command while Right Command remains held -> MOD_META MUST remain set!
        assert_eq!(bits.update_macos_side(227, false, MOD_META), MOD_META);
        // Release Right Command -> aggregate MOD_META clears to 0 -> both sides clear cleanly!
        assert_eq!(bits.update_macos_side(231, false, 0), 0);
        assert_eq!(bits.mask(), 0);
    }
}
