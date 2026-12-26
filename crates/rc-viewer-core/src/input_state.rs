// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Native OS input focus/capture state machine, local escape hotkey, held-key/button
//! tracking with guaranteed release-all-keys synthesis, and 500 ms input heartbeat
//! compatible with the controlled host's 1500 ms input-state lease.

use std::collections::BTreeSet;
use std::time::Duration;

use meshharbor_remote_control::permissions::Permissions;

use crate::datachannels::{InputMsg, MouseButton};
use crate::error::{Result, ViewerError};

/// Controlled host (`meshharbord`) input-state lease timeout (1500 ms).
pub const CONTROLLED_INPUT_LEASE_MS: u64 = 1500;
/// Periodic viewer input heartbeat interval (500 ms = 3x safety margin inside 1500 ms lease).
pub const INPUT_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);

/// Modifier bitmask matching MeshHarbor's `InputMsg::Key { mods }` wire format.
pub const MOD_CTRL: u8 = 0x01;
pub const MOD_SHIFT: u8 = 0x02;
pub const MOD_ALT: u8 = 0x04;
pub const MOD_META: u8 = 0x08;

/// Focus / capture lifecycle of the native viewer window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFocusState {
    Unfocused,
    Focused,
    Captured,
    ExclusiveFullscreen,
}

/// Configurable local escape hotkey (default `Ctrl+Alt+Shift+Q`).
///
/// Always intercepted locally BEFORE reaching the remote host so a user can NEVER
/// get trapped in captured or exclusive-fullscreen mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeHotkey {
    pub required_mods: u8,
    /// USB HID Usage Page 0x07 key code (`Q` = 0x14 = 20).
    pub hid_code: u32,
    pub display_label: String,
}

impl Default for EscapeHotkey {
    fn default() -> Self {
        Self::parse("Ctrl+Alt+Shift+Q").expect("default escape hotkey is valid")
    }
}

impl EscapeHotkey {
    /// Parse strings like `"Ctrl+Alt+Shift+Q"`, `"Ctrl+Alt+Escape"`, `"Meta+Shift+F12"`.
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ViewerError::InvalidConfig(
                "escape_hotkey cannot be empty".to_string(),
            ));
        }

        let mut mods = 0u8;
        let mut key_code: Option<u32> = None;

        for raw_part in trimmed.split('+') {
            let part = raw_part.trim();
            if part.is_empty() {
                continue;
            }
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => mods |= MOD_CTRL,
                "shift" => mods |= MOD_SHIFT,
                "alt" | "option" => mods |= MOD_ALT,
                "meta" | "super" | "cmd" | "command" | "win" => mods |= MOD_META,
                other => {
                    let code = key_name_to_hid(other).ok_or_else(|| {
                        ViewerError::InvalidConfig(format!("unknown hotkey key name: {part:?}"))
                    })?;
                    key_code = Some(code);
                }
            }
        }

        let hid_code = key_code.ok_or_else(|| {
            ViewerError::InvalidConfig(format!("escape_hotkey missing primary key: {spec:?}"))
        })?;

        Ok(Self {
            required_mods: mods,
            hid_code,
            display_label: trimmed.to_string(),
        })
    }

    #[inline]
    pub fn matches(&self, hid_code: u32, mods: u8) -> bool {
        hid_code == self.hid_code && (mods & self.required_mods) == self.required_mods
    }
}

/// Map common ASCII/function key names to USB HID Usage Page 0x07 codes.
pub fn key_name_to_hid(name: &str) -> Option<u32> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.len() == 1 {
        let b = lower.as_bytes()[0];
        if b.is_ascii_lowercase() {
            return Some(4 + (b - b'a') as u32); // 'a'=4 .. 'z'=29 ('q'=20)
        }
        if b.is_ascii_digit() {
            return Some(if b == b'0' { 39 } else { 30 + (b - b'1') as u32 });
        }
    }
    match lower.as_str() {
        "enter" | "return" => Some(40),
        "esc" | "escape" => Some(41),
        "backspace" => Some(42),
        "tab" => Some(43),
        "space" => Some(44),
        "f1" => Some(58),
        "f2" => Some(59),
        "f3" => Some(60),
        "f4" => Some(61),
        "f5" => Some(62),
        "f6" => Some(63),
        "f7" => Some(64),
        "f8" => Some(65),
        "f9" => Some(66),
        "f10" => Some(67),
        "f11" => Some(68),
        "f12" => Some(69),
        _ => None,
    }
}

/// Outcome of handling a local OS keyboard/pointer/focus event.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct InputTransition {
    /// Outbound wire messages to transmit to the remote host (empty if view-only
    /// or unfocused, or release-all sequence on blur/escape/disconnect).
    pub outbound: Vec<InputMsg>,
    /// True if the local escape hotkey triggered (viewer should exit fullscreen/capture).
    pub escaped_capture: bool,
    /// True iff this transition newly inserted a key or mouse button into the held set
    /// (false for key-repeat, duplicate press, releases, or motion). Unsent-press rollback
    /// MUST ONLY remove a key/button when `newly_pressed == true` so already-held inputs
    /// are never erased!
    pub newly_pressed: bool,
}

/// Native OS input state machine and held-input tracker.
///
/// Tracks native OS window focus (`native_focus`) independently from transport
/// availability (`transport_connected`), so a transport interruption releases all
/// held keys/buttons while allowing immediate input resumption upon reconnect if
/// the native window remained focused.
#[derive(Debug)]
pub struct InputStateMachine {
    native_focus: InputFocusState,
    transport_connected: bool,
    permissions: Permissions,
    escape_hotkey: EscapeHotkey,
    held_keys: BTreeSet<u32>,
    held_buttons: BTreeSet<MouseButton>,
    /// Physical HID keys locally consumed by [`EscapeHotkey`]; repeats and the
    /// corresponding key-up are suppressed locally until released.
    suppressed_escape_keys: BTreeSet<u32>,
    current_mods: u8,
    next_input_seq: u32,
    next_heartbeat_seq: u64,
}

impl InputStateMachine {
    pub fn new(permissions: Permissions, escape_hotkey: EscapeHotkey) -> Self {
        Self {
            native_focus: InputFocusState::Unfocused,
            transport_connected: true,
            permissions,
            escape_hotkey,
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
            suppressed_escape_keys: BTreeSet::new(),
            current_mods: 0,
            next_input_seq: 1,
            next_heartbeat_seq: 1,
        }
    }

    /// Effective focus state (returns [`InputFocusState::Unfocused`] while transport is
    /// unavailable, while preserving the underlying OS window focus in `native_focus`).
    pub fn state(&self) -> InputFocusState {
        if self.transport_connected {
            self.native_focus
        } else {
            InputFocusState::Unfocused
        }
    }

    pub fn native_focus(&self) -> InputFocusState {
        self.native_focus
    }

    pub fn is_transport_connected(&self) -> bool {
        self.transport_connected
    }

    pub fn escape_hotkey(&self) -> &EscapeHotkey {
        &self.escape_hotkey
    }

    pub fn can_send_input(&self) -> bool {
        self.transport_connected
            && self.permissions.contains(Permissions::INPUT)
            && !matches!(self.native_focus, InputFocusState::Unfocused)
    }

    pub fn held_keys(&self) -> &BTreeSet<u32> {
        &self.held_keys
    }

    pub fn held_buttons(&self) -> &BTreeSet<MouseButton> {
        &self.held_buttons
    }

    fn alloc_seq(&mut self) -> u32 {
        let s = self.next_input_seq;
        self.next_input_seq = self.next_input_seq.wrapping_add(1).max(1);
        s
    }

    /// Update negotiated permissions; if `Permissions::INPUT` was just revoked while
    /// keys/buttons are held, immediately synthesize release-all-keys!
    pub fn set_permissions(&mut self, permissions: Permissions) -> InputTransition {
        let had_input = self.permissions.contains(Permissions::INPUT);
        self.permissions = permissions;
        if had_input && !permissions.contains(Permissions::INPUT) {
            return InputTransition {
                outbound: self.release_all(),
                escaped_capture: false,
                newly_pressed: false,
            };
        }
        InputTransition::default()
    }

    /// Transport connected or resumed: restore effective input focus from actual
    /// native OS window focus (`native_focus`) and current permissions.
    pub fn on_transport_connected(&mut self) {
        self.transport_connected = true;
    }

    /// Transport disconnected or detached: mark transport unavailable and synthesize
    /// release-all-keys/buttons while preserving `native_focus` so reconnect restores
    /// input automatically if the window stayed focused.
    pub fn on_transport_disconnected(&mut self) -> InputTransition {
        self.transport_connected = false;
        self.suppressed_escape_keys.clear();
        InputTransition {
            outbound: self.release_all(),
            escaped_capture: false,
            newly_pressed: false,
        }
    }

    /// Window gained OS focus (`Unfocused -> Focused`).
    pub fn on_focus_gained(&mut self) {
        if self.native_focus == InputFocusState::Unfocused {
            self.native_focus = InputFocusState::Focused;
        }
    }

    /// Pointer/keyboard entered captured mode (`Focused -> Captured`).
    pub fn on_capture_acquired(&mut self) {
        match self.native_focus {
            InputFocusState::Unfocused | InputFocusState::Focused => {
                self.native_focus = InputFocusState::Captured;
            }
            InputFocusState::Captured | InputFocusState::ExclusiveFullscreen => {}
        }
    }

    /// Window entered exclusive fullscreen (`* -> ExclusiveFullscreen`).
    pub fn on_enter_fullscreen(&mut self) {
        self.native_focus = InputFocusState::ExclusiveFullscreen;
    }

    /// Window exited fullscreen (`ExclusiveFullscreen -> Focused`).
    pub fn on_exit_fullscreen(&mut self) -> InputTransition {
        if self.native_focus == InputFocusState::ExclusiveFullscreen {
            self.native_focus = InputFocusState::Focused;
            return InputTransition {
                outbound: self.release_all(),
                escaped_capture: true,
                newly_pressed: false,
            };
        }
        InputTransition::default()
    }

    /// Window lost OS focus (blur / Alt-Tab / OS dialog): transition `native_focus`
    /// to `Unfocused` and GUARANTEED release-all-keys & release-all-buttons!
    pub fn on_focus_lost(&mut self) -> InputTransition {
        self.native_focus = InputFocusState::Unfocused;
        self.suppressed_escape_keys.clear();
        InputTransition {
            outbound: self.release_all(),
            escaped_capture: false,
            newly_pressed: false,
        }
    }

    /// Session disconnected or viewer exiting: mark transport unavailable and
    /// GUARANTEED release-all-keys & release-all-buttons!
    pub fn on_disconnect_or_exit(&mut self) -> InputTransition {
        self.on_transport_disconnected()
    }

    /// Handle a local keyboard press/release event.
    ///
    /// Intercepts [`EscapeHotkey`] locally before forwarding to the remote host,
    /// releasing capture/fullscreen, synthesizing release-all-keys, and suppressing
    /// repeats and the matching key-up of the consumed escape key!
    pub fn on_key_event(&mut self, hid_code: u32, down: bool, mods: u8) -> InputTransition {
        self.current_mods = mods;

        if down {
            if self.suppressed_escape_keys.contains(&hid_code) {
                // Suppress key-repeat of an already-intercepted escape key.
                return InputTransition::default();
            }
            if self.escape_hotkey.matches(hid_code, mods) {
                self.suppressed_escape_keys.insert(hid_code);
                if matches!(
                    self.native_focus,
                    InputFocusState::Captured | InputFocusState::ExclusiveFullscreen
                ) {
                    self.native_focus = InputFocusState::Focused;
                }
                return InputTransition {
                    outbound: self.release_all(),
                    escaped_capture: true,
                    newly_pressed: false,
                };
            }
        } else if self.suppressed_escape_keys.remove(&hid_code) {
            // Suppress key-up of locally consumed escape key so remote never sees stray up.
            return InputTransition::default();
        }

        if !self.can_send_input() {
            return InputTransition::default();
        }

        let newly_pressed = if down {
            self.held_keys.insert(hid_code)
        } else {
            self.held_keys.remove(&hid_code);
            false
        };

        let seq = self.alloc_seq();
        InputTransition {
            outbound: vec![InputMsg::Key {
                code: hid_code,
                down,
                mods,
                seq: Some(seq),
            }],
            escaped_capture: false,
            newly_pressed,
        }
    }

    /// Handle a normalized mouse button press/release event.
    pub fn on_mouse_button(
        &mut self,
        btn: MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
    ) -> InputTransition {
        if !self.can_send_input() {
            return InputTransition::default();
        }
        let newly_pressed = if down {
            self.held_buttons.insert(btn)
        } else {
            self.held_buttons.remove(&btn);
            false
        };
        let seq = self.alloc_seq();
        InputTransition {
            outbound: vec![InputMsg::MouseButton {
                btn,
                down,
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                mon,
                seq: Some(seq),
            }],
            escaped_capture: false,
            newly_pressed,
        }
    }

    /// Handle a normalized pointer motion event.
    pub fn on_mouse_move(&mut self, x: f32, y: f32, mon: u8) -> InputTransition {
        if !self.can_send_input() {
            return InputTransition::default();
        }
        let seq = self.alloc_seq();
        InputTransition {
            outbound: vec![InputMsg::MouseMove {
                x: x.clamp(0.0, 1.0),
                y: y.clamp(0.0, 1.0),
                mon,
                seq: Some(seq),
            }],
            escaped_capture: false,
            newly_pressed: false,
        }
    }

    /// Route a direct wire [`InputMsg`] through the SAME focus, permission, escape-hotkey,
    /// and held-key/button tracking invariants as native OS events so direct API callers
    /// can NEVER bypass permissions/focus or desync held state.
    pub fn on_direct_input(&mut self, msg: InputMsg) -> Result<InputTransition> {
        match msg {
            InputMsg::Key {
                code, down, mods, ..
            } => {
                if !down && self.suppressed_escape_keys.contains(&code) {
                    return Ok(self.on_key_event(code, false, mods));
                }
                if down && self.escape_hotkey.matches(code, mods) {
                    return Ok(self.on_key_event(code, true, mods));
                }
                if !self.can_send_input() {
                    return Err(ViewerError::Input(
                        "input blocked by focus, permissions, or disconnected transport".into(),
                    ));
                }
                Ok(self.on_key_event(code, down, mods))
            }
            InputMsg::MouseButton {
                btn,
                down,
                x,
                y,
                mon,
                ..
            } => {
                if !self.can_send_input() {
                    return Err(ViewerError::Input(
                        "mouse button blocked by focus, permissions, or disconnected transport"
                            .into(),
                    ));
                }
                Ok(self.on_mouse_button(btn, down, x, y, mon))
            }
            InputMsg::MousePress { btn, .. } => {
                if !self.can_send_input() {
                    return Err(ViewerError::Input(
                        "mouse press blocked by focus, permissions, or disconnected transport"
                            .into(),
                    ));
                }
                let newly_pressed = self.held_buttons.insert(btn);
                let seq = self.alloc_seq();
                Ok(InputTransition {
                    outbound: vec![InputMsg::MousePress { btn, seq: Some(seq) }],
                    escaped_capture: false,
                    newly_pressed,
                })
            }
            InputMsg::MouseRelease { btn } => {
                self.held_buttons.remove(&btn);
                if !self.transport_connected || !self.permissions.contains(Permissions::INPUT) {
                    return Err(ViewerError::Input(
                        "mouse release blocked by permissions or disconnected transport".into(),
                    ));
                }
                Ok(InputTransition {
                    outbound: vec![InputMsg::MouseRelease { btn }],
                    escaped_capture: false,
                    newly_pressed: false,
                })
            }
            InputMsg::MouseMove { x, y, mon, .. } => {
                if !self.can_send_input() {
                    return Err(ViewerError::Input(
                        "mouse move blocked by focus, permissions, or disconnected transport"
                            .into(),
                    ));
                }
                Ok(self.on_mouse_move(x, y, mon))
            }
            InputMsg::Heartbeat { .. } => {
                if !self.transport_connected || !self.permissions.contains(Permissions::INPUT) {
                    return Err(ViewerError::Input(
                        "input heartbeat blocked by permissions or disconnected transport".into(),
                    ));
                }
                Ok(InputTransition {
                    outbound: vec![msg],
                    escaped_capture: false,
                    newly_pressed: false,
                })
            }
            other @ (InputMsg::MouseRel { .. }
            | InputMsg::MouseWheel { .. }
            | InputMsg::KeyText { .. }
            | InputMsg::Touch { .. }
            | InputMsg::Sas) => {
                if !self.can_send_input() {
                    return Err(ViewerError::Input(
                        "direct input blocked by focus, permissions, or disconnected transport"
                            .into(),
                    ));
                }
                Ok(InputTransition {
                    outbound: vec![other],
                    escaped_capture: false,
                    newly_pressed: false,
                })
            }
        }
    }

    /// Roll back local held-key/button tracking when an outbound press transition
    /// could not be transmitted on the wire (e.g. stalled behind a pending release or
    /// transport write failure), preventing phantom held keys in heartbeats or disconnects.
    ///
    /// Strictly removes the key/button ONLY when `newly_pressed == true` so rolling back
    /// an unsent key-repeat or duplicate mouse-press can NEVER erase an already-held key
    /// or mouse button (R4-P1-01).
    pub fn rollback_unsent_press(&mut self, msg: &InputMsg, newly_pressed: bool) {
        if !newly_pressed {
            return;
        }
        match *msg {
            InputMsg::Key { code, down: true, .. } => {
                self.held_keys.remove(&code);
            }
            InputMsg::MouseButton { btn, down: true, .. } | InputMsg::MousePress { btn, .. } => {
                self.held_buttons.remove(&btn);
            }
            _ => {}
        }
    }

    /// Synthesize deterministic idempotent release-all-keys & release-all-buttons
    /// messages (uses `InputMsg::MouseRelease` in-place so pointer is never warped
    /// to `(0, 0)` hot corners!).
    pub fn release_all(&mut self) -> Vec<InputMsg> {
        let mut out = Vec::with_capacity(self.held_buttons.len() + self.held_keys.len());
        for btn in std::mem::take(&mut self.held_buttons) {
            out.push(InputMsg::MouseRelease { btn });
        }
        for code in std::mem::take(&mut self.held_keys) {
            out.push(InputMsg::Key {
                code,
                down: false,
                mods: 0,
                seq: None,
            });
        }
        self.current_mods = 0;
        out
    }

    /// Produce the next periodic input heartbeat (sent every 500 ms so the controlled
    /// host's 1500 ms lease stays alive while keys are held, or clean when idle).
    pub fn next_heartbeat(&mut self, now_ms: u64) -> Option<InputMsg> {
        if !self.permissions.contains(Permissions::INPUT) {
            return None;
        }
        let seq = self.next_heartbeat_seq;
        self.next_heartbeat_seq = self.next_heartbeat_seq.wrapping_add(1).max(1);
        let held: Vec<u32> = self.held_keys.iter().copied().collect();
        Some(InputMsg::Heartbeat {
            seq,
            ts_ms: now_ms,
            held_keys: if held.is_empty() { None } else { Some(held) },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_hotkey_parses_default_and_releases_all_keys_without_forwarding_q() {
        let hotkey = EscapeHotkey::default();
        assert_eq!(hotkey.required_mods, MOD_CTRL | MOD_ALT | MOD_SHIFT);
        assert_eq!(hotkey.hid_code, 20); // 'Q'

        let mut sm = InputStateMachine::new(Permissions::VIEW | Permissions::INPUT, hotkey);
        sm.on_focus_gained();
        sm.on_enter_fullscreen();
        assert_eq!(sm.state(), InputFocusState::ExclusiveFullscreen);

        // Hold Ctrl (224), A (4), and Left mouse button.
        let t1 = sm.on_key_event(224, true, MOD_CTRL);
        assert_eq!(t1.outbound.len(), 1);
        let t2 = sm.on_key_event(4, true, MOD_CTRL);
        assert_eq!(t2.outbound.len(), 1);
        let t3 = sm.on_mouse_button(MouseButton::Left, true, 0.5, 0.5, 0);
        assert_eq!(t3.outbound.len(), 1);
        assert_eq!(sm.held_keys().len(), 2);
        assert_eq!(sm.held_buttons().len(), 1);

        // Press Ctrl+Alt+Shift+Q -> intercepted locally, exits fullscreen to Focused,
        // releases Left button in-place + keys 4 & 224, and NEVER forwards Q down!
        let esc = sm.on_key_event(20, true, MOD_CTRL | MOD_ALT | MOD_SHIFT);
        assert!(esc.escaped_capture);
        assert_eq!(sm.state(), InputFocusState::Focused);
        assert!(sm.held_keys().is_empty());
        assert!(sm.held_buttons().is_empty());
        assert_eq!(
            esc.outbound,
            vec![
                InputMsg::MouseRelease {
                    btn: MouseButton::Left
                },
                InputMsg::Key {
                    code: 4,
                    down: false,
                    mods: 0,
                    seq: None
                },
                InputMsg::Key {
                    code: 224,
                    down: false,
                    mods: 0,
                    seq: None
                },
            ]
        );
    }

    #[test]
    fn blur_disconnect_and_permission_revoke_synthesize_idempotent_release_all() {
        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        sm.on_focus_gained();
        sm.on_capture_acquired();
        sm.on_key_event(7, true, 0);
        sm.on_mouse_button(MouseButton::Right, true, 0.3, 0.7, 0);

        // Heartbeat carries held keys cleanly and is marked non-QoS-waking.
        let hb = sm.next_heartbeat(12345).unwrap();
        assert!(hb.is_heartbeat());
        assert!(!hb.wakes_video_qos());
        assert_eq!(
            hb,
            InputMsg::Heartbeat {
                seq: 1,
                ts_ms: 12345,
                held_keys: Some(vec![7]),
            }
        );

        // Blur releases all held inputs and transitions to Unfocused.
        let blur = sm.on_focus_lost();
        assert_eq!(sm.state(), InputFocusState::Unfocused);
        assert_eq!(blur.outbound.len(), 2);
        // Idempotent second call emits nothing.
        assert!(sm.on_disconnect_or_exit().outbound.is_empty());

        // Refocus, hold key, then revoke INPUT permission -> releases immediately.
        sm.on_transport_connected();
        sm.on_focus_gained();
        sm.on_key_event(8, true, 0);
        let revoked = sm.set_permissions(Permissions::VIEW);
        assert_eq!(revoked.outbound.len(), 1);
        assert!(!sm.can_send_input());
        assert!(sm.next_heartbeat(20000).is_none());
    }

    #[test]
    fn escape_key_repeats_and_release_are_suppressed_and_reconnect_restores_native_focus() {
        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        sm.on_focus_gained();
        sm.on_capture_acquired();
        assert!(sm.can_send_input());

        // Trigger escape hotkey (`Q` = 20 with Ctrl+Alt+Shift).
        let esc_down = sm.on_key_event(20, true, MOD_CTRL | MOD_ALT | MOD_SHIFT);
        assert!(esc_down.escaped_capture);
        assert_eq!(sm.state(), InputFocusState::Focused);
        // Key-repeat of Q while still held MUST be suppressed locally!
        let esc_repeat = sm.on_key_event(20, true, MOD_CTRL | MOD_ALT | MOD_SHIFT);
        assert!(!esc_repeat.escaped_capture);
        assert!(esc_repeat.outbound.is_empty());
        // Key-up of Q MUST be suppressed locally (never forwarded to remote)!
        let esc_up = sm.on_key_event(20, false, 0);
        assert!(esc_up.outbound.is_empty());
        // Subsequent ordinary Q press/release works normally again!
        let normal_q = sm.on_key_event(20, true, 0);
        assert_eq!(normal_q.outbound.len(), 1);
        assert_eq!(sm.on_key_event(20, false, 0).outbound.len(), 1);

        // Hold key A, then simulate transport disconnect while native window stays focused:
        assert_eq!(sm.on_key_event(4, true, 0).outbound.len(), 1);
        let disc = sm.on_transport_disconnected();
        assert_eq!(disc.outbound.len(), 1);
        assert_eq!(sm.state(), InputFocusState::Unfocused);
        assert!(!sm.can_send_input());
        assert_eq!(sm.native_focus(), InputFocusState::Focused);

        // Reconnect without a new OS focus event -> input focus immediately restored!
        sm.on_transport_connected();
        assert_eq!(sm.state(), InputFocusState::Focused);
        assert!(sm.can_send_input());
        assert_eq!(sm.on_key_event(4, true, 0).outbound.len(), 1);

        // If native window blurs while disconnected, reconnect MUST remain Unfocused!
        let _ = sm.on_transport_disconnected();
        let _ = sm.on_focus_lost();
        sm.on_transport_connected();
        assert_eq!(sm.state(), InputFocusState::Unfocused);
        assert!(!sm.can_send_input());
    }

    #[test]
    fn direct_input_respects_focus_permissions_and_tracks_held_keys_and_buttons() {
        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        // Unfocused -> direct key-down and mouse-press are rejected!
        assert!(
            sm.on_direct_input(InputMsg::Key {
                code: 4,
                down: true,
                mods: 0,
                seq: None,
            })
            .is_err()
        );
        assert!(
            sm.on_direct_input(InputMsg::MousePress {
                btn: MouseButton::Left,
                seq: None,
            })
            .is_err()
        );
        assert!(sm.held_keys().is_empty());
        assert!(sm.held_buttons().is_empty());

        // Focus gained -> direct key/button press succeeds and tracks held state!
        sm.on_focus_gained();
        let k_tr = sm
            .on_direct_input(InputMsg::Key {
                code: 4,
                down: true,
                mods: 0,
                seq: None,
            })
            .unwrap();
        assert_eq!(k_tr.outbound.len(), 1);
        assert!(sm.held_keys().contains(&4));

        let m_tr = sm
            .on_direct_input(InputMsg::MousePress {
                btn: MouseButton::Left,
                seq: None,
            })
            .unwrap();
        assert_eq!(m_tr.outbound.len(), 1);
        assert!(sm.held_buttons().contains(&MouseButton::Left));

        // Blur now synthesizes release-all for BOTH direct-pressed key and mouse button!
        let blur = sm.on_focus_lost();
        assert_eq!(blur.outbound.len(), 2);
        assert!(sm.held_keys().is_empty());
        assert!(sm.held_buttons().is_empty());
    }

    #[test]
    fn rollback_unsent_repeat_press_never_erases_already_held_key_or_button() {
        // R4-P1-01 regression test!
        let mut sm = InputStateMachine::new(
            Permissions::VIEW | Permissions::INPUT,
            EscapeHotkey::default(),
        );
        sm.on_focus_gained();

        // Initial press of A (4) and Left button -> newly_pressed == true.
        let a_first = sm.on_key_event(4, true, 0);
        assert!(a_first.newly_pressed);
        let btn_first = sm.on_mouse_button(MouseButton::Left, true, 0.5, 0.5, 0);
        assert!(btn_first.newly_pressed);

        // Repeat press of already-held A and Left button -> newly_pressed == false.
        let a_repeat = sm.on_key_event(4, true, 0);
        assert!(!a_repeat.newly_pressed);
        let btn_repeat = sm.on_mouse_button(MouseButton::Left, true, 0.5, 0.5, 0);
        assert!(!btn_repeat.newly_pressed);

        // Rolling back unsent repeat presses MUST NOT erase already-held A or Left!
        sm.rollback_unsent_press(&a_repeat.outbound[0], a_repeat.newly_pressed);
        sm.rollback_unsent_press(&btn_repeat.outbound[0], btn_repeat.newly_pressed);
        assert!(sm.held_keys().contains(&4));
        assert!(sm.held_buttons().contains(&MouseButton::Left));

        // Rolling back an unsent brand-new key C (6) DOES remove C!
        let c_new = sm.on_key_event(6, true, 0);
        assert!(c_new.newly_pressed);
        assert!(sm.held_keys().contains(&6));
        sm.rollback_unsent_press(&c_new.outbound[0], c_new.newly_pressed);
        assert!(!sm.held_keys().contains(&6));

        // Focus loss still synthesizes releases for A and Left!
        let blur = sm.on_focus_lost();
        assert_eq!(
            blur.outbound,
            vec![
                InputMsg::MouseRelease {
                    btn: MouseButton::Left
                },
                InputMsg::Key {
                    code: 4,
                    down: false,
                    mods: 0,
                    seq: None
                },
            ]
        );
    }
}
