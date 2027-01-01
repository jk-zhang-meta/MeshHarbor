// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Apple Native Sequoia Minimal RC-Only Floating HUD controller (`MeshHarbor 9.6.0`).
//!
//! Architectural guarantees:
//! - **H2-Hybrid Direct Flip Zero-Overhead Bypass**: after `2.5 s` of pointer/keyboard
//!   inactivity, opacity animates smoothly to `0.0` and `build_render_packet()` emits
//!   `HudRenderPacket { opacity: 0.0, surface: None, blur_enabled: false, .. }` so GPU
//!   presenters bypass offscreen Kawase blur passes completely.
//! - **Independent 16 ms (60 Hz) Animation Scheduler**: [`HudController::next_wakeup_deadline`]
//!   requests `16 ms` ticks ONLY while opacity/slide animation is in flight — ZERO idle wakeups
//!   when hidden or statically resting!
//! - **Strict Input Ownership**: whenever pointer coordinates hit the visible HUD capsule,
//!   an open popover, or the audio slider (OR keyboard focus is active via `Ctrl+Alt+Shift+H`),
//!   ALL remote mouse/wheel/click forwarding is suspended so clicks NEVER leak to the remote host.

pub mod actions;
pub mod layout;
pub mod text_raster;

use std::time::{Duration, Instant};

use meshharbor_rc_viewer_core::datachannels::{
    DisplayDescriptor, HostInputCaps, PrivacyStateMsg,
};
use meshharbor_rc_viewer_core::session::ViewerStatsSnapshot;
use meshharbor_rc_viewer_core::{HudRenderPacket, Permissions, ScalingMode};

use crate::hud::actions::HudAction;
use crate::hud::layout::{
    HudControlId, HudErrorButton, HudFatalError, HudFileTransferBanner, HudHitTarget, HudLayout,
    HudPopoverActionId, HudPopoverKind, HudState, HudThemeMode,
};
use crate::hud::text_raster::HudTextRasterizer;

/// Auto-hide idle delay (`2.5 s`) before capsule smoothly fades out to `opacity == 0.0`.
pub const HUD_AUTO_HIDE_DELAY: Duration = Duration::from_millis(2500);
/// Purposeful Apple Native ease-out cubic animation duration (`220 ms`).
pub const HUD_ANIMATION_DURATION: Duration = Duration::from_millis(220);
/// Independent 60 Hz animation frame step (`16 ms`), active ONLY while animating!
pub const HUD_ANIMATION_INTERVAL: Duration = Duration::from_millis(16);
/// Duration to display transient hints (e.g. macOS Input Monitoring permission or escape key hint).
const HUD_HINT_TTL: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Copy)]
struct HudAnimation {
    from: f32,
    to: f32,
    started_at: Instant,
    duration: Duration,
}

impl HudAnimation {
    fn value_at(&self, now: Instant) -> (f32, bool) {
        let elapsed = now.saturating_duration_since(self.started_at);
        let dur_s = self.duration.as_secs_f32().max(0.001);
        let raw_t = (elapsed.as_secs_f32() / dur_s).clamp(0.0, 1.0);
        // Apple Native ease-out cubic: 1 - (1 - t)^3
        let eased = 1.0 - (1.0 - raw_t).powi(3);
        let val = self.from + (self.to - self.from) * eased;
        (val, raw_t >= 1.0)
    }
}

/// Complete Sequoia floating HUD state machine, layout cache, 16 ms animation scheduler,
/// and dirty-cached RGBA8 surface owner.
pub struct HudController {
    state: HudState,
    physical_size: (u32, u32),
    scale_factor: f64,
    opacity: f32,
    animation: Option<HudAnimation>,
    /// Persistent 60 Hz (`16 ms`) cadence gate so sub-16 ms event loop polls never
    /// advance HUD animation faster than 60 Hz or trigger unnecessary redraws.
    next_anim_frame_at: Option<Instant>,
    hide_at: Option<Instant>,
    hint_expires_at: Option<Instant>,
    transfer_done_expires_at: Option<Instant>,
    next_privacy_req_seq: u64,
    pending_privacy_req_id: Option<String>,
    has_user_privacy_toggle: bool,
    dragging_volume_slider: bool,
    pointer_pos: (f32, f32),
    layout: HudLayout,
    rasterizer: HudTextRasterizer,
}

#[allow(dead_code)]
impl HudController {
    pub fn new(
        permissions: Permissions,
        host_caps: HostInputCaps,
        escape_hotkey_label: String,
        audio_enabled: bool,
        physical_size: (u32, u32),
        scale_factor: f64,
        now: Instant,
    ) -> Self {
        let state = HudState::new(permissions, host_caps, escape_hotkey_label, audio_enabled);
        let layout = HudLayout::compute(&state, physical_size, scale_factor, 1.0);
        Self {
            state,
            physical_size,
            scale_factor,
            // Briefly visible on connect so user discovers the capsule, then auto-hides after 2.5 s!
            opacity: 1.0,
            animation: None,
            next_anim_frame_at: None,
            hide_at: Some(now + HUD_AUTO_HIDE_DELAY),
            hint_expires_at: None,
            transfer_done_expires_at: None,
            next_privacy_req_seq: 1,
            pending_privacy_req_id: None,
            has_user_privacy_toggle: false,
            dragging_volume_slider: false,
            pointer_pos: (-1.0, -1.0),
            layout,
            rasterizer: HudTextRasterizer::new(),
        }
    }

    pub fn state(&self) -> &HudState {
        &self.state
    }

    pub fn opacity(&self) -> f32 {
        self.opacity
    }

    pub fn is_visible(&self) -> bool {
        self.opacity > 0.001
    }

    pub fn is_animating(&self) -> bool {
        self.animation.is_some()
    }

    pub fn is_keyboard_focused(&self) -> bool {
        self.state.keyboard_focused
    }

    /// True whenever HUD owns pointer input (over visible capsule, popover, volume drag,
    /// fatal error card, or open popover dismissal). Caller MUST suspend remote forwarding!
    pub fn is_capturing_pointer(&self, px: f32, py: f32) -> bool {
        if self.state.fatal_error.is_some()
            || self.dragging_volume_slider
            || self.state.open_popover.is_some()
        {
            return true;
        }
        if !self.is_visible() {
            return false;
        }
        self.layout.hit_test(px, py).is_some()
    }

    /// True whenever HUD owns keyboard input (`Ctrl+Alt+Shift+H` focus, open popover, or
    /// interactive fatal error card).
    pub fn is_capturing_keyboard(&self) -> bool {
        self.state.fatal_error.is_some()
            || self.state.keyboard_focused
            || self.state.open_popover.is_some()
    }

    /// True when the centered fatal-error card is currently displayed.
    pub fn has_fatal_error(&self) -> bool {
        self.state.fatal_error.is_some()
    }

    /// True when an asynchronous Retry attempt is currently in flight on the error card.
    pub fn is_fatal_error_retrying(&self) -> bool {
        self.state
            .fatal_error
            .as_ref()
            .is_some_and(|err| err.retrying)
    }

    /// Toggle the in-flight `"Retrying..."` status on the centered Sequoia error card
    /// while keeping Close and `Esc` immediately interactive (`P1-6`).
    pub fn set_fatal_error_retrying(&mut self, retrying: bool) {
        if let Some(ref mut err) = self.state.fatal_error
            && err.retrying != retrying
        {
            err.retrying = retrying;
            if retrying && self.state.hovered_error_btn == Some(HudErrorButton::Retry) {
                self.state.hovered_error_btn = None;
            }
            self.recompute_layout();
        }
    }

    /// Pin a clear Apple Native Sequoia error card inside the viewer window (disables
    /// auto-hide until the user clicks Retry/Close or presses Enter/Esc).
    pub fn show_fatal_error(
        &mut self,
        code: impl Into<String>,
        message: impl Into<String>,
        _now: Instant,
    ) {
        self.state.fatal_error = Some(HudFatalError::new(code, message));
        self.state.hovered_error_btn = None;
        self.state.open_popover = None;
        self.state.hovered_control = None;
        self.state.hovered_popover_item = None;
        self.state.file_transfer = None;
        self.state.hint_banner = None;
        self.state.stalled = true;
        self.dragging_volume_slider = false;
        self.opacity = 1.0;
        self.animation = None;
        self.next_anim_frame_at = None;
        self.hide_at = None;
        self.hint_expires_at = None;
        self.transfer_done_expires_at = None;
        self.recompute_layout();
    }

    /// Clear the fatal-error card when the user triggers Retry and resume normal capsule
    /// presentation.
    pub fn clear_fatal_error(&mut self, now: Instant) {
        if self.state.fatal_error.take().is_some() {
            self.state.hovered_error_btn = None;
            self.state.stalled = false;
            self.opacity = 1.0;
            self.animation = None;
            self.next_anim_frame_at = None;
            self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
            self.recompute_layout();
        }
    }

    /// Independent 16 ms animation scheduler:
    /// - Returns the persistent `next_anim_frame_at` (`16 ms` 60 Hz step) ONLY while
    ///   opacity/slide animation is active;
    /// - Returns `Some(hide_at)` when statically visible waiting for 2.5 s auto-hide;
    /// - Returns `None` when hidden (`opacity == 0.0`) or pinned by popover/hover -> ZERO idle CPU!
    pub fn next_wakeup_deadline(&self, now: Instant) -> Option<Instant> {
        if self.animation.is_some() {
            return Some(self.next_anim_frame_at.unwrap_or(now + HUD_ANIMATION_INTERVAL));
        }
        let mut earliest: Option<Instant> = None;
        if let Some(hide_at) = self.hide_at
            && self.can_auto_hide()
        {
            earliest = Some(hide_at);
        }
        if let Some(exp) = self.hint_expires_at {
            earliest = Some(match earliest {
                Some(e) => e.min(exp),
                None => exp,
            });
        }
        if let Some(exp) = self.transfer_done_expires_at {
            earliest = Some(match earliest {
                Some(e) => e.min(exp),
                None => exp,
            });
        }
        earliest
    }

    /// Advance animation & idle auto-hide timers strictly gated on the persistent 16 ms
    /// animation deadline so sub-16 ms transport wakes do not over-tick animations.
    /// Returns `true` iff HUD visual state changed and needs redraw.
    pub fn tick(&mut self, now: Instant) -> bool {
        let mut changed = false;

        if let Some(exp) = self.hint_expires_at
            && now >= exp
        {
            self.hint_expires_at = None;
            self.state.hint_banner = None;
            self.recompute_layout();
            changed = true;
        }
        if let Some(exp) = self.transfer_done_expires_at
            && now >= exp
        {
            self.transfer_done_expires_at = None;
            if self.state.file_transfer.as_ref().is_some_and(|ft| ft.done) {
                self.state.file_transfer = None;
                self.recompute_layout();
                changed = true;
            }
        }

        if let Some(anim) = self.animation {
            // If HUD became pinned (hover/popover/keyboard focus) during an outgoing hide
            // animation, cancel/reverse immediately so a pinned HUD never finishes hiding!
            if anim.to < 0.5 && !self.can_auto_hide() {
                self.cancel_outgoing_hide(now);
                self.recompute_layout();
                return true;
            }
            if self.next_anim_frame_at.is_some_and(|dl| now < dl) {
                return changed;
            }
            let (val, done) = anim.value_at(now);
            if (val - self.opacity).abs() > 0.0005 || done {
                self.opacity = if done { anim.to } else { val };
                self.recompute_layout();
                changed = true;
            }
            if done {
                self.animation = None;
                self.next_anim_frame_at = None;
                if self.opacity <= 0.001 {
                    self.opacity = 0.0;
                    self.state.open_popover = None;
                    self.state.hovered_control = None;
                    self.state.hovered_popover_item = None;
                    self.dragging_volume_slider = false;
                    return changed;
                }
            } else {
                self.next_anim_frame_at = Some(now + HUD_ANIMATION_INTERVAL);
                return changed;
            }
        }

        if self.opacity > 0.001
            && self.can_auto_hide()
            && self.hide_at.is_some_and(|dl| now >= dl)
        {
            self.hide_at = None;
            self.start_animation(0.0, now);
            changed = true;
        }

        changed
    }

    /// Reveal the floating capsule smoothly and reset the `2.5 s` auto-hide timer.
    pub fn reveal(&mut self, now: Instant) {
        self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
        self.cancel_outgoing_hide(now);
        if self.opacity < 0.999 {
            let already_revealing = self
                .animation
                .is_some_and(|a| (a.to - 1.0).abs() < 0.01);
            if !already_revealing {
                self.start_animation(1.0, now);
            }
        }
    }

    fn cancel_outgoing_hide(&mut self, now: Instant) {
        if let Some(anim) = self.animation
            && anim.to < 0.5
        {
            if self.opacity >= 0.999 {
                self.opacity = 1.0;
                self.animation = None;
                self.next_anim_frame_at = None;
            } else {
                self.start_animation(1.0, now);
            }
        }
    }

    /// Toggle keyboard accessibility navigation (`Ctrl+Alt+Shift+H`).
    pub fn toggle_keyboard_focus(&mut self, now: Instant) -> bool {
        self.state.keyboard_focused = !self.state.keyboard_focused;
        if self.state.keyboard_focused {
            self.state.focused_control_idx = 0;
            self.state.focused_popover_idx = None;
            self.reveal(now);
        } else {
            self.state.open_popover = None;
            self.state.focused_popover_idx = None;
            self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
        }
        self.recompute_layout();
        self.state.keyboard_focused
    }

    pub fn set_theme(&mut self, theme: HudThemeMode) {
        if self.state.theme != theme {
            self.state.theme = theme;
        }
    }

    pub fn resize(&mut self, physical_size: (u32, u32), scale_factor: f64) {
        self.physical_size = physical_size;
        self.scale_factor = scale_factor;
        self.recompute_layout();
    }

    pub fn set_permissions(&mut self, permissions: Permissions) {
        if self.state.permissions != permissions {
            self.state.permissions = permissions;
            if !permissions.contains(Permissions::PRIVACY) {
                self.state.privacy_on = false;
                self.state.privacy_pending = false;
                self.pending_privacy_req_id = None;
            }
            self.recompute_layout();
        }
    }

    /// Dynamically update host input capabilities (`sas`, `mouse_rel`) so HUD buttons
    /// such as `Ctrl+Alt+Del` reflect live host capabilities accurately.
    pub fn set_host_input_caps(&mut self, host_caps: HostInputCaps) {
        if self.state.host_caps != host_caps {
            self.state.host_caps = host_caps;
            self.recompute_layout();
        }
    }

    pub fn update_displays(&mut self, active: u8, displays: Vec<DisplayDescriptor>) {
        self.state.active_monitor = active;
        self.state.displays = displays;
        if self.state.displays.len() <= 1
            && self.state.open_popover == Some(HudPopoverKind::DisplayList)
        {
            self.state.open_popover = None;
        }
        self.recompute_layout();
    }

    pub fn update_monitor_state(&mut self, ok: bool, monitor: u8, error: Option<String>, now: Instant) {
        if ok {
            self.state.active_monitor = monitor;
        } else if let Some(err) = error {
            self.show_hint(format!("Display switch failed: {err}"), now);
        }
        self.recompute_layout();
    }

    pub fn update_privacy_state(&mut self, msg: &PrivacyStateMsg) {
        // Once the user has initiated a privacy toggle, ignore any delayed initial status
        // probe (`priv-init-*`) so it can never overwrite confirmed user toggle state!
        if self.has_user_privacy_toggle
            && msg
                .id
                .as_deref()
                .is_some_and(|id| id.starts_with("priv-init-"))
        {
            return;
        }
        if let Some(ref pending_id) = self.pending_privacy_req_id {
            // Correlate responses against the outstanding toggle request ID so a delayed
            // status response cannot prematurely clear the pending indicator!
            if msg.id.as_deref() == Some(pending_id.as_str()) {
                self.state.privacy_on = msg.on;
                self.state.privacy_pending = false;
                self.pending_privacy_req_id = None;
                self.recompute_layout();
            }
        } else {
            self.state.privacy_on = msg.on;
            self.state.privacy_pending = false;
            self.recompute_layout();
        }
    }

    pub fn update_hotkey_grab(&mut self, active: bool) {
        if self.state.hotkey_grab_on != active {
            self.state.hotkey_grab_on = active;
            self.recompute_layout();
        }
    }

    pub fn update_scaling_mode(&mut self, mode: ScalingMode) {
        if self.state.scaling_mode != mode {
            self.state.scaling_mode = mode;
            self.recompute_layout();
        }
    }

    pub fn update_stats(&mut self, stats: &ViewerStatsSnapshot, stalled: bool) {
        self.state.set_transport_wire(&stats.transport);
        self.state.set_codec_wire(&stats.codec);
        self.state.rtt_ms = stats.rtt_ms;
        self.state.fps = stats.fps;
        self.state.stalled = stalled;
        self.recompute_layout();
    }

    pub fn set_stalled(&mut self, stalled: bool) {
        if self.state.stalled != stalled {
            self.state.stalled = stalled;
            self.recompute_layout();
        }
    }

    /// Update inline file transfer progress banner. Returns `true` iff the banner changed
    /// so the caller marks the presenter dirty even when the remote desktop is static.
    pub fn update_file_transfer(
        &mut self,
        banner: Option<HudFileTransferBanner>,
        now: Instant,
    ) -> bool {
        let should_reveal = match (&self.state.file_transfer, &banner) {
            (None, Some(_)) => true,
            (Some(prev), Some(next)) => prev.filename != next.filename || (prev.done && !next.done),
            _ => false,
        };
        if self.state.file_transfer != banner {
            self.transfer_done_expires_at = match &banner {
                Some(ft) if ft.done => Some(now + HUD_HINT_TTL),
                _ => None,
            };
            self.state.file_transfer = banner;
            if should_reveal {
                self.reveal(now);
            }
            self.recompute_layout();
            return true;
        }
        false
    }

    pub fn show_hint(&mut self, hint: String, now: Instant) {
        self.state.hint_banner = Some(hint);
        self.hint_expires_at = Some(now + HUD_HINT_TTL);
        self.reveal(now);
        self.recompute_layout();
    }

    /// Handle pointer movement in physical window pixels.
    /// Returns `(captured_by_hud, optional_action)` (e.g. live volume slider drag!).
    pub fn on_pointer_move(&mut self, px: f32, py: f32, now: Instant) -> (bool, Option<HudAction>) {
        self.pointer_pos = (px, py);

        // Live volume slider dragging keeps pointer captured until button release.
        if self.dragging_volume_slider
            && let Some(slider) = self.layout.volume_slider_rect
        {
            let vol = ((px - slider.x) / slider.width.max(1.0)).clamp(0.0, 1.0);
            self.state.audio_volume = vol;
            if vol > 0.0 {
                self.state.audio_muted = false;
            }
            self.recompute_layout();
            return (true, Some(HudAction::SetAudioVolume(vol)));
        }

        // Thin subtle top-edge wake zone smoothly brings back auto-hidden capsule!
        if !self.is_visible() {
            if self.layout.wake_zone_rect.contains(px, py) {
                self.reveal(now);
            }
            return (false, None);
        }

        let hit = self.layout.hit_test(px, py);
        if let Some(ref err) = self.state.fatal_error {
            let prev_btn = self.state.hovered_error_btn;
            self.state.hovered_error_btn = match hit {
                Some(HudHitTarget::ErrorRetry) if !err.retrying => Some(HudErrorButton::Retry),
                Some(HudHitTarget::ErrorClose) => Some(HudErrorButton::Close),
                _ => None,
            };
            if prev_btn != self.state.hovered_error_btn {
                self.recompute_layout();
            }
            return (true, None);
        }

        let prev_ctrl = self.state.hovered_control;
        let prev_pop = self.state.hovered_popover_item;
        match &hit {
            Some(HudHitTarget::Control(id)) => {
                self.state.hovered_control = Some(*id);
                self.state.hovered_popover_item = None;
                self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
                self.cancel_outgoing_hide(now);
            }
            Some(HudHitTarget::PopoverItem(idx, _)) => {
                self.state.hovered_control = None;
                self.state.hovered_popover_item = Some(*idx);
                self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
                self.cancel_outgoing_hide(now);
            }
            Some(_) => {
                self.state.hovered_control = None;
                self.state.hovered_popover_item = None;
                self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
                self.cancel_outgoing_hide(now);
            }
            None => {
                self.state.hovered_control = None;
                self.state.hovered_popover_item = None;
            }
        }
        if prev_ctrl != self.state.hovered_control || prev_pop != self.state.hovered_popover_item {
            self.recompute_layout();
        }

        let captured = hit.is_some() || self.state.open_popover.is_some();
        (captured, None)
    }

    /// Handle left mouse button press/release in physical pixels.
    /// Returns `(consumed_by_hud, optional_action)`.
    pub fn on_pointer_button(
        &mut self,
        down: bool,
        px: f32,
        py: f32,
        now: Instant,
    ) -> (bool, Option<HudAction>) {
        self.pointer_pos = (px, py);
        if !down {
            if self.dragging_volume_slider {
                self.dragging_volume_slider = false;
                return (true, None);
            }
            return (self.is_capturing_pointer(px, py), None);
        }

        if !self.is_visible() {
            return (false, None);
        }

        let hit = self.layout.hit_test(px, py);
        if let Some(ref err) = self.state.fatal_error {
            return match hit {
                Some(HudHitTarget::ErrorRetry) if !err.retrying => {
                    (true, Some(HudAction::RetrySession))
                }
                Some(HudHitTarget::ErrorClose) => (true, Some(HudAction::Disconnect)),
                _ => (true, None),
            };
        }

        let Some(target) = hit else {
            // Clicking outside an open popover dismisses it and absorbs the click so it
            // NEVER leaks into the remote desktop underneath!
            if self.state.open_popover.is_some() || self.state.keyboard_focused {
                self.state.open_popover = None;
                self.state.keyboard_focused = false;
                self.state.focused_popover_idx = None;
                self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
                self.recompute_layout();
                return (true, None);
            }
            return (false, None);
        };

        self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
        self.cancel_outgoing_hide(now);
        match target {
            HudHitTarget::Control(id) => (true, self.activate_control(id, now)),
            HudHitTarget::PopoverItem(_, item_action) => {
                (true, self.activate_popover_item(item_action, now))
            }
            HudHitTarget::VolumeSlider(vol) => {
                self.dragging_volume_slider = true;
                self.state.audio_volume = vol;
                if vol > 0.0 {
                    self.state.audio_muted = false;
                }
                self.recompute_layout();
                (true, Some(HudAction::SetAudioVolume(vol)))
            }
            HudHitTarget::TransferCancel => (true, Some(HudAction::CancelFileTransfer)),
            HudHitTarget::ErrorRetry => (true, Some(HudAction::RetrySession)),
            HudHitTarget::ErrorClose => (true, Some(HudAction::Disconnect)),
            HudHitTarget::CapsuleBackground | HudHitTarget::PopoverBackground => (true, None),
        }
    }

    /// Keyboard navigation while HUD has focus (`Tab`, `ArrowLeft`/`Right`/`Up`/`Down`,
    /// `Enter`/`Space`, `Escape`). Returns `Some(HudAction)` if an action fired.
    pub fn on_keyboard_nav(
        &mut self,
        hid_code: u32,
        down: bool,
        shift: bool,
        now: Instant,
    ) -> Option<HudAction> {
        if !down || !self.is_capturing_keyboard() {
            return None;
        }
        if let Some(ref err) = self.state.fatal_error {
            return match hid_code {
                40 /* Enter */ | 88 /* NumpadEnter */ if !err.retrying => {
                    Some(HudAction::RetrySession)
                }
                41 /* Escape */ => Some(HudAction::Disconnect),
                _ => None,
            };
        }
        self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);

        // Escape (HID 41): close popover first, or leave HUD keyboard focus.
        if hid_code == 41 {
            if self.state.open_popover.is_some() {
                self.state.open_popover = None;
                self.state.focused_popover_idx = None;
            } else {
                self.state.keyboard_focused = false;
            }
            self.recompute_layout();
            return None;
        }

        // Navigate inside open popover when present.
        if self.state.open_popover.is_some() && !self.layout.popover_items.is_empty() {
            let len = self.layout.popover_items.len();
            let cur = self.state.focused_popover_idx.unwrap_or(0) % len;
            match hid_code {
                43 /* Tab */ | 81 /* Down */ | 79 /* Right */ => {
                    let next = if hid_code == 43 && shift {
                        (cur + len - 1) % len
                    } else {
                        (cur + 1) % len
                    };
                    self.state.focused_popover_idx = Some(next);
                    self.recompute_layout();
                    return None;
                }
                82 /* Up */ | 80 /* Left */ => {
                    self.state.focused_popover_idx = Some((cur + len - 1) % len);
                    self.recompute_layout();
                    return None;
                }
                40 /* Enter */ | 44 /* Space */ => {
                    let action_id = self.layout.popover_items[cur].action.clone();
                    return self.activate_popover_item(action_id, now);
                }
                _ => return None,
            }
        }

        // Navigate across capsule interactive controls.
        let interactive = self.layout.interactive_controls();
        if interactive.is_empty() {
            return None;
        }
        let len = interactive.len();
        let cur = self.state.focused_control_idx % len;
        match hid_code {
            43 /* Tab */ | 79 /* Right */ => {
                self.state.focused_control_idx = if hid_code == 43 && shift {
                    (cur + len - 1) % len
                } else {
                    (cur + 1) % len
                };
                self.recompute_layout();
                None
            }
            80 /* Left */ => {
                self.state.focused_control_idx = (cur + len - 1) % len;
                self.recompute_layout();
                None
            }
            40 /* Enter */ | 44 /* Space */ | 81 /* Down */ => {
                let id = interactive[cur].1;
                self.activate_control(id, now)
            }
            _ => None,
        }
    }

    /// Build the [`HudRenderPacket`] handed to [`meshharbor_rc_viewer_core::VideoPresenter::render`].
    ///
    /// **Zero-Overhead Direct Flip Invariant**: when `opacity <= 0.001`, returns
    /// `HudRenderPacket { opacity: 0.0, surface: None, blur_enabled: false, .. }` so GPU
    /// presenters skip offscreen Kawase blur render targets completely!
    pub fn build_render_packet(&mut self) -> HudRenderPacket {
        if self.opacity <= 0.001 {
            return HudRenderPacket {
                capsule_rect: self.layout.capsule_rect,
                opacity: 0.0,
                surface: None,
                physical_size: self.physical_size,
                popover_rect: None,
                blur_enabled: false,
                corner_radius: 16.0 * self.layout.scale_factor,
            };
        }
        let fp = self.state.fingerprint(self.physical_size, self.scale_factor);
        let surface = self.rasterizer.rasterize_if_dirty(&self.state, &self.layout, fp);
        HudRenderPacket {
            capsule_rect: self.layout.capsule_rect,
            opacity: self.opacity.clamp(0.0, 1.0),
            surface,
            physical_size: self.physical_size,
            popover_rect: self.layout.popover_rect,
            blur_enabled: true,
            corner_radius: 16.0 * self.layout.scale_factor,
        }
    }

    /// Return the physical top-left origin `(x, y)` of the unclipped rasterized HUD surface.
    pub fn surface_origin(&self) -> (f32, f32) {
        (self.layout.natural_bounds.x, self.layout.natural_bounds.y)
    }

    #[cfg(test)]
    pub fn rasterizer_revision(&self) -> u64 {
        self.rasterizer.revision()
    }

    #[cfg(test)]
    pub fn layout(&self) -> &HudLayout {
        &self.layout
    }

    fn activate_control(&mut self, id: HudControlId, now: Instant) -> Option<HudAction> {
        self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
        self.cancel_outgoing_hide(now);
        match id {
            HudControlId::DisplaySwitcher => {
                self.toggle_popover(HudPopoverKind::DisplayList, now);
                None
            }
            HudControlId::QualityPopover => {
                self.toggle_popover(HudPopoverKind::QualitySettings, now);
                None
            }
            HudControlId::AudioControl => {
                self.toggle_popover(HudPopoverKind::AudioVolume, now);
                None
            }
            HudControlId::SendSas => {
                self.state.open_popover = None;
                self.recompute_layout();
                Some(HudAction::SendSas)
            }
            HudControlId::PrivacyToggle => {
                // Keep confirmed `privacy_on` until the host confirms THIS exact request ID
                // via `PrivacyState`; display a pending state in the meantime!
                let target = !self.state.privacy_on;
                let id = format!("priv-req-{}", self.next_privacy_req_seq);
                self.next_privacy_req_seq = self.next_privacy_req_seq.wrapping_add(1).max(1);
                self.pending_privacy_req_id = Some(id.clone());
                self.has_user_privacy_toggle = true;
                self.state.privacy_pending = true;
                self.state.open_popover = None;
                self.recompute_layout();
                Some(HudAction::SetPrivacy { id, on: target })
            }
            HudControlId::HotkeyGrabToggle => {
                let next = !self.state.hotkey_grab_on;
                self.state.open_popover = None;
                self.recompute_layout();
                Some(HudAction::SetHotkeyGrab(next))
            }
            HudControlId::FileTransfer => {
                self.state.open_popover = None;
                self.recompute_layout();
                Some(HudAction::OpenFilePicker)
            }
            HudControlId::TelemetryPill => None,
            HudControlId::Disconnect => {
                self.state.open_popover = None;
                self.recompute_layout();
                Some(HudAction::Disconnect)
            }
        }
    }

    fn activate_popover_item(
        &mut self,
        item: HudPopoverActionId,
        now: Instant,
    ) -> Option<HudAction> {
        self.hide_at = Some(now + HUD_AUTO_HIDE_DELAY);
        match item {
            HudPopoverActionId::SelectMonitor(mon) => {
                self.state.active_monitor = mon;
                self.state.open_popover = None;
                self.state.focused_popover_idx = None;
                self.recompute_layout();
                Some(HudAction::SelectMonitor(mon))
            }
            HudPopoverActionId::SetQuality(q) => {
                self.state.quality = q;
                self.recompute_layout();
                Some(HudAction::SetQuality(q))
            }
            HudPopoverActionId::SetFps(fps) => {
                self.state.target_fps = fps;
                self.recompute_layout();
                Some(HudAction::SetFps(fps))
            }
            HudPopoverActionId::ToggleChroma444 => {
                self.state.chroma_444 = !self.state.chroma_444;
                let enable = self.state.chroma_444;
                if enable {
                    self.state.codec_label = "VP9 4:4:4".to_string();
                }
                self.recompute_layout();
                Some(HudAction::SetChroma444(enable))
            }
            HudPopoverActionId::SetScaling(mode) => {
                self.state.scaling_mode = mode;
                self.recompute_layout();
                Some(HudAction::SetScaling(mode))
            }
            HudPopoverActionId::ToggleAudioMute => {
                self.state.audio_muted = !self.state.audio_muted;
                let muted = self.state.audio_muted;
                self.recompute_layout();
                Some(HudAction::SetAudioMuted(muted))
            }
            HudPopoverActionId::SetAudioVolumePercent(pct) => {
                let v = (f32::from(pct) / 100.0).clamp(0.0, 1.0);
                self.state.audio_volume = v;
                self.state.audio_muted = v == 0.0;
                self.recompute_layout();
                Some(HudAction::SetAudioVolume(v))
            }
            HudPopoverActionId::CancelFileTransfer => Some(HudAction::CancelFileTransfer),
        }
    }

    fn toggle_popover(&mut self, kind: HudPopoverKind, now: Instant) {
        if self.state.open_popover == Some(kind) {
            self.state.open_popover = None;
            self.state.focused_popover_idx = None;
        } else {
            self.state.open_popover = Some(kind);
            self.state.focused_popover_idx = Some(0);
            self.cancel_outgoing_hide(now);
        }
        self.recompute_layout();
    }

    fn can_auto_hide(&self) -> bool {
        self.state.fatal_error.is_none()
            && self.state.open_popover.is_none()
            && !self.state.keyboard_focused
            && !self.dragging_volume_slider
            && self.state.hovered_control.is_none()
            && self.state.hovered_popover_item.is_none()
            && self.state.file_transfer.as_ref().is_none_or(|ft| ft.done)
    }

    fn start_animation(&mut self, to: f32, now: Instant) {
        self.animation = Some(HudAnimation {
            from: self.opacity,
            to,
            started_at: now,
            duration: HUD_ANIMATION_DURATION,
        });
        self.next_anim_frame_at = Some(now + HUD_ANIMATION_INTERVAL);
    }

    fn recompute_layout(&mut self) {
        self.layout = HudLayout::compute(
            &self.state,
            self.physical_size,
            self.scale_factor,
            self.opacity,
        );
    }
}

/// Alpha-over composite a visible premultiplied RGBA8 [`HudRenderPacket`] onto a software
/// `0x00RRGGBB` framebuffer (`softbuffer` / `x11rb` fallback). Zero-cost immediate return
/// whenever `!packet.is_visible()`.
pub fn composite_hud_over_xrgb(
    dst: &mut [u32],
    dst_w: u32,
    dst_h: u32,
    packet: &HudRenderPacket,
    origin_x: f32,
    origin_y: f32,
) {
    if !packet.is_visible() || dst_w == 0 || dst_h == 0 {
        return;
    }
    let Some(ref surf) = packet.surface else {
        return;
    };
    let ox = origin_x.floor() as i32;
    let oy = origin_y.floor() as i32;
    let op = (packet.opacity.clamp(0.0, 1.0) * 255.0).round() as u32;
    if op == 0 {
        return;
    }
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let sw = surf.width as usize;
    let sh = surf.height as usize;
    if dst.len() < dw.saturating_mul(dh) {
        return;
    }

    for sy in 0..sh {
        let py = oy + sy as i32;
        if py < 0 || py >= dh as i32 {
            continue;
        }
        let dst_row = (py as usize) * dw;
        let src_row = sy * sw * 4;
        for sx in 0..sw {
            let px = ox + sx as i32;
            if px < 0 || px >= dw as i32 {
                continue;
            }
            let si = src_row + sx * 4;
            let raw_a = u32::from(surf.rgba8[si + 3]);
            if raw_a == 0 {
                continue;
            }
            let sa = (raw_a * op + 127) / 255;
            let sr = (u32::from(surf.rgba8[si]) * op + 127) / 255;
            let sg = (u32::from(surf.rgba8[si + 1]) * op + 127) / 255;
            let sb = (u32::from(surf.rgba8[si + 2]) * op + 127) / 255;

            let di = dst_row + px as usize;
            let bg = dst[di];
            let br = (bg >> 16) & 0xFF;
            let bg_g = (bg >> 8) & 0xFF;
            let bb = bg & 0xFF;
            let inv = 255 - sa;
            let r = (sr + (br * inv + 127) / 255).min(255);
            let g = (sg + (bg_g * inv + 127) / 255).min(255);
            let b = (sb + (bb * inv + 127) / 255).min(255);
            dst[di] = (r << 16) | (g << 8) | b;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hud_auto_hides_after_2_5s_bypasses_direct_flip_and_runs_16ms_timer_only_while_animating() {
        let t0 = Instant::now();
        let mut hud = HudController::new(
            Permissions::VIEW | Permissions::INPUT | Permissions::PRIVACY | Permissions::FILES,
            HostInputCaps {
                sas: true,
                mouse_rel: true,
            },
            "Ctrl+Alt+Shift+Q".into(),
            true,
            (1920, 1080),
            1.0,
            t0,
        );

        // Initially visible and statically resting: next wakeup is the 2.5s auto-hide deadline (NOT 16ms!).
        assert!(hud.is_visible());
        assert!(!hud.is_animating());
        assert_eq!(hud.next_wakeup_deadline(t0), Some(t0 + HUD_AUTO_HIDE_DELAY));

        let pkt_vis = hud.build_render_packet();
        assert!(pkt_vis.is_visible());
        assert!(pkt_vis.should_blur());
        let rev_after_first = hud.rasterizer_revision();
        assert_eq!(rev_after_first, 1);

        // Trigger auto-hide at t0 + 2.5s -> enters animation and schedules persistent 16 ms frames!
        let t_hide = t0 + HUD_AUTO_HIDE_DELAY;
        assert!(hud.tick(t_hide));
        assert!(hud.is_animating());
        assert_eq!(
            hud.next_wakeup_deadline(t_hide),
            Some(t_hide + HUD_ANIMATION_INTERVAL)
        );

        // Sub-16 ms wake (e.g. 8 ms transport tick) MUST NOT advance animation prematurely!
        assert!(
            !hud.tick(t_hide + Duration::from_millis(8)),
            "sub-16 ms tick must not over-tick HUD animation"
        );
        assert_eq!(
            hud.next_wakeup_deadline(t_hide + Duration::from_millis(8)),
            Some(t_hide + HUD_ANIMATION_INTERVAL)
        );

        // Mid-fade opacity step reuses cached surface revision (zero re-rasterization on pure fade!).
        let t_mid = t_hide + Duration::from_millis(80);
        assert!(hud.tick(t_mid));
        assert!(hud.opacity() > 0.0 && hud.opacity() < 1.0);
        let _ = hud.build_render_packet();
        assert_eq!(hud.rasterizer_revision(), rev_after_first);

        // File transfer banner updates MUST return `true` so static desktops repaint immediately!
        assert!(hud.update_file_transfer(
            Some(HudFileTransferBanner {
                filename: "notes.txt".into(),
                bytes_sent: 50,
                total_bytes: 100,
                done: false,
                error: None,
            }),
            t_mid,
        ));
        assert!(!hud.update_file_transfer(
            Some(HudFileTransferBanner {
                filename: "notes.txt".into(),
                bytes_sent: 50,
                total_bytes: 100,
                done: false,
                error: None,
            }),
            t_mid,
        ));
        assert!(hud.update_file_transfer(None, t_mid));
        // Restart hide after banner cleared so we verify full hide cycle below.
        let t_rehide = t_mid + HUD_AUTO_HIDE_DELAY;
        assert!(hud.tick(t_rehide));

        // End of 220ms fade -> opacity == 0.0, animation stops, ZERO idle wakeups, Direct Flip bypass!
        let t_done = t_rehide + HUD_ANIMATION_DURATION + Duration::from_millis(10);
        assert!(hud.tick(t_done));
        assert_eq!(hud.opacity(), 0.0);
        assert!(!hud.is_animating());
        assert_eq!(
            hud.next_wakeup_deadline(t_done),
            None,
            "hidden HUD must schedule ZERO idle wakeups"
        );
        let pkt_hidden = hud.build_render_packet();
        assert!(!pkt_hidden.is_visible());
        assert!(!pkt_hidden.should_blur());
        assert!(pkt_hidden.surface.is_none());

        // Hovering thin top wake zone brings capsule back smoothly!
        let (captured, _) = hud.on_pointer_move(960.0, 4.0, t_done + Duration::from_millis(50));
        assert!(!captured);
        assert!(hud.is_animating());
    }

    #[test]
    fn hud_hit_test_suspends_remote_input_and_keyboard_navigation_operates_controls() {
        let t0 = Instant::now();
        let mut hud = HudController::new(
            Permissions::VIEW | Permissions::INPUT | Permissions::PRIVACY | Permissions::FILES,
            HostInputCaps {
                sas: true,
                mouse_rel: false,
            },
            "Ctrl+Alt+Shift+Q".into(),
            true,
            (1920, 1080),
            1.0,
            t0,
        );
        let cap = hud.layout().capsule_rect;

        // Pointer inside capsule MUST capture input (suspending remote forwarding).
        assert!(hud.is_capturing_pointer(cap.x + 15.0, cap.y + 15.0));
        // Pointer far outside capsule does NOT capture input.
        assert!(!hud.is_capturing_pointer(20.0, 900.0));

        // Clicking QualityPopover opens popover; clicking outside absorbs click & closes popover!
        let q_box = hud
            .layout()
            .controls
            .iter()
            .find(|c| c.id == HudControlId::QualityPopover)
            .unwrap()
            .rect;
        let (consumed, action) =
            hud.on_pointer_button(true, q_box.x + 10.0, q_box.y + 10.0, t0);
        assert!(consumed);
        assert!(action.is_none());
        assert_eq!(hud.state().open_popover, Some(HudPopoverKind::QualitySettings));
        assert!(hud.is_capturing_pointer(20.0, 900.0));

        // Click outside popover dismisses it cleanly AND consumes the click (zero leak!).
        let (dismiss_consumed, _) = hud.on_pointer_button(true, 20.0, 900.0, t0);
        assert!(dismiss_consumed);
        assert!(hud.state().open_popover.is_none());

        // Keyboard focus via Ctrl+Alt+Shift+H + Tab/Enter triggers controls cleanly!
        assert!(hud.toggle_keyboard_focus(t0));
        assert!(hud.is_capturing_keyboard());
        // Activate first interactive control (QualityPopover) -> opens popover, then Enter selects Auto!
        assert!(hud.on_keyboard_nav(40, true, false, t0).is_none());
        assert_eq!(hud.state().open_popover, Some(HudPopoverKind::QualitySettings));
        let act = hud.on_keyboard_nav(40, true, false, t0);
        assert!(matches!(act, Some(HudAction::SetQuality(_))));

        // Software HUD XRGB compositor blends non-zero HUD pixels cleanly.
        let pkt = hud.build_render_packet();
        let (ox, oy) = hud.surface_origin();
        let mut fb = vec![0x0010_1010u32; 1920 * 1080];
        composite_hud_over_xrgb(&mut fb, 1920, 1080, &pkt, ox, oy);
        let sample_idx = ((cap.y as usize + 8) * 1920) + (cap.x as usize + 20);
        assert_ne!(fb[sample_idx], 0x0010_1010);
    }

    #[test]
    fn slide_in_rasterizes_full_unclipped_surface_and_reveal_cancels_outgoing_hide() {
        let t0 = Instant::now();
        let mut hud = HudController::new(
            Permissions::VIEW | Permissions::INPUT,
            HostInputCaps::default(),
            "Ctrl+Alt+Shift+Q".into(),
            true,
            (1280, 720),
            1.0,
            t0,
        );
        let full_pkt = hud.build_render_packet();
        let full_h = full_pkt.surface.as_ref().unwrap().height;

        // Start outgoing hide at t0 + 2.5s (opacity is still 1.0 during first 16ms!).
        let t_hide = t0 + HUD_AUTO_HIDE_DELAY;
        assert!(hud.tick(t_hide));
        assert!(hud.is_animating());
        assert!((hud.opacity() - 1.0).abs() < 0.001);

        // Pinning / revealing within the first 8ms MUST cancel the outgoing hide animation!
        hud.reveal(t_hide + Duration::from_millis(8));
        assert!(!hud.is_animating());
        assert!((hud.opacity() - 1.0).abs() < 0.001);

        // Now let HUD hide completely, then wake from top edge to trigger slide-in from negative y.
        let t_hide2 = t_hide + Duration::from_millis(8) + HUD_AUTO_HIDE_DELAY;
        assert!(hud.tick(t_hide2));
        let t_gone = t_hide2 + HUD_ANIMATION_DURATION + Duration::from_millis(20);
        assert!(hud.tick(t_gone));
        assert_eq!(hud.opacity(), 0.0);

        // Wake via top-edge hover and advance 1 frame (16ms): capsule_y < 0 while sliding in!
        let t_wake = t_gone + Duration::from_millis(10);
        let _ = hud.on_pointer_move(640.0, 4.0, t_wake);
        assert!(hud.tick(t_wake + Duration::from_millis(16)));
        assert!(hud.layout().capsule_rect.y < 0.0);
        let slide_pkt = hud.build_render_packet();
        let slide_h = slide_pkt.surface.as_ref().unwrap().height;
        assert_eq!(
            slide_h, full_h,
            "slide-in first frame must cache full unclipped HUD height, not a clipped sliver"
        );

        // Privacy toggle MUST remain unconfirmed/pending until host sends PrivacyState!
        let mut hud_priv = HudController::new(
            Permissions::VIEW | Permissions::INPUT | Permissions::PRIVACY,
            HostInputCaps::default(),
            "Ctrl+Alt+Shift+Q".into(),
            true,
            (1280, 720),
            1.0,
            t0,
        );
        let p_rect = hud_priv
            .layout()
            .controls
            .iter()
            .find(|c| c.id == HudControlId::PrivacyToggle)
            .unwrap()
            .rect;
        let (consumed, act) = hud_priv.on_pointer_button(true, p_rect.x + 5.0, p_rect.y + 5.0, t0);
        assert!(consumed);
        let req_id = match act {
            Some(HudAction::SetPrivacy { id, on: true }) => id,
            other => panic!("expected SetPrivacy{{on:true}}, got {other:?}"),
        };
        assert!(!hud_priv.state().privacy_on, "must not claim Privacy On before host confirmation");
        assert!(hud_priv.state().privacy_pending);
        // Unrelated delayed initial-status reply MUST NOT clear pending indicator!
        hud_priv.update_privacy_state(&PrivacyStateMsg {
            id: Some("priv-init-stale".into()),
            on: false,
            host_muted: false,
            reason: None,
        });
        assert!(hud_priv.state().privacy_pending);
        assert!(!hud_priv.state().privacy_on);
        // Matching request ID confirms state and clears pending!
        hud_priv.update_privacy_state(&PrivacyStateMsg {
            id: Some(req_id),
            on: true,
            host_muted: false,
            reason: None,
        });
        assert!(hud_priv.state().privacy_on);
        assert!(!hud_priv.state().privacy_pending);
    }

    #[test]
    fn fatal_error_card_stays_pinned_renders_surface_and_handles_retry_and_close() {
        let t0 = Instant::now();
        let mut hud = HudController::new(
            Permissions::VIEW | Permissions::INPUT,
            HostInputCaps::default(),
            "Ctrl+Alt+Shift+Q".into(),
            true,
            (1280, 720),
            1.0,
            t0,
        );

        hud.show_fatal_error(
            "no_common_codec",
            "The host and viewer could not agree on a video codec.",
            t0,
        );
        assert!(hud.has_fatal_error());
        assert!(hud.is_visible());
        assert!(hud.is_capturing_keyboard());
        assert!(hud.is_capturing_pointer(10.0, 10.0));

        // Must NEVER auto-hide even long after HUD_AUTO_HIDE_DELAY!
        assert!(!hud.tick(t0 + Duration::from_secs(60)));
        assert_eq!(hud.opacity(), 1.0);
        assert!(hud.is_visible());

        // Renders a centered Sequoia error card aligned to capsule_rect == natural_bounds.
        let pkt = hud.build_render_packet();
        assert!(pkt.is_visible());
        assert!(pkt.popover_rect.is_none());
        let surf = pkt.surface.as_ref().expect("error card RGBA8 surface");
        assert!(surf.width >= 240 && surf.height >= 140);
        assert_eq!(hud.layout().capsule_rect, hud.layout().natural_bounds);

        // Clicking Retry dispatches RetrySession; clicking Close dispatches Disconnect.
        let retry_r = hud.layout().error_retry_rect.expect("Retry button rect");
        let close_r = hud.layout().error_close_rect.expect("Close button rect");
        assert_eq!(
            hud.on_pointer_button(true, retry_r.x + 10.0, retry_r.y + 10.0, t0),
            (true, Some(HudAction::RetrySession))
        );
        assert_eq!(
            hud.on_pointer_button(true, close_r.x + 10.0, close_r.y + 10.0, t0),
            (true, Some(HudAction::Disconnect))
        );

        // Keyboard Enter retries and Esc closes.
        assert_eq!(
            hud.on_keyboard_nav(40, true, false, t0),
            Some(HudAction::RetrySession)
        );
        assert_eq!(
            hud.on_keyboard_nav(41, true, false, t0),
            Some(HudAction::Disconnect)
        );

        // P1-6: While async Retry is in flight ("Retrying..."), duplicate Retry clicks and
        // Enter presses are suppressed while Close and Esc stay instantaneously responsive!
        let rev_before_retry = hud.rasterizer_revision();
        hud.set_fatal_error_retrying(true);
        assert!(hud.is_fatal_error_retrying());
        let retrying_pkt = hud.build_render_packet();
        assert!(retrying_pkt.is_visible());
        assert!(
            hud.rasterizer_revision() > rev_before_retry,
            "entering Retrying... status must re-rasterize the error card surface"
        );
        assert_eq!(
            hud.on_pointer_button(true, retry_r.x + 10.0, retry_r.y + 10.0, t0),
            (true, None)
        );
        assert_eq!(hud.on_keyboard_nav(40, true, false, t0), None);
        assert_eq!(
            hud.on_pointer_button(true, close_r.x + 10.0, close_r.y + 10.0, t0),
            (true, Some(HudAction::Disconnect))
        );
        assert_eq!(
            hud.on_keyboard_nav(41, true, false, t0),
            Some(HudAction::Disconnect)
        );

        // Clearing fatal error restores normal capsule auto-hide behavior.
        hud.clear_fatal_error(t0 + Duration::from_secs(1));
        assert!(!hud.has_fatal_error());
        assert!(!hud.layout().controls.is_empty());
    }
}
