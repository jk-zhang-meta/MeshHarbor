// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! OS-native text & Apple Sequoia glass HUD rasterizer producing dirty-cached
//! premultiplied RGBA8 [`HudTextureSurface`] bitmaps:
//! - **macOS**: CoreText (`SF Pro Text` + automatic `PingFang SC` cascade) via CoreGraphics
//! - **Windows**: GDI ClearType/antialiased `CreateDIBSection` (`Segoe UI Variable` / `Segoe UI`
//!   + `Microsoft YaHei UI` fallback)
//! - **Linux**: Dynamic `dlopen` `libpangocairo-1.0.so.0` + `libpango-1.0.so.0` + `libcairo.so.2`
//! - **Fallback**: Crisp embedded anti-aliased bitmap font + geometric vector icons when
//!   running headless or when optional Linux Pango/Cairo shared libraries are absent.

use meshharbor_rc_viewer_core::{HudRect, HudTextureSurface};

use crate::hud::layout::{
    HudControlId, HudErrorButton, HudLayout, HudPalette, HudState, RgbaColor,
};

/// Rasterized alpha-mask glyph run returned by OS-native or embedded text engines.
struct RasterTextMask {
    width: u32,
    height: u32,
    /// Premultiplied RGBA8 pixels (`width * height * 4` bytes).
    rgba: Vec<u8>,
}

/// Wrap an error message across up to `max_lines` lines of roughly `max_chars` characters,
/// truncating cleanly with an ellipsis if it overflows.
fn wrap_error_lines(msg: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    let limit = max_chars.max(8);
    let mut lines: Vec<String> = Vec::with_capacity(max_lines);
    let mut current = String::new();
    let mut truncated = false;

    for word in msg.split_whitespace() {
        let word_len = word.chars().count();
        let cur_len = current.chars().count();
        let needed = if current.is_empty() {
            word_len
        } else {
            cur_len + 1 + word_len
        };
        if needed <= limit {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        } else if lines.len() + 1 < max_lines {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
            }
            if word_len <= limit {
                current.push_str(word);
            } else {
                current.extend(word.chars().take(limit.saturating_sub(1)));
                current.push('…');
            }
        } else {
            truncated = true;
            break;
        }
    }
    if !current.is_empty() && lines.len() < max_lines {
        lines.push(current);
    }
    if truncated && let Some(last) = lines.last_mut() {
        let mut chars: Vec<char> = last.chars().collect();
        if chars.len() >= limit {
            chars.truncate(limit.saturating_sub(1));
        }
        if !chars.ends_with(&['…']) {
            chars.push('…');
        }
        *last = chars.into_iter().collect();
    }
    lines
}

/// Platform-native text rasterizer with dirty-cached [`HudTextureSurface`] output.
pub struct HudTextRasterizer {
    cached_fingerprint: u64,
    cached_surface: Option<HudTextureSurface>,
    revision: u64,
}

impl Default for HudTextRasterizer {
    fn default() -> Self {
        Self::new()
    }
}

impl HudTextRasterizer {
    pub fn new() -> Self {
        Self {
            cached_fingerprint: 0,
            cached_surface: None,
            revision: 0,
        }
    }

    /// Return the current monotonic texture revision (bumped ONLY when re-rasterized).
    #[cfg(test)]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Return the dirty-cached premultiplied RGBA8 [`HudTextureSurface`] for `(state, layout)`,
    /// re-rasterizing ONLY when `fingerprint` changes (pure opacity fade animations reuse the
    /// exact cached surface with ZERO re-rasterization!).
    pub fn rasterize_if_dirty(
        &mut self,
        state: &HudState,
        layout: &HudLayout,
        fingerprint: u64,
    ) -> Option<HudTextureSurface> {
        if self.cached_surface.is_some() && self.cached_fingerprint == fingerprint {
            return self.cached_surface.clone();
        }
        let surface = self.rasterize_fresh(state, layout)?;
        self.cached_fingerprint = fingerprint;
        self.cached_surface = Some(surface.clone());
        Some(surface)
    }

    fn rasterize_fresh(&mut self, state: &HudState, layout: &HudLayout) -> Option<HudTextureSurface> {
        // Rasterize against unclipped `natural_bounds` so vertical slide-in animations
        // NEVER cache a clipped surface on frame 1!
        let bounds = layout.natural_bounds;
        let surf_w = bounds.width.ceil().max(0.0) as u32;
        let surf_h = bounds.height.ceil().max(0.0) as u32;
        if surf_w == 0 || surf_h == 0 {
            return None;
        }
        // Hard safety cap against corrupted giant window dimensions (max 4096x1536 HUD surface).
        let surf_w = surf_w.min(4096);
        let surf_h = surf_h.min(1536);

        let palette = HudPalette::for_theme(state.theme);
        let s = layout.scale_factor;
        let ox = bounds.x;
        let oy = bounds.y;
        let mut canvas = PremulCanvas::new(surf_w, surf_h);

        // 0. Centered Sequoia fatal-error card (replaces top RC capsule until Retry/Close).
        if let Some(ref err) = state.fatal_error {
            let cap = offset_rect(layout.capsule_rect, -ox, -oy);
            let card_r = 16.0 * s;
            let pad = 20.0 * s;
            canvas.fill_rounded_rect(cap, card_r, palette.popover_bg);
            canvas.stroke_rounded_rect(cap, card_r, 1.0 * s, palette.glass_border);
            let top_glint = HudRect::new(
                cap.x + card_r,
                cap.y + 1.0 * s,
                (cap.width - card_r * 2.0).max(0.0),
                1.0 * s,
            );
            canvas.fill_rect(top_glint, palette.glass_highlight);

            // Title row with semantic failure / retrying indicator dot.
            let title_y = cap.y + pad;
            let title_h = 24.0 * s;
            let dot_color = if err.retrying {
                palette.status_elevated
            } else {
                palette.status_stalled
            };
            canvas.fill_circle(
                cap.x + pad + 5.0 * s,
                title_y + title_h * 0.5,
                5.0 * s,
                dot_color,
            );
            let text_w = (cap.width - pad * 2.0).max(40.0);
            self.draw_text_centered_v(
                &mut canvas,
                &err.title,
                cap.x + pad + 18.0 * s,
                title_y,
                (text_w - 18.0 * s).max(40.0),
                title_h,
                (15.0 * s).clamp(12.0, 32.0),
                palette.text_primary,
            );

            // Human-readable reason wrapped cleanly across up to 2 lines.
            let msg_font = (12.5 * s).clamp(10.0, 26.0);
            let approx_chars = ((text_w / (msg_font * 0.56)).floor() as usize).clamp(24, 96);
            let lines = wrap_error_lines(&err.message, approx_chars, 2);
            let line_h = 20.0 * s;
            let msg_y0 = title_y + title_h + 10.0 * s;
            for (idx, line) in lines.iter().enumerate() {
                self.draw_text_centered_v(
                    &mut canvas,
                    line,
                    cap.x + pad,
                    msg_y0 + (idx as f32) * line_h,
                    text_w,
                    line_h,
                    msg_font,
                    palette.text_primary,
                );
            }

            // Exact diagnostic error code for instant triage.
            let code_y = msg_y0 + 2.0 * line_h + 6.0 * s;
            let code_label = format!("Error code: {}", err.code);
            self.draw_text_centered_v(
                &mut canvas,
                &code_label,
                cap.x + pad,
                code_y,
                text_w,
                18.0 * s,
                (11.0 * s).clamp(9.5, 22.0),
                palette.text_secondary,
            );

            // Bottom-left keyboard hint + bottom-right Close & Retry buttons.
            if let Some(close_abs) = layout.error_close_rect {
                let cr = offset_rect(close_abs, -ox, -oy);
                let hint_w = (cr.x - (cap.x + pad) - 8.0 * s).max(0.0);
                if hint_w > 60.0 * s {
                    let hint_text = if err.retrying {
                        "Retrying... · Esc close"
                    } else {
                        "Enter retry · Esc close"
                    };
                    self.draw_text_centered_v(
                        &mut canvas,
                        hint_text,
                        cap.x + pad,
                        cr.y,
                        hint_w,
                        cr.height,
                        (10.5 * s).clamp(9.0, 20.0),
                        palette.text_secondary,
                    );
                }
                let hovered = state.hovered_error_btn == Some(HudErrorButton::Close);
                let bg = if hovered {
                    palette.pill_hover
                } else {
                    RgbaColor::rgba(
                        palette.pill_hover.r,
                        palette.pill_hover.g,
                        palette.pill_hover.b,
                        palette.pill_hover.a / 2 + 10,
                    )
                };
                canvas.fill_rounded_rect(cr, 9.0 * s, bg);
                canvas.stroke_rounded_rect(cr, 9.0 * s, 1.0 * s, palette.glass_border);
                self.draw_text_centered_v(
                    &mut canvas,
                    "Close",
                    cr.x + 22.0 * s,
                    cr.y,
                    (cr.width - 28.0 * s).max(16.0),
                    cr.height,
                    (12.5 * s).clamp(10.0, 26.0),
                    palette.text_primary,
                );
            }
            if let Some(retry_abs) = layout.error_retry_rect {
                let rr = offset_rect(retry_abs, -ox, -oy);
                let hovered = !err.retrying && state.hovered_error_btn == Some(HudErrorButton::Retry);
                let (bg, fg, label, text_inset) = if err.retrying {
                    (
                        RgbaColor::rgba(
                            palette.pill_active_bg.r,
                            palette.pill_active_bg.g,
                            palette.pill_active_bg.b,
                            145,
                        ),
                        palette.pill_active_fg,
                        "Retrying...",
                        14.0 * s,
                    )
                } else {
                    (palette.pill_active_bg, palette.pill_active_fg, "Retry", 32.0 * s)
                };
                canvas.fill_rounded_rect(rr, 9.0 * s, bg);
                if hovered {
                    canvas.stroke_rounded_rect(rr, 9.0 * s, (1.5 * s).max(1.0), palette.focus_ring);
                }
                self.draw_text_centered_v(
                    &mut canvas,
                    label,
                    rr.x + text_inset,
                    rr.y,
                    (rr.width - text_inset - 8.0 * s).max(16.0),
                    rr.height,
                    (12.5 * s).clamp(10.0, 26.0),
                    fg,
                );
            }

            self.revision = self.revision.wrapping_add(1).max(1);
            return Some(HudTextureSurface {
                rgba8: canvas.pixels,
                width: surf_w,
                height: surf_h,
                revision: self.revision,
            });
        }

        // 1. Floating Sequoia glass capsule background + subtle top specular rim + hairline border.
        let cap = offset_rect(layout.capsule_rect, -ox, -oy);
        let cap_radius = 16.0 * s;
        canvas.fill_rounded_rect(cap, cap_radius, palette.glass_bg);
        canvas.stroke_rounded_rect(cap, cap_radius, 1.0 * s, palette.glass_border);
        let top_glint = HudRect::new(cap.x + cap_radius, cap.y + 1.0 * s, (cap.width - cap_radius * 2.0).max(0.0), 1.0 * s);
        canvas.fill_rect(top_glint, palette.glass_highlight);

        // 2. Render each of the visible RC-only controls.
        let interactive_list = layout.interactive_controls();
        let focused_ctrl_id = if state.keyboard_focused && state.open_popover.is_none() {
            interactive_list
                .get(state.focused_control_idx % interactive_list.len().max(1))
                .map(|(_, id)| *id)
        } else {
            None
        };

        for ctrl in &layout.controls {
            let r = offset_rect(ctrl.rect, -ox, -oy);
            let pill_r = 10.0 * s;
            let hovered = state.hovered_control == Some(ctrl.id);
            let focused = focused_ctrl_id == Some(ctrl.id);

            let (bg, fg) = if ctrl.destructive {
                if hovered || focused {
                    (Some(palette.destructive_bg), palette.destructive_fg)
                } else {
                    (
                        Some(RgbaColor::rgba(
                            palette.destructive_bg.r,
                            palette.destructive_bg.g,
                            palette.destructive_bg.b,
                            215,
                        )),
                        palette.destructive_fg,
                    )
                }
            } else if ctrl.active {
                (Some(palette.pill_active_bg), palette.pill_active_fg)
            } else if hovered && ctrl.interactive {
                (Some(palette.pill_hover), palette.text_primary)
            } else {
                (None, palette.text_primary)
            };

            if let Some(fill) = bg {
                canvas.fill_rounded_rect(r, pill_r, fill);
            }
            if focused {
                canvas.stroke_rounded_rect(r, pill_r, (2.0 * s).max(1.5), palette.focus_ring);
            }

            // Icon or semantic telemetry dot on the left side of the pill.
            let icon_space = if matches!(ctrl.id, HudControlId::SendSas) {
                0.0
            } else {
                let icon_x = r.x + 10.0 * s;
                let icon_cy = r.y + r.height * 0.5;
                if ctrl.id == HudControlId::TelemetryPill {
                    let dot_color = state.telemetry_health().dot_color(&palette);
                    canvas.fill_circle(icon_x + 3.5 * s, icon_cy, 3.8 * s, dot_color);
                } else {
                    draw_control_icon(&mut canvas, ctrl.id, state, icon_x, icon_cy, s, fg);
                }
                16.0 * s
            };

            let font_px = (12.5 * s).clamp(10.0, 28.0);
            let text_x = r.x + 8.0 * s + icon_space;
            let text_max_w = (r.width - (16.0 * s + icon_space)).max(8.0);
            self.draw_text_centered_v(
                &mut canvas,
                &ctrl.label,
                text_x,
                r.y,
                text_max_w,
                r.height,
                font_px,
                fg,
            );
        }

        // 3. Optional anchored Sequoia popover menu.
        if let Some(pop_abs) = layout.popover_rect {
            let pop = offset_rect(pop_abs, -ox, -oy);
            let pop_r = 12.0 * s;
            canvas.fill_rounded_rect(pop, pop_r, palette.popover_bg);
            canvas.stroke_rounded_rect(pop, pop_r, 1.0 * s, palette.glass_border);

            for (idx, item) in layout.popover_items.iter().enumerate() {
                let ir = offset_rect(item.rect, -ox, -oy);
                if let Some(ref hdr) = item.section_header {
                    self.draw_text_centered_v(
                        &mut canvas,
                        hdr,
                        ir.x + 2.0 * s,
                        ir.y - 17.0 * s,
                        pop.width - 20.0 * s,
                        16.0 * s,
                        (10.5 * s).clamp(9.0, 22.0),
                        palette.text_secondary,
                    );
                }

                let hovered = state.hovered_popover_item == Some(idx);
                let focused = state.keyboard_focused && state.focused_popover_idx == Some(idx);
                let (bg, fg) = if item.selected {
                    (Some(palette.pill_active_bg), palette.pill_active_fg)
                } else if hovered {
                    (Some(palette.pill_hover), palette.text_primary)
                } else {
                    (None, palette.text_primary)
                };
                if let Some(fill) = bg {
                    canvas.fill_rounded_rect(ir, 8.0 * s, fill);
                }
                if focused {
                    canvas.stroke_rounded_rect(ir, 8.0 * s, (2.0 * s).max(1.5), palette.focus_ring);
                }
                self.draw_text_centered_v(
                    &mut canvas,
                    &item.label,
                    ir.x + 8.0 * s,
                    ir.y,
                    (ir.width - 16.0 * s).max(8.0),
                    ir.height,
                    (12.0 * s).clamp(10.0, 26.0),
                    fg,
                );
            }

            if let Some(slider_abs) = layout.volume_slider_rect {
                let sr = offset_rect(slider_abs, -ox, -oy);
                let track_h = (5.0 * s).max(3.0);
                let track_y = sr.y + (sr.height - track_h) * 0.5;
                let track = HudRect::new(sr.x, track_y, sr.width, track_h);
                canvas.fill_rounded_rect(track, track_h * 0.5, palette.track_bg);

                let vol = if state.audio_muted {
                    0.0
                } else {
                    state.audio_volume.clamp(0.0, 1.0)
                };
                let fill_w = (sr.width * vol).max(track_h);
                if vol > 0.0 {
                    canvas.fill_rounded_rect(
                        HudRect::new(sr.x, track_y, fill_w, track_h),
                        track_h * 0.5,
                        palette.pill_active_bg,
                    );
                }
                let knob_x = sr.x + sr.width * vol;
                let knob_y = sr.y + sr.height * 0.5;
                canvas.fill_circle(knob_x, knob_y, 7.0 * s, palette.text_primary);
                canvas.fill_circle(knob_x, knob_y, 4.0 * s, palette.pill_active_bg);
            }
        }

        // 4. Optional inline file-transfer progress pill or permission hint banner.
        if let Some(pill_abs) = layout.transfer_pill_rect {
            let pr = offset_rect(pill_abs, -ox, -oy);
            canvas.fill_rounded_rect(pr, 11.0 * s, palette.popover_bg);
            canvas.stroke_rounded_rect(pr, 11.0 * s, 1.0 * s, palette.glass_border);

            if let Some(ref ft) = state.file_transfer {
                let pct = (ft.progress_ratio() * 100.0).round() as u8;
                let msg = if let Some(ref err) = ft.error {
                    format!("Transfer failed: {err}")
                } else if ft.done {
                    format!("Sent {}", ft.filename)
                } else {
                    format!("Sending {} · {}%", ft.filename, pct)
                };
                let text_w = if layout.transfer_cancel_rect.is_some() {
                    pr.width - 78.0 * s
                } else {
                    pr.width - 20.0 * s
                };
                self.draw_text_centered_v(
                    &mut canvas,
                    &msg,
                    pr.x + 10.0 * s,
                    pr.y,
                    text_w.max(24.0),
                    pr.height - 6.0 * s,
                    (11.5 * s).clamp(9.5, 24.0),
                    palette.text_primary,
                );
                // Progress bar along bottom edge of transfer pill.
                let bar_h = (3.5 * s).max(2.0);
                let bar_y = pr.y + pr.height - bar_h - 3.0 * s;
                let bar_w = (pr.width - 20.0 * s).max(12.0);
                canvas.fill_rounded_rect(
                    HudRect::new(pr.x + 10.0 * s, bar_y, bar_w, bar_h),
                    bar_h * 0.5,
                    palette.track_bg,
                );
                let fill_color = if ft.error.is_some() {
                    palette.status_stalled
                } else if ft.done {
                    palette.status_healthy
                } else {
                    palette.pill_active_bg
                };
                canvas.fill_rounded_rect(
                    HudRect::new(pr.x + 10.0 * s, bar_y, bar_w * ft.progress_ratio(), bar_h),
                    bar_h * 0.5,
                    fill_color,
                );

                if let Some(cancel_abs) = layout.transfer_cancel_rect {
                    let cr = offset_rect(cancel_abs, -ox, -oy);
                    canvas.fill_rounded_rect(cr, 7.0 * s, palette.pill_hover);
                    self.draw_text_centered_v(
                        &mut canvas,
                        "Cancel",
                        cr.x + 6.0 * s,
                        cr.y,
                        (cr.width - 12.0 * s).max(8.0),
                        cr.height,
                        (11.0 * s).clamp(9.0, 22.0),
                        palette.text_primary,
                    );
                }
            } else if let Some(ref hint) = state.hint_banner {
                self.draw_text_centered_v(
                    &mut canvas,
                    hint,
                    pr.x + 12.0 * s,
                    pr.y,
                    (pr.width - 24.0 * s).max(16.0),
                    pr.height,
                    (11.5 * s).clamp(9.5, 24.0),
                    palette.text_primary,
                );
            }
        }

        self.revision = self.revision.wrapping_add(1).max(1);
        Some(HudTextureSurface {
            rgba8: canvas.pixels,
            width: surf_w,
            height: surf_h,
            revision: self.revision,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_text_centered_v(
        &self,
        canvas: &mut PremulCanvas,
        text: &str,
        x: f32,
        y: f32,
        max_w: f32,
        box_h: f32,
        font_px: f32,
        color: RgbaColor,
    ) {
        if text.is_empty() || max_w < 4.0 || box_h < 4.0 {
            return;
        }
        let max_w_u32 = max_w.ceil() as u32;
        let max_h_u32 = box_h.ceil() as u32;
        let mask = self
            .rasterize_platform_text(text, font_px, max_w_u32, max_h_u32, color)
            .unwrap_or_else(|| rasterize_embedded_text(text, font_px, max_w_u32, max_h_u32, color));

        let dst_x = x.round() as i32;
        let dst_y = (y + (box_h - mask.height as f32) * 0.5).round() as i32;
        canvas.blit_premul(&mask.rgba, mask.width, mask.height, dst_x, dst_y);
    }

    fn rasterize_platform_text(
        &self,
        text: &str,
        font_px: f32,
        max_w: u32,
        max_h: u32,
        color: RgbaColor,
    ) -> Option<RasterTextMask> {
        #[cfg(target_os = "macos")]
        {
            macos_coretext::rasterize_text(text, font_px, max_w, max_h, color)
        }
        #[cfg(target_os = "windows")]
        {
            win32_gdi::rasterize_text(text, font_px, max_w, max_h, color)
        }
        #[cfg(target_os = "linux")]
        {
            linux_pango::rasterize_text(text, font_px, max_w, max_h, color)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            let _ = (text, font_px, max_w, max_h, color);
            None
        }
    }
}

#[inline]
fn offset_rect(r: HudRect, dx: f32, dy: f32) -> HudRect {
    HudRect::new(r.x + dx, r.y + dy, r.width, r.height)
}

// ────────────────────────────────────────────────────────────────────────────
// Premultiplied RGBA8 Canvas & Crisp Geometric SF-Style Icons
// ────────────────────────────────────────────────────────────────────────────

struct PremulCanvas {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl PremulCanvas {
    fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![0u8; (width as usize) * (height as usize) * 4],
        }
    }

    #[inline]
    fn blend_pixel_cov(&mut self, x: i32, y: i32, color: RgbaColor, cov: f32) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 || cov <= 0.0 {
            return;
        }
        let sa = (f32::from(color.a) / 255.0) * cov.clamp(0.0, 1.0);
        if sa <= 0.001 {
            return;
        }
        let sr = (f32::from(color.r) / 255.0) * sa;
        let sg = (f32::from(color.g) / 255.0) * sa;
        let sb = (f32::from(color.b) / 255.0) * sa;

        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        let inv = 1.0 - sa;
        let dr = f32::from(self.pixels[idx]) / 255.0;
        let dg = f32::from(self.pixels[idx + 1]) / 255.0;
        let db = f32::from(self.pixels[idx + 2]) / 255.0;
        let da = f32::from(self.pixels[idx + 3]) / 255.0;

        self.pixels[idx] = ((sr + dr * inv).clamp(0.0, 1.0) * 255.0).round() as u8;
        self.pixels[idx + 1] = ((sg + dg * inv).clamp(0.0, 1.0) * 255.0).round() as u8;
        self.pixels[idx + 2] = ((sb + db * inv).clamp(0.0, 1.0) * 255.0).round() as u8;
        self.pixels[idx + 3] = ((sa + da * inv).clamp(0.0, 1.0) * 255.0).round() as u8;
    }

    fn blit_premul(&mut self, src: &[u8], sw: u32, sh: u32, dst_x: i32, dst_y: i32) {
        for sy in 0..sh as i32 {
            let py = dst_y + sy;
            if py < 0 || py >= self.height as i32 {
                continue;
            }
            for sx in 0..sw as i32 {
                let px = dst_x + sx;
                if px < 0 || px >= self.width as i32 {
                    continue;
                }
                let si = ((sy as usize) * (sw as usize) + (sx as usize)) * 4;
                let sa_u8 = src[si + 3];
                if sa_u8 == 0 {
                    continue;
                }
                let di = ((py as usize) * (self.width as usize) + (px as usize)) * 4;
                if sa_u8 == 255 {
                    self.pixels[di..di + 4].copy_from_slice(&src[si..si + 4]);
                } else {
                    let inv = 255u32 - u32::from(sa_u8);
                    for c in 0..4 {
                        let s_val = u32::from(src[si + c]);
                        let d_val = u32::from(self.pixels[di + c]);
                        self.pixels[di + c] = (s_val + (d_val * inv + 127) / 255).min(255) as u8;
                    }
                }
            }
        }
    }

    fn fill_rect(&mut self, rect: HudRect, color: RgbaColor) {
        if rect.is_empty() {
            return;
        }
        let x0 = rect.x.floor().max(0.0) as i32;
        let y0 = rect.y.floor().max(0.0) as i32;
        let x1 = (rect.x + rect.width).ceil().min(self.width as f32) as i32;
        let y1 = (rect.y + rect.height).ceil().min(self.height as f32) as i32;
        for y in y0..y1 {
            for x in x0..x1 {
                self.blend_pixel_cov(x, y, color, 1.0);
            }
        }
    }

    fn fill_rounded_rect(&mut self, rect: HudRect, radius: f32, color: RgbaColor) {
        if rect.is_empty() {
            return;
        }
        let r = radius.min(rect.width * 0.5).min(rect.height * 0.5).max(0.0);
        let cx = rect.x + rect.width * 0.5;
        let cy = rect.y + rect.height * 0.5;
        let bx = (rect.width * 0.5 - r).max(0.0);
        let by = (rect.height * 0.5 - r).max(0.0);
        let x0 = (rect.x.floor() as i32 - 1).max(0);
        let y0 = (rect.y.floor() as i32 - 1).max(0);
        let x1 = ((rect.x + rect.width).ceil() as i32 + 1).min(self.width as i32);
        let y1 = ((rect.y + rect.height).ceil() as i32 + 1).min(self.height as i32);

        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let qy = (py - cy).abs() - by;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let qx = (px - cx).abs() - bx;
                let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel_cov(x, y, color, cov);
                }
            }
        }
    }

    fn stroke_rounded_rect(&mut self, rect: HudRect, radius: f32, thickness: f32, color: RgbaColor) {
        if rect.is_empty() || thickness <= 0.0 {
            return;
        }
        let r = radius.min(rect.width * 0.5).min(rect.height * 0.5).max(0.0);
        let cx = rect.x + rect.width * 0.5;
        let cy = rect.y + rect.height * 0.5;
        let bx = (rect.width * 0.5 - r).max(0.0);
        let by = (rect.height * 0.5 - r).max(0.0);
        let half_t = thickness * 0.5;
        let pad = thickness.ceil() as i32 + 2;
        let x0 = (rect.x.floor() as i32 - pad).max(0);
        let y0 = (rect.y.floor() as i32 - pad).max(0);
        let x1 = ((rect.x + rect.width).ceil() as i32 + pad).min(self.width as i32);
        let y1 = ((rect.y + rect.height).ceil() as i32 + pad).min(self.height as i32);

        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let qy = (py - cy).abs() - by;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let qx = (px - cx).abs() - bx;
                let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r;
                let cov = (half_t + 0.5 - dist.abs()).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel_cov(x, y, color, cov);
                }
            }
        }
    }

    fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: RgbaColor) {
        let x0 = ((cx - radius).floor() as i32 - 1).max(0);
        let y0 = ((cy - radius).floor() as i32 - 1).max(0);
        let x1 = ((cx + radius).ceil() as i32 + 1).min(self.width as i32);
        let y1 = ((cy + radius).ceil() as i32 + 1).min(self.height as i32);
        for y in y0..y1 {
            let dy = (y as f32 + 0.5) - cy;
            for x in x0..x1 {
                let dx = (x as f32 + 0.5) - cx;
                let dist = dx.hypot(dy) - radius;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel_cov(x, y, color, cov);
                }
            }
        }
    }
}

fn draw_control_icon(
    canvas: &mut PremulCanvas,
    id: HudControlId,
    state: &HudState,
    x: f32,
    cy: f32,
    s: f32,
    fg: RgbaColor,
) {
    match id {
        HudControlId::DisplaySwitcher => {
            // Minimal SF-style display frame + stand
            canvas.stroke_rounded_rect(
                HudRect::new(x, cy - 5.0 * s, 11.0 * s, 8.0 * s),
                1.5 * s,
                1.2 * s,
                fg,
            );
            canvas.fill_rect(HudRect::new(x + 3.0 * s, cy + 4.5 * s, 5.0 * s, 1.3 * s), fg);
        }
        HudControlId::QualityPopover => {
            // Two crisp horizontal slider bars
            canvas.fill_rect(HudRect::new(x, cy - 3.0 * s, 10.5 * s, 1.3 * s), fg);
            canvas.fill_circle(x + 3.2 * s, cy - 2.3 * s, 2.0 * s, fg);
            canvas.fill_rect(HudRect::new(x, cy + 2.2 * s, 10.5 * s, 1.3 * s), fg);
            canvas.fill_circle(x + 7.2 * s, cy + 2.8 * s, 2.0 * s, fg);
        }
        HudControlId::PrivacyToggle => {
            // Crisp shield outline (filled dot when active)
            canvas.stroke_rounded_rect(
                HudRect::new(x + 1.0 * s, cy - 5.0 * s, 9.0 * s, 10.0 * s),
                3.0 * s,
                1.3 * s,
                fg,
            );
            if state.privacy_on {
                canvas.fill_circle(x + 5.5 * s, cy, 2.2 * s, fg);
            }
        }
        HudControlId::HotkeyGrabToggle => {
            // Crisp keyboard outline + key pips
            canvas.stroke_rounded_rect(
                HudRect::new(x, cy - 4.0 * s, 11.0 * s, 8.0 * s),
                1.8 * s,
                1.2 * s,
                fg,
            );
            canvas.fill_rect(HudRect::new(x + 2.5 * s, cy + 1.0 * s, 6.0 * s, 1.2 * s), fg);
        }
        HudControlId::AudioControl => {
            // Speaker cone + wave or slash
            canvas.fill_rect(HudRect::new(x + 1.0 * s, cy - 2.5 * s, 3.0 * s, 5.0 * s), fg);
            canvas.fill_rect(HudRect::new(x + 4.0 * s, cy - 4.0 * s, 2.0 * s, 8.0 * s), fg);
            if !state.audio_muted {
                canvas.fill_circle(x + 8.5 * s, cy, 1.6 * s, fg);
            } else {
                canvas.fill_rect(HudRect::new(x + 7.2 * s, cy - 0.8 * s, 3.5 * s, 1.6 * s), fg);
            }
        }
        HudControlId::FileTransfer => {
            // Upward upload arrow + tray
            canvas.fill_rect(HudRect::new(x + 4.8 * s, cy - 4.5 * s, 1.4 * s, 7.0 * s), fg);
            canvas.fill_rect(HudRect::new(x + 1.0 * s, cy + 3.8 * s, 9.0 * s, 1.4 * s), fg);
        }
        HudControlId::Disconnect => {
            // Clean power symbol
            canvas.stroke_rounded_rect(
                HudRect::new(x + 1.0 * s, cy - 4.5 * s, 9.0 * s, 9.0 * s),
                4.5 * s,
                1.4 * s,
                fg,
            );
            canvas.fill_rect(HudRect::new(x + 4.8 * s, cy - 5.5 * s, 1.4 * s, 4.8 * s), fg);
        }
        HudControlId::SendSas | HudControlId::TelemetryPill => {}
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Embedded Crisp Anti-Aliased Bitmap Fallback Font (Always Available)
// ────────────────────────────────────────────────────────────────────────────

fn rasterize_embedded_text(
    text: &str,
    font_px: f32,
    max_w: u32,
    max_h: u32,
    color: RgbaColor,
) -> RasterTextMask {
    let scale = (font_px / 8.0).clamp(1.0, 4.0);
    let glyph_w = (6.0 * scale).ceil() as u32;
    let glyph_h = (8.0 * scale).ceil().min(max_h as f32) as u32;
    let chars: Vec<char> = text.chars().collect();
    let max_chars = ((max_w / glyph_w.max(1)) as usize).max(1);
    let count = chars.len().min(max_chars);
    let out_w = (count as u32 * glyph_w).min(max_w).max(1);
    let out_h = glyph_h.max(1);
    let mut canvas = PremulCanvas::new(out_w, out_h);

    for (ci, &ch) in chars.iter().take(count).enumerate() {
        let rows = embedded_glyph_5x7(ch);
        let base_x = ci as f32 * glyph_w as f32;
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits & (1 << (4 - rx))) != 0 {
                    let rect = HudRect::new(
                        base_x + rx as f32 * scale,
                        ry as f32 * scale,
                        scale.max(1.0),
                        scale.max(1.0),
                    );
                    canvas.fill_rect(rect, color);
                }
            }
        }
    }

    RasterTextMask {
        width: out_w,
        height: out_h,
        rgba: canvas.pixels,
    }
}

/// Clean 5x7 monochrome glyph bitmaps covering printable ASCII + HUD symbols (`·`, `✓`, `▾`, `●`).
fn embedded_glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        ' ' => [0, 0, 0, 0, 0, 0, 0],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '%' => [0x19, 0x1A, 0x04, 0x04, 0x0B, 0x13, 0x00],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        ':' => [0x00, 0x06, 0x06, 0x00, 0x06, 0x06, 0x00],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        'a' => [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F],
        'b' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E],
        'c' => [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E],
        'd' => [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F],
        'e' => [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
        'f' => [0x06, 0x08, 0x1E, 0x08, 0x08, 0x08, 0x08],
        'g' => [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E],
        'h' => [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'i' => [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
        'j' => [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C],
        'k' => [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12],
        'l' => [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'm' => [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11],
        'n' => [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11],
        'o' => [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
        'p' => [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10],
        'q' => [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01],
        'r' => [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
        's' => [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E],
        't' => [0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06],
        'u' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D],
        'v' => [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'w' => [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A],
        'x' => [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11],
        'y' => [0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E],
        'z' => [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F],
        '·' => [0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00],
        '●' => [0x00, 0x0E, 0x1F, 0x1F, 0x1F, 0x0E, 0x00],
        '✓' => [0x00, 0x01, 0x02, 0x04, 0x14, 0x08, 0x00],
        '▾' => [0x00, 0x00, 0x1F, 0x0E, 0x04, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        _ => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
    }
}

// ────────────────────────────────────────────────────────────────────────────
// macOS CoreText + CoreGraphics Native Text Rasterizer (`SF Pro` + `PingFang SC`)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
mod macos_coretext {
    use super::*;
    use std::ffi::c_void;

    type CFRef = *const c_void;
    type CGContextRef = *mut c_void;
    type CGColorSpaceRef = *mut c_void;
    type CGColorRef = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGAffineTransform {
        a: f64,
        b: f64,
        c: f64,
        d: f64,
        tx: f64,
        ty: f64,
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST: u32 = 1;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            alloc: CFRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external: bool,
        ) -> CFRef;
        fn CFDictionaryCreate(
            allocator: CFRef,
            keys: *const CFRef,
            values: *const CFRef,
            num_values: isize,
            key_callbacks: CFRef,
            value_callbacks: CFRef,
        ) -> CFRef;
        fn CFAttributedStringCreate(
            alloc: CFRef,
            str_ref: CFRef,
            attributes: CFRef,
        ) -> CFRef;
        fn CFRelease(cf: CFRef);
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;
    }

    #[link(name = "CoreText", kind = "framework")]
    unsafe extern "C" {
        static kCTFontAttributeName: CFRef;
        static kCTForegroundColorAttributeName: CFRef;
        fn CTFontCreateWithName(name: CFRef, size: f64, matrix: *const c_void) -> CFRef;
        fn CTLineCreateWithAttributedString(attr_str: CFRef) -> CFRef;
        fn CTLineGetTypographicBounds(
            line: CFRef,
            ascent: *mut f64,
            descent: *mut f64,
            leading: *mut f64,
        ) -> f64;
        fn CTLineDraw(line: CFRef, ctx: CGContextRef);
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> CGColorSpaceRef;
        fn CGColorSpaceRelease(space: CGColorSpaceRef);
        fn CGColorCreate(space: CGColorSpaceRef, components: *const f64) -> CGColorRef;
        fn CGColorRelease(color: CGColorRef);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: CGColorSpaceRef,
            bitmap_info: u32,
        ) -> CGContextRef;
        fn CGContextSetTextMatrix(ctx: CGContextRef, t: CGAffineTransform);
        fn CGContextSetTextPosition(ctx: CGContextRef, x: f64, y: f64);
        fn CGContextRelease(ctx: CGContextRef);
    }

    pub fn rasterize_text(
        text: &str,
        font_px: f32,
        max_w: u32,
        max_h: u32,
        color: RgbaColor,
    ) -> Option<RasterTextMask> {
        unsafe {
            let cf_str = CFStringCreateWithBytes(
                std::ptr::null(),
                text.as_ptr(),
                text.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                false,
            );
            if cf_str.is_null() {
                return None;
            }
            // `.AppleSystemUIFont` resolves to SF Pro + automatic PingFang SC CJK fallback!
            let font_name = b".AppleSystemUIFont";
            let cf_font_name = CFStringCreateWithBytes(
                std::ptr::null(),
                font_name.as_ptr(),
                font_name.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                false,
            );
            if cf_font_name.is_null() {
                CFRelease(cf_str);
                return None;
            }
            let ct_font = CTFontCreateWithName(cf_font_name, f64::from(font_px), std::ptr::null());
            CFRelease(cf_font_name);
            if ct_font.is_null() {
                CFRelease(cf_str);
                return None;
            }

            let cs = CGColorSpaceCreateDeviceRGB();
            if cs.is_null() {
                CFRelease(ct_font);
                CFRelease(cf_str);
                return None;
            }
            let comps = [
                f64::from(color.r) / 255.0,
                f64::from(color.g) / 255.0,
                f64::from(color.b) / 255.0,
                f64::from(color.a) / 255.0,
            ];
            let cg_color = CGColorCreate(cs, comps.as_ptr());
            let keys = [kCTFontAttributeName, kCTForegroundColorAttributeName];
            let vals = [ct_font, cg_color as CFRef];
            let attrs = CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                2,
                (&raw const kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                (&raw const kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
            );
            let attr_str = CFAttributedStringCreate(std::ptr::null(), cf_str, attrs);
            let line = CTLineCreateWithAttributedString(attr_str);

            let mut ascent = 0.0f64;
            let mut descent = 0.0f64;
            let mut leading = 0.0f64;
            let width_f = if !line.is_null() {
                CTLineGetTypographicBounds(line, &mut ascent, &mut descent, &mut leading)
            } else {
                0.0
            };

            let w = (width_f.ceil() as u32).clamp(1, max_w.max(1));
            let h = ((ascent + descent).ceil() as u32).clamp(1, max_h.max(1));
            let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];

            if !line.is_null() {
                let ctx = CGBitmapContextCreate(
                    rgba.as_mut_ptr() as *mut c_void,
                    w as usize,
                    h as usize,
                    8,
                    (w as usize) * 4,
                    cs,
                    K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
                );
                if !ctx.is_null() {
                    CGContextSetTextMatrix(
                        ctx,
                        CGAffineTransform {
                            a: 1.0,
                            b: 0.0,
                            c: 0.0,
                            d: 1.0,
                            tx: 0.0,
                            ty: 0.0,
                        },
                    );
                    CGContextSetTextPosition(ctx, 0.0, descent.max(1.0));
                    CTLineDraw(line, ctx);
                    CGContextRelease(ctx);
                }
                CFRelease(line);
            }

            if !attr_str.is_null() {
                CFRelease(attr_str);
            }
            if !attrs.is_null() {
                CFRelease(attrs);
            }
            if !cg_color.is_null() {
                CGColorRelease(cg_color);
            }
            CGColorSpaceRelease(cs);
            CFRelease(ct_font);
            CFRelease(cf_str);

            Some(RasterTextMask {
                width: w,
                height: h,
                rgba,
            })
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Windows GDI Antialiased DIBSection Text Rasterizer (`Segoe UI Variable`)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
mod win32_gdi {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{
        ANTIALIASED_QUALITY, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CLIP_DEFAULT_PRECIS,
        CreateCompatibleDC, CreateDIBSection, CreateFontW, DIB_RGB_COLORS, DT_LEFT, DT_NOPREFIX,
        DT_SINGLELINE, DT_VCENTER, DeleteDC, DeleteObject, DrawTextW, FF_SWISS, FW_MEDIUM,
        OUT_TT_PRECIS, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };

    pub fn rasterize_text(
        text: &str,
        font_px: f32,
        max_w: u32,
        max_h: u32,
        color: RgbaColor,
    ) -> Option<RasterTextMask> {
        let w = max_w.clamp(1, 2048);
        let h = max_h.clamp(1, 256);
        let wide: Vec<u16> = text.encode_utf16().collect();
        if wide.is_empty() {
            return None;
        }
        unsafe {
            let hdc = CreateCompatibleDC(std::ptr::null_mut());
            if hdc.is_null() {
                return None;
            }
            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w as i32,
                    biHeight: -(h as i32), // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [std::mem::zeroed(); 1],
            };
            let mut bits: *mut c_void = std::ptr::null_mut();
            let hbmp = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
            if hbmp.is_null() || bits.is_null() {
                let _ = DeleteDC(hdc);
                return None;
            }
            let old_bmp = SelectObject(hdc, hbmp);

            // Render white glyph mask onto black background so luma directly encodes alpha coverage!
            let face: Vec<u16> = "Segoe UI Variable Text\0".encode_utf16().collect();
            let hfont = CreateFontW(
                -(font_px.round() as i32),
                0,
                0,
                0,
                FW_MEDIUM as i32,
                0,
                0,
                0,
                1, // DEFAULT_CHARSET (handles CJK fallback to Microsoft YaHei UI automatically!)
                OUT_TT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                ANTIALIASED_QUALITY as u32,
                FF_SWISS as u32,
                face.as_ptr(),
            );
            let old_font = if !hfont.is_null() {
                SelectObject(hdc, hfont)
            } else {
                std::ptr::null_mut()
            };

            let _ = SetBkMode(hdc, TRANSPARENT as i32);
            let _ = SetTextColor(hdc, 0x00FF_FFFF);
            let mut rc = RECT {
                left: 0,
                top: 0,
                right: w as i32,
                bottom: h as i32,
            };
            let _ = DrawTextW(
                hdc,
                wide.as_ptr(),
                wide.len() as i32,
                &mut rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );

            let byte_len = (w as usize) * (h as usize) * 4;
            let dib = std::slice::from_raw_parts(bits as *const u8, byte_len);
            let mut rgba = vec![0u8; byte_len];
            let base_a = f32::from(color.a) / 255.0;
            for (src, dst) in dib.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
                let cov = f32::from(src[1]) / 255.0; // G channel of white antialiased glyph
                if cov > 0.002 {
                    let a = (cov * base_a).clamp(0.0, 1.0);
                    dst[0] = (f32::from(color.r) * a).round() as u8;
                    dst[1] = (f32::from(color.g) * a).round() as u8;
                    dst[2] = (f32::from(color.b) * a).round() as u8;
                    dst[3] = (a * 255.0).round() as u8;
                }
            }

            if !old_font.is_null() {
                let _ = SelectObject(hdc, old_font);
            }
            if !hfont.is_null() {
                let _ = DeleteObject(hfont);
            }
            let _ = SelectObject(hdc, old_bmp);
            let _ = DeleteObject(hbmp);
            let _ = DeleteDC(hdc);

            Some(RasterTextMask {
                width: w,
                height: h,
                rgba,
            })
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Linux Dynamic `dlopen` PangoCairo Native Text Rasterizer
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod linux_pango {
    use super::*;
    use parking_lot::Mutex;
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::sync::OnceLock;

    const CAIRO_FORMAT_ARGB32: c_int = 0;

    type FnCairoImageSurfaceCreate = unsafe extern "C" fn(c_int, c_int, c_int) -> *mut c_void;
    type FnCairoImageSurfaceGetData = unsafe extern "C" fn(*mut c_void) -> *mut u8;
    type FnCairoImageSurfaceGetStride = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnCairoSurfaceFlush = unsafe extern "C" fn(*mut c_void);
    type FnCairoSurfaceDestroy = unsafe extern "C" fn(*mut c_void);
    type FnCairoCreate = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type FnCairoDestroy = unsafe extern "C" fn(*mut c_void);
    type FnCairoSetSourceRgba = unsafe extern "C" fn(*mut c_void, f64, f64, f64, f64);

    type FnPangoCairoCreateLayout = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type FnPangoCairoShowLayout = unsafe extern "C" fn(*mut c_void, *mut c_void);
    type FnPangoLayoutSetText = unsafe extern "C" fn(*mut c_void, *const c_char, c_int);
    type FnPangoLayoutSetFontDesc = unsafe extern "C" fn(*mut c_void, *const c_void);
    type FnPangoLayoutGetPixelSize = unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int);
    type FnPangoFontDescFromString = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type FnPangoFontDescFree = unsafe extern "C" fn(*mut c_void);
    type FnGObjectUnref = unsafe extern "C" fn(*mut c_void);

    /// Process-lifetime PangoCairo dynamic library handle.
    ///
    /// GLib/GObject registers process-global static `GType` tables that MUST NEVER be
    /// unloaded via `dlclose`, and Fontconfig/Pango initialization is serialized under a
    /// mutex so concurrent threads never race inside `pango_cairo_create_layout`.
    static PANGO_SINGLETON: OnceLock<Option<Mutex<PangoCairoBackend>>> = OnceLock::new();

    pub fn rasterize_text(
        text: &str,
        font_px: f32,
        max_w: u32,
        max_h: u32,
        color: RgbaColor,
    ) -> Option<RasterTextMask> {
        let lock = PANGO_SINGLETON
            .get_or_init(|| PangoCairoBackend::try_load().map(Mutex::new))
            .as_ref()?;
        let backend = lock.lock();
        backend.rasterize_text_inner(text, font_px, max_w, max_h, color)
    }

    struct PangoCairoBackend {
        _cairo_lib: libloading::Library,
        _pango_lib: libloading::Library,
        _pangocairo_lib: libloading::Library,
        _gobject_lib: libloading::Library,
        cairo_image_surface_create: FnCairoImageSurfaceCreate,
        cairo_image_surface_get_data: FnCairoImageSurfaceGetData,
        cairo_image_surface_get_stride: FnCairoImageSurfaceGetStride,
        cairo_surface_flush: FnCairoSurfaceFlush,
        cairo_surface_destroy: FnCairoSurfaceDestroy,
        cairo_create: FnCairoCreate,
        cairo_destroy: FnCairoDestroy,
        cairo_set_source_rgba: FnCairoSetSourceRgba,
        pango_cairo_create_layout: FnPangoCairoCreateLayout,
        pango_cairo_show_layout: FnPangoCairoShowLayout,
        pango_layout_set_text: FnPangoLayoutSetText,
        pango_layout_set_font_description: FnPangoLayoutSetFontDesc,
        pango_layout_get_pixel_size: FnPangoLayoutGetPixelSize,
        pango_font_description_from_string: FnPangoFontDescFromString,
        pango_font_description_free: FnPangoFontDescFree,
        g_object_unref: FnGObjectUnref,
    }

    // SAFETY: Access to `PangoCairoBackend` is strictly serialized behind `PANGO_SINGLETON`'s
    // `Mutex` and the dynamic libraries remain loaded for the entire process lifetime.
    unsafe impl Send for PangoCairoBackend {}

    impl PangoCairoBackend {
        fn try_load() -> Option<Self> {
            unsafe {
                let cairo_lib = libloading::Library::new("libcairo.so.2").ok()?;
                let pango_lib = libloading::Library::new("libpango-1.0.so.0").ok()?;
                let pangocairo_lib = libloading::Library::new("libpangocairo-1.0.so.0").ok()?;
                let gobject_lib = libloading::Library::new("libgobject-2.0.so.0").ok()?;

                let cairo_image_surface_create =
                    *cairo_lib.get::<FnCairoImageSurfaceCreate>(b"cairo_image_surface_create\0").ok()?;
                let cairo_image_surface_get_data =
                    *cairo_lib.get::<FnCairoImageSurfaceGetData>(b"cairo_image_surface_get_data\0").ok()?;
                let cairo_image_surface_get_stride =
                    *cairo_lib.get::<FnCairoImageSurfaceGetStride>(b"cairo_image_surface_get_stride\0").ok()?;
                let cairo_surface_flush =
                    *cairo_lib.get::<FnCairoSurfaceFlush>(b"cairo_surface_flush\0").ok()?;
                let cairo_surface_destroy =
                    *cairo_lib.get::<FnCairoSurfaceDestroy>(b"cairo_surface_destroy\0").ok()?;
                let cairo_create = *cairo_lib.get::<FnCairoCreate>(b"cairo_create\0").ok()?;
                let cairo_destroy = *cairo_lib.get::<FnCairoDestroy>(b"cairo_destroy\0").ok()?;
                let cairo_set_source_rgba =
                    *cairo_lib.get::<FnCairoSetSourceRgba>(b"cairo_set_source_rgba\0").ok()?;

                let pango_cairo_create_layout = *pangocairo_lib
                    .get::<FnPangoCairoCreateLayout>(b"pango_cairo_create_layout\0")
                    .ok()?;
                let pango_cairo_show_layout = *pangocairo_lib
                    .get::<FnPangoCairoShowLayout>(b"pango_cairo_show_layout\0")
                    .ok()?;

                let pango_layout_set_text =
                    *pango_lib.get::<FnPangoLayoutSetText>(b"pango_layout_set_text\0").ok()?;
                let pango_layout_set_font_description = *pango_lib
                    .get::<FnPangoLayoutSetFontDesc>(b"pango_layout_set_font_description\0")
                    .ok()?;
                let pango_layout_get_pixel_size = *pango_lib
                    .get::<FnPangoLayoutGetPixelSize>(b"pango_layout_get_pixel_size\0")
                    .ok()?;
                let pango_font_description_from_string = *pango_lib
                    .get::<FnPangoFontDescFromString>(b"pango_font_description_from_string\0")
                    .ok()?;
                let pango_font_description_free = *pango_lib
                    .get::<FnPangoFontDescFree>(b"pango_font_description_free\0")
                    .ok()?;
                let g_object_unref =
                    *gobject_lib.get::<FnGObjectUnref>(b"g_object_unref\0").ok()?;

                Some(Self {
                    _cairo_lib: cairo_lib,
                    _pango_lib: pango_lib,
                    _pangocairo_lib: pangocairo_lib,
                    _gobject_lib: gobject_lib,
                    cairo_image_surface_create,
                    cairo_image_surface_get_data,
                    cairo_image_surface_get_stride,
                    cairo_surface_flush,
                    cairo_surface_destroy,
                    cairo_create,
                    cairo_destroy,
                    cairo_set_source_rgba,
                    pango_cairo_create_layout,
                    pango_cairo_show_layout,
                    pango_layout_set_text,
                    pango_layout_set_font_description,
                    pango_layout_get_pixel_size,
                    pango_font_description_from_string,
                    pango_font_description_free,
                    g_object_unref,
                })
            }
        }

        fn rasterize_text_inner(
            &self,
            text: &str,
            font_px: f32,
            max_w: u32,
            max_h: u32,
            color: RgbaColor,
        ) -> Option<RasterTextMask> {
            let font_desc_str = CString::new(format!("Sans Medium {}px", font_px.round() as u32)).ok()?;
            let c_text = CString::new(text).ok()?;
            unsafe {
                let surf = (self.cairo_image_surface_create)(
                    CAIRO_FORMAT_ARGB32,
                    max_w.clamp(1, 2048) as c_int,
                    max_h.clamp(1, 256) as c_int,
                );
                if surf.is_null() {
                    return None;
                }
                let cr = (self.cairo_create)(surf);
                if cr.is_null() {
                    (self.cairo_surface_destroy)(surf);
                    return None;
                }
                let layout = (self.pango_cairo_create_layout)(cr);
                if layout.is_null() {
                    (self.cairo_destroy)(cr);
                    (self.cairo_surface_destroy)(surf);
                    return None;
                }
                let fdesc = (self.pango_font_description_from_string)(font_desc_str.as_ptr());
                if !fdesc.is_null() {
                    (self.pango_layout_set_font_description)(layout, fdesc);
                }
                (self.pango_layout_set_text)(layout, c_text.as_ptr(), -1);

                let mut pw: c_int = 0;
                let mut ph: c_int = 0;
                (self.pango_layout_get_pixel_size)(layout, &mut pw, &mut ph);

                (self.cairo_set_source_rgba)(
                    cr,
                    f64::from(color.r) / 255.0,
                    f64::from(color.g) / 255.0,
                    f64::from(color.b) / 255.0,
                    f64::from(color.a) / 255.0,
                );
                (self.pango_cairo_show_layout)(cr, layout);
                (self.cairo_surface_flush)(surf);

                let out_w = (pw.max(1) as u32).min(max_w.clamp(1, 2048));
                let out_h = (ph.max(1) as u32).min(max_h.clamp(1, 256));
                let stride = (self.cairo_image_surface_get_stride)(surf) as usize;
                let data = (self.cairo_image_surface_get_data)(surf);
                let mut rgba = vec![0u8; (out_w as usize) * (out_h as usize) * 4];
                if !data.is_null() && stride >= (out_w as usize) * 4 {
                    // Cairo ARGB32 on little-endian is premultiplied BGRA in memory!
                    for y in 0..out_h as usize {
                        let row_ptr = data.add(y * stride);
                        let row = std::slice::from_raw_parts(row_ptr, (out_w as usize) * 4);
                        let dst_row = &mut rgba[y * (out_w as usize) * 4..(y + 1) * (out_w as usize) * 4];
                        for (spx, dpx) in row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                            dpx[0] = spx[2]; // R
                            dpx[1] = spx[1]; // G
                            dpx[2] = spx[0]; // B
                            dpx[3] = spx[3]; // A
                        }
                    }
                }

                if !fdesc.is_null() {
                    (self.pango_font_description_free)(fdesc);
                }
                (self.g_object_unref)(layout);
                (self.cairo_destroy)(cr);
                (self.cairo_surface_destroy)(surf);

                Some(RasterTextMask {
                    width: out_w,
                    height: out_h,
                    rgba,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hud::layout::HudPopoverKind;
    use meshharbor_rc_viewer_core::Permissions;
    use meshharbor_rc_viewer_core::datachannels::HostInputCaps;

    #[test]
    fn dirty_cached_rasterizer_produces_valid_premultiplied_rgba_and_skips_unchanged_revisions() {
        let mut st = HudState::new(
            Permissions::VIEW | Permissions::INPUT | Permissions::PRIVACY | Permissions::FILES,
            HostInputCaps {
                sas: true,
                mouse_rel: true,
            },
            "Ctrl+Alt+Shift+Q".into(),
            true,
        );
        let layout = HudLayout::compute(&st, (1280, 720), 1.0, 1.0);
        let fp1 = st.fingerprint((1280, 720), 1.0);

        let mut raster = HudTextRasterizer::new();
        let surf1 = raster
            .rasterize_if_dirty(&st, &layout, fp1)
            .expect("valid HUD surface");
        assert!(surf1.is_valid());
        assert_eq!(surf1.revision, 1);
        assert!(
            surf1.rgba8.iter().any(|&b| b > 0),
            "rasterized HUD surface must contain non-zero pixels"
        );

        // Same fingerprint (e.g. opacity fade step) MUST reuse cached surface without bumping revision!
        let surf2 = raster
            .rasterize_if_dirty(&st, &layout, fp1)
            .expect("cached HUD surface");
        assert_eq!(surf2.revision, 1);
        assert_eq!(raster.revision(), 1);

        // Opening popover changes fingerprint -> re-rasterizes & bumps revision to 2!
        st.open_popover = Some(HudPopoverKind::QualitySettings);
        let layout2 = HudLayout::compute(&st, (1280, 720), 1.0, 1.0);
        let fp2 = st.fingerprint((1280, 720), 1.0);
        assert_ne!(fp1, fp2);
        let surf3 = raster
            .rasterize_if_dirty(&st, &layout2, fp2)
            .expect("popover HUD surface");
        assert!(surf3.is_valid());
        assert_eq!(surf3.revision, 2);
        assert!(surf3.height > surf1.height);
    }
}
