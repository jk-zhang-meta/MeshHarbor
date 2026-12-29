// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Teleport-style interactive Replay Player (`mh ssh replay <ref>`) and
//! Restricted Replay Renderer.
//!
//! Security & terminal-safety guarantees:
//! - [`ReplaySanitizer`] / [`sanitize_replay_bytes`] strips ALL side-effecting
//!   escape sequences so replays and observers NEVER emit terminal replies or
//!   clipboard/color/window side effects:
//!   - `OSC 52` clipboard read/write
//!   - `DA` / `DSR` / `CPR` / `DECRQM` / `XTVERSION` device queries
//!   - `OSC 4` / `10` / `11` / `12` / `104` / `110` / `111` / `112` color queries & mutations
//!   - `CSI ... t` window manipulation
//!   - Standalone `BEL` (`0x07`)
//!   - Kitty graphics (`APC G`), Sixel (`DCS ... q`), iTerm2 inline graphics (`OSC 1337`),
//!     and oversized escape sequences (`> 4 KiB`)
//! - Supports native framed `MHRec` (`magic "MHRC"`, CRC32C-verified, zstd frames)
//!   and Asciicast JSON-lines `.cast` recordings.
//! - `.cast` export honestly counts and reports replaced non-UTF-8 bytes (`U+FFFD`);
//!   `.mhrec` export preserves byte-exact retained frames and `CompactionGap` markers.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use serde::{Deserialize, Serialize};

use crate::ui_kit::frame::{TuiFrameWriter, TuiTerminalGuard};
use crate::ui_kit::layout::render_keybar;
use crate::ui_kit::theme::{StatusGlyph, Theme};
use crate::ui_kit::width::{CjkWidthMode, display_width, pad_right, strip_ansi, truncate_end};

/// 4-byte ASCII magic identifying every framed `MHRec` record.
pub const MHREC_MAGIC: [u8; 4] = *b"MHRC";
pub const MHREC_FORMAT_REV: u16 = 1;
pub const MHREC_HEADER_LEN: usize = 51;
pub const MHREC_TRAILER_LEN: usize = 4;
pub const MHREC_FRAME_OVERHEAD: usize = MHREC_HEADER_LEN + MHREC_TRAILER_LEN;
pub const MAX_COMPRESSED_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_DECOMPRESSED_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Maximum safe length of any single OSC/CSI/DCS/APC sequence passed through
/// the restricted replay sanitizer (`4 KiB`).
pub const MAX_SAFE_ESCAPE_BYTES: usize = 4 * 1024;

/// Playback speed steps cycled via `-` / `+`.
pub const PLAYBACK_SPEEDS: &[f64] = &[0.5, 1.0, 2.0, 4.0, 8.0];

// ────────────────────────────────────────────────────────────────────────────
// Castagnoli CRC32C (matches agents/meshharbord/src/mhrec/format.rs byte-for-byte)
// ────────────────────────────────────────────────────────────────────────────

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

// ────────────────────────────────────────────────────────────────────────────
// Restricted Replay Renderer (Zero Side-Effecting Escape Sequences)
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SanitizeState {
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    /// DCS (`ESC P`), APC (`ESC _`), PM (`ESC ^`), SOS (`ESC X`) — stripped completely!
    BlockedString,
    BlockedStringEsc,
}

/// Stateful byte-level restricted replay sanitizer.
///
/// Strips OSC 52, DA/DSR/CPR/DECRQM/XTVERSION, OSC 4/10/11/12/104/110/111/112,
/// CSI window manipulation (`...t`), standalone `BEL` (`0x07`), Kitty graphics,
/// Sixel graphics, iTerm2 inline images, and any oversized escape payload.
#[derive(Debug, Default)]
pub struct ReplaySanitizer {
    state: SanitizeState,
    /// Remaining expected UTF-8 continuation bytes (`0x80..=0xBF`) in `Ground` state
    /// so valid CJK / Emoji continuation bytes (`0x80..=0x9F`) are NEVER misclassified
    /// as standalone 8-bit C1 controls even when split across chunks (Board C P1 #19).
    utf8_remaining: u8,
    buf: Vec<u8>,
    stripped_sequences: u64,
}

impl Default for SanitizeState {
    fn default() -> Self {
        Self::Ground
    }
}

impl ReplaySanitizer {
    pub fn new() -> Self {
        Self {
            state: SanitizeState::Ground,
            utf8_remaining: 0,
            buf: Vec::with_capacity(64),
            stripped_sequences: 0,
        }
    }

    pub fn stripped_count(&self) -> u64 {
        self.stripped_sequences
    }

    /// Feed raw recording/observer bytes and return strictly safe render bytes.
    pub fn push(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            match self.state {
                SanitizeState::Ground => {
                    if self.utf8_remaining > 0 {
                        if (0x80..=0xbf).contains(&b) {
                            // Valid UTF-8 multi-byte continuation byte (including 0x80..=0x9F
                            // used in Emoji like 🚀 = F0 9F 9A 80 and CJK characters!).
                            out.push(b);
                            self.utf8_remaining -= 1;
                            continue;
                        }
                        // Truncated/invalid UTF-8 sequence: reset carry and classify `b` fresh.
                        self.utf8_remaining = 0;
                    }
                    match b {
                        0x1b => {
                            self.buf.clear();
                            self.buf.push(0x1b);
                            self.state = SanitizeState::Esc;
                        }
                        // Strip standalone BEL so replays never chime or trigger alert bells.
                        0x07 => {
                            self.stripped_sequences += 1;
                        }
                        // Valid UTF-8 multi-byte lead bytes: preserve sequence across chunks!
                        0xc2..=0xdf => {
                            out.push(b);
                            self.utf8_remaining = 1;
                        }
                        0xe0..=0xef => {
                            out.push(b);
                            self.utf8_remaining = 2;
                        }
                        0xf0..=0xf4 => {
                            out.push(b);
                            self.utf8_remaining = 3;
                        }
                        // Strip standalone 8-bit C1 CSI / OSC / DCS / APC controls that could
                        // bypass 7-bit filters (reached ONLY outside a valid UTF-8 sequence!).
                        0x90 | 0x98 | 0x9b | 0x9d | 0x9e | 0x9f => {
                            self.stripped_sequences += 1;
                            if matches!(b, 0x90 | 0x98 | 0x9d | 0x9e | 0x9f) {
                                self.state = SanitizeState::BlockedString;
                            } else {
                                self.buf.clear();
                                self.buf.extend_from_slice(b"\x1b[");
                                self.state = SanitizeState::Csi;
                            }
                        }
                        _ => out.push(b),
                    }
                }
                SanitizeState::Esc => {
                    self.buf.push(b);
                    match b {
                        b'[' => self.state = SanitizeState::Csi,
                        b']' => self.state = SanitizeState::Osc,
                        // DCS (Sixel/XTGETTCAP), APC (Kitty graphics), PM, SOS:
                        // ALWAYS stripped in restricted replay mode!
                        b'P' | b'_' | b'^' | b'X' => {
                            self.buf.clear();
                            self.stripped_sequences += 1;
                            self.state = SanitizeState::BlockedString;
                        }
                        // Strip DECID (`ESC Z` -> device attribute query).
                        b'Z' => {
                            self.buf.clear();
                            self.stripped_sequences += 1;
                            self.state = SanitizeState::Ground;
                        }
                        // Benign 2-byte ESC sequences (cursor save/restore, index, keypad).
                        b'7' | b'8' | b'D' | b'E' | b'M' | b'=' | b'>' | b'c' => {
                            out.extend_from_slice(&self.buf);
                            self.buf.clear();
                            self.state = SanitizeState::Ground;
                        }
                        // Charset designation (`ESC ( X`, `ESC ) X`) — drop cleanly or keep minimal.
                        b'(' | b')' | b'*' | b'+' => {
                            // Keep charset switch harmlessly; next byte completes it.
                            out.extend_from_slice(&self.buf);
                            self.buf.clear();
                            self.state = SanitizeState::Ground;
                        }
                        _ => {
                            self.buf.clear();
                            self.stripped_sequences += 1;
                            self.state = SanitizeState::Ground;
                        }
                    }
                }
                SanitizeState::Csi => {
                    if self.buf.len() < MAX_SAFE_ESCAPE_BYTES {
                        self.buf.push(b);
                    }
                    if (0x40..=0x7e).contains(&b) {
                        if self.buf.len() < MAX_SAFE_ESCAPE_BYTES && is_safe_csi(&self.buf) {
                            out.extend_from_slice(&self.buf);
                        } else {
                            self.stripped_sequences += 1;
                        }
                        self.buf.clear();
                        self.state = SanitizeState::Ground;
                    } else if self.buf.len() >= MAX_SAFE_ESCAPE_BYTES {
                        // Oversized CSI — abort and strip.
                        self.buf.clear();
                        self.stripped_sequences += 1;
                        self.state = SanitizeState::Ground;
                    }
                }
                SanitizeState::Osc => {
                    if b == 0x07 || b == 0x9c {
                        self.finish_osc(&mut out, false);
                        self.state = SanitizeState::Ground;
                    } else if b == 0x1b {
                        self.state = SanitizeState::OscEsc;
                    } else if self.buf.len() < MAX_SAFE_ESCAPE_BYTES {
                        self.buf.push(b);
                    } else {
                        // Exceeded cap: drop entire OSC payload cleanly.
                        self.buf.clear();
                        self.stripped_sequences += 1;
                        self.state = SanitizeState::BlockedString;
                    }
                }
                SanitizeState::OscEsc => {
                    if b == b'\\' {
                        self.finish_osc(&mut out, true);
                        self.state = SanitizeState::Ground;
                    } else {
                        // Malformed OSC; discard safely.
                        self.buf.clear();
                        self.stripped_sequences += 1;
                        self.state = SanitizeState::Ground;
                    }
                }
                SanitizeState::BlockedString => {
                    if b == 0x07 || b == 0x9c {
                        self.state = SanitizeState::Ground;
                    } else if b == 0x1b {
                        self.state = SanitizeState::BlockedStringEsc;
                    }
                }
                SanitizeState::BlockedStringEsc => {
                    if b == b'\\' {
                        self.state = SanitizeState::Ground;
                    } else if b != 0x1b {
                        self.state = SanitizeState::BlockedString;
                    }
                }
            }
        }
        out
    }

    fn finish_osc(&mut self, out: &mut Vec<u8>, use_st: bool) {
        // `self.buf` starts with `\x1b]`.
        let body = self.buf.strip_prefix(b"\x1b]").unwrap_or(&self.buf);
        if is_safe_osc(body) {
            out.extend_from_slice(&self.buf);
            if use_st {
                out.extend_from_slice(b"\x1b\\");
            } else {
                // Always normalize OSC terminator to ST (`ESC \`) rather than BEL (`0x07`)
                // so replay output contains ZERO raw BEL bytes!
                out.extend_from_slice(b"\x1b\\");
            }
        } else {
            self.stripped_sequences += 1;
        }
        self.buf.clear();
    }
}

/// Strictly allowlist safe visual CSI sequences (cursor, erase, SGR, scroll margins).
/// Rejects DA (`c`), DSR/CPR (`n`), window manipulation (`t`), XTVERSION/DECRQM (`q`/`p`),
/// and unknown side-effecting sequences.
fn is_safe_csi(seq: &[u8]) -> bool {
    let Some(body) = seq.strip_prefix(b"\x1b[") else {
        return false;
    };
    let Some(&final_byte) = body.last() else {
        return false;
    };
    let params = &body[..body.len() - 1];

    // Explicitly block all query/side-effect final bytes.
    match final_byte {
        // DA1/DA2/DA3 (`c`), DSR/CPR (`n`), window manipulation (`t`),
        // DECRQM / pointer / reports (`p`, `q`, `R`, `u`, `y`, `x`).
        b'c' | b'n' | b't' | b'p' | b'q' | b'R' | b'y' | b'x' => false,
        // Safe SGR styling, cursor motion, erase, scroll region, insert/delete lines/chars.
        b'm' | b'H' | b'f' | b'A' | b'B' | b'C' | b'D' | b'E' | b'F' | b'G' | b'd' | b'J'
        | b'K' | b'L' | b'M' | b'P' | b'@' | b'X' | b'S' | b'T' | b'r' | b's' | b'g' => true,
        // Private mode toggles (`?25h/l`, `?1049h/l`, `?7h/l`) — allow ONLY harmless visual modes.
        b'h' | b'l' => {
            if let Some(rest) = params.strip_prefix(b"?") {
                rest.split(|&c| c == b';').all(|num| {
                    matches!(
                        num,
                        b"1" | b"6" | b"7" | b"12" | b"25" | b"47" | b"1047" | b"1048" | b"1049"
                    )
                })
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Strictly allowlist ONLY benign non-side-effecting OSC codes (currently none of
/// 4/10/11/12/52/104/110/111/112/1337; only OSC 133 semantic shell markers are safe).
fn is_safe_osc(body: &[u8]) -> bool {
    let code = match body.iter().position(|&b| b == b';') {
        Some(pos) => &body[..pos],
        None => body,
    };
    // Explicitly strip OSC 52 (clipboard), OSC 4/10/11/12/104/110/111/112 (colors),
    // OSC 1337 (iTerm2 graphics), OSC 0/2 (title mutation in restricted replay).
    // Only OSC 133 prompt markers are inert and safe.
    code == b"133"
}

/// One-shot convenience wrapper around [`ReplaySanitizer`].
pub fn sanitize_replay_bytes(raw: &[u8]) -> Vec<u8> {
    let mut sanitizer = ReplaySanitizer::new();
    sanitizer.push(raw)
}

// ────────────────────────────────────────────────────────────────────────────
// Recording Model, MHRec Decoder & Asciicast / MHRec Exporters
// ────────────────────────────────────────────────────────────────────────────

/// Typed frame kind matching `agents/meshharbord/src/mhrec/format.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReplayFrameKind {
    Output = 1,
    Keyframe = 2,
    Resize = 3,
    CommandMarker = 4,
    CompactionGap = 5,
    KeyframeOmitted = 6,
}

impl ReplayFrameKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Output),
            2 => Some(Self::Keyframe),
            3 => Some(Self::Resize),
            4 => Some(Self::CommandMarker),
            5 => Some(Self::CompactionGap),
            6 => Some(Self::KeyframeOmitted),
            _ => None,
        }
    }
}

/// One decoded timeline event inside a loaded recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEvent {
    pub frame_seq: u64,
    pub ts_ms: u64,
    pub raw_offset_start: u64,
    pub raw_offset_end: u64,
    pub kind: ReplayFrameKind,
    pub payload: Vec<u8>,
}

/// Command Block chapter bookmark for `[` / `]` jump navigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayChapter {
    pub index: usize,
    pub ts_ms: u64,
    pub command_text: String,
    pub exit_code: Option<i32>,
    pub event_index: usize,
}

/// Loaded recording ready for interactive playback, plain text dump, or export.
#[derive(Debug, Clone)]
pub struct ReplayRecording {
    pub session_label: String,
    pub device: String,
    pub cols: u16,
    pub rows: u16,
    pub started_unix_ms: u64,
    pub events: Vec<ReplayEvent>,
    pub chapters: Vec<ReplayChapter>,
    /// Original byte-exact `MHRec` wire bytes when loaded from `.mhrec` (for exact re-export).
    pub raw_mhrec_bytes: Option<Vec<u8>>,
}

impl ReplayRecording {
    /// Total duration in milliseconds from first to last frame.
    pub fn duration_ms(&self) -> u64 {
        let first = self.events.first().map(|e| e.ts_ms).unwrap_or(0);
        let last = self.events.last().map(|e| e.ts_ms).unwrap_or(first);
        last.saturating_sub(first)
    }

    pub fn base_ts_ms(&self) -> u64 {
        self.events.first().map(|e| e.ts_ms).unwrap_or(0)
    }

    /// Parse a native CRC32C-verified framed `MHRec` byte stream.
    pub fn from_mhrec_bytes(
        session_label: impl Into<String>,
        device: impl Into<String>,
        data: &[u8],
    ) -> Result<Self> {
        let mut offset = 0usize;
        let mut events = Vec::new();
        let mut chapters = Vec::new();
        let mut cols = 120u16;
        let mut rows = 40u16;

        while offset < data.len() {
            let slice = &data[offset..];
            if slice.len() < MHREC_FRAME_OVERHEAD {
                break; // Trailing incomplete frame ignored cleanly (crash-safe truncation).
            }
            if slice[0..4] != MHREC_MAGIC {
                bail!("invalid MHRec magic header at byte offset {offset}");
            }
            let format_rev = u16::from_le_bytes(slice[4..6].try_into().unwrap());
            if format_rev != MHREC_FORMAT_REV {
                bail!("unsupported MHRec format revision {format_rev}");
            }
            let frame_seq = u64::from_le_bytes(slice[6..14].try_into().unwrap());
            let payload_len = u32::from_le_bytes(slice[14..18].try_into().unwrap()) as usize;
            if payload_len > MAX_COMPRESSED_FRAME_BYTES {
                bail!("MHRec compressed frame size {payload_len} exceeds 256 KiB cap");
            }
            let total_len = MHREC_FRAME_OVERHEAD + payload_len;
            if slice.len() < total_len {
                break;
            }
            let ts_start_ms = u64::from_le_bytes(slice[18..26].try_into().unwrap());
            let raw_offset_start = u64::from_le_bytes(slice[34..42].try_into().unwrap());
            let raw_offset_end = u64::from_le_bytes(slice[42..50].try_into().unwrap());
            let kind = ReplayFrameKind::from_u8(slice[50])
                .with_context(|| format!("unknown MHRec frame kind {}", slice[50]))?;

            let payload_end = MHREC_HEADER_LEN + payload_len;
            let expected_crc = u32::from_le_bytes(slice[payload_end..total_len].try_into().unwrap());
            let actual_crc = crc32c(&slice[..payload_end]);
            if actual_crc != expected_crc {
                bail!(
                    "MHRec CRC32C mismatch at frame {frame_seq}: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
                );
            }

            let compressed = &slice[MHREC_HEADER_LEN..payload_end];
            let decoder = zstd::stream::read::Decoder::new(compressed)
                .context("initializing zstd frame decoder")?;
            let mut limited = decoder.take((MAX_DECOMPRESSED_FRAME_BYTES + 1) as u64);
            let mut payload = Vec::new();
            limited
                .read_to_end(&mut payload)
                .context("decompressing MHRec frame")?;
            if payload.len() > MAX_DECOMPRESSED_FRAME_BYTES {
                bail!("MHRec decompressed frame exceeded 2 MiB safety cap");
            }

            let event_idx = events.len();
            if kind == ReplayFrameKind::Resize
                && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload)
            {
                if let Some(c) = v.get("cols").and_then(|x| x.as_u64()) {
                    cols = c.clamp(20, 512) as u16;
                }
                if let Some(r) = v.get("rows").and_then(|x| x.as_u64()) {
                    rows = r.clamp(5, 256) as u16;
                }
            }
            if kind == ReplayFrameKind::CommandMarker {
                let (cmd_text, exit_code) =
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload) {
                        let cmd = v
                            .get("command")
                            .or_else(|| v.get("command_text"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("(command)")
                            .to_string();
                        let exit = v
                            .get("exit_code")
                            .and_then(|x| x.as_i64())
                            .map(|x| x as i32);
                        (cmd, exit)
                    } else {
                        (String::from_utf8_lossy(&payload).trim().to_string(), None)
                    };
                chapters.push(ReplayChapter {
                    index: chapters.len(),
                    ts_ms: ts_start_ms,
                    command_text: cmd_text,
                    exit_code,
                    event_index: event_idx,
                });
            }

            events.push(ReplayEvent {
                frame_seq,
                ts_ms: ts_start_ms,
                raw_offset_start,
                raw_offset_end,
                kind,
                payload,
            });
            offset += total_len;
        }

        let started_unix_ms = events.first().map(|e| e.ts_ms).unwrap_or(0);
        Ok(Self {
            session_label: session_label.into(),
            device: device.into(),
            cols,
            rows,
            started_unix_ms,
            events,
            chapters,
            raw_mhrec_bytes: Some(data[..offset].to_vec()),
        })
    }

    /// Seal one `ReplayRecording` into CRC32C-verified framed `MHRec` wire bytes.
    pub fn encode_mhrec_bytes(&self) -> Result<Vec<u8>> {
        if let Some(raw) = &self.raw_mhrec_bytes {
            return Ok(raw.clone());
        }
        let mut out = Vec::new();
        for ev in &self.events {
            let compressed = zstd::bulk::compress(&ev.payload, 3)
                .context("compressing MHRec export frame")?;
            if compressed.len() > MAX_COMPRESSED_FRAME_BYTES {
                bail!("compressed frame exceeds 256 KiB MHRec limit");
            }
            let mut hdr = [0u8; MHREC_HEADER_LEN];
            hdr[0..4].copy_from_slice(&MHREC_MAGIC);
            hdr[4..6].copy_from_slice(&MHREC_FORMAT_REV.to_le_bytes());
            hdr[6..14].copy_from_slice(&ev.frame_seq.to_le_bytes());
            hdr[14..18].copy_from_slice(&(compressed.len() as u32).to_le_bytes());
            hdr[18..26].copy_from_slice(&ev.ts_ms.to_le_bytes());
            hdr[26..34].copy_from_slice(&ev.ts_ms.to_le_bytes());
            hdr[34..42].copy_from_slice(&ev.raw_offset_start.to_le_bytes());
            hdr[42..50].copy_from_slice(&ev.raw_offset_end.to_le_bytes());
            hdr[50] = ev.kind as u8;
            let mut frame = Vec::with_capacity(MHREC_FRAME_OVERHEAD + compressed.len());
            frame.extend_from_slice(&hdr);
            frame.extend_from_slice(&compressed);
            let checksum = crc32c(&frame);
            frame.extend_from_slice(&checksum.to_le_bytes());
            out.extend_from_slice(&frame);
        }
        Ok(out)
    }

    /// Parse an Asciicast (JSON lines) recording file.
    pub fn from_cast_str(
        session_label: impl Into<String>,
        device: impl Into<String>,
        text: &str,
    ) -> Result<Self> {
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let header_line = lines.next().context("empty .cast recording")?;
        let header: serde_json::Value =
            serde_json::from_str(header_line).context("parsing .cast header")?;
        let cols = header
            .get("width")
            .and_then(|v| v.as_u64())
            .unwrap_or(120)
            .clamp(20, 512) as u16;
        let rows = header
            .get("height")
            .and_then(|v| v.as_u64())
            .unwrap_or(40)
            .clamp(5, 256) as u16;
        let started_unix_ms = header
            .get("timestamp")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            .saturating_mul(1000);

        let mut events = Vec::new();
        let mut chapters = Vec::new();
        let mut raw_off = 0u64;
        for (seq, line) in lines.enumerate() {
            let Ok(arr) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let Some(rel_secs) = arr.get(0).and_then(|v| v.as_f64()) else {
                continue;
            };
            let kind_str = arr.get(1).and_then(|v| v.as_str()).unwrap_or("o");
            let data = arr.get(2).and_then(|v| v.as_str()).unwrap_or("");
            let ts_ms = started_unix_ms.saturating_add((rel_secs.max(0.0) * 1000.0) as u64);
            let bytes = data.as_bytes().to_vec();
            let end_off = raw_off.saturating_add(bytes.len() as u64);
            let kind = match kind_str {
                "m" => {
                    chapters.push(ReplayChapter {
                        index: chapters.len(),
                        ts_ms,
                        command_text: data.to_string(),
                        exit_code: None,
                        event_index: events.len(),
                    });
                    ReplayFrameKind::CommandMarker
                }
                _ => ReplayFrameKind::Output,
            };
            events.push(ReplayEvent {
                frame_seq: seq as u64 + 1,
                ts_ms,
                raw_offset_start: raw_off,
                raw_offset_end: end_off,
                kind,
                payload: bytes,
            });
            raw_off = end_off;
        }

        Ok(Self {
            session_label: session_label.into(),
            device: device.into(),
            cols,
            rows,
            started_unix_ms,
            events,
            chapters,
            raw_mhrec_bytes: None,
        })
    }

    /// Load a recording from disk (auto-detecting `MHRC` binary magic vs `.cast` JSON lines).
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading recording {}", path.display()))?;
        let label = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("session")
            .to_string();
        if bytes.starts_with(&MHREC_MAGIC) {
            Self::from_mhrec_bytes(label, "local", &bytes)
        } else {
            let text = String::from_utf8_lossy(&bytes);
            Self::from_cast_str(label, "local", &text)
        }
    }

    /// Render clean, ANSI-stripped plain text transcript (suitable for `--text` pipes).
    pub fn render_plain_text(&self) -> String {
        let mut sanitizer = ReplaySanitizer::new();
        let mut out = String::new();
        for ev in &self.events {
            match ev.kind {
                ReplayFrameKind::Output => {
                    let safe = sanitizer.push(&ev.payload);
                    let utf8 = String::from_utf8_lossy(&safe);
                    out.push_str(&strip_ansi(&utf8));
                }
                ReplayFrameKind::CompactionGap => {
                    out.push_str(&format!(
                        "\n[compaction gap: bytes {}..{}]\n",
                        ev.raw_offset_start, ev.raw_offset_end
                    ));
                }
                _ => {}
            }
        }
        out
    }
}

/// Outcome of exporting a recording to Asciicast (UTF-8 JSON lines).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastExportResult {
    pub content: String,
    pub event_count: usize,
    /// Exact count of non-UTF-8 raw bytes replaced with `U+FFFD` during UTF-8 conversion.
    pub replaced_non_utf8_bytes: usize,
}

/// Lossy-UTF-8 converter that counts the exact number of invalid raw bytes replaced.
pub fn lossy_utf8_with_replaced_byte_count(raw: &[u8]) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut replaced = 0usize;
    let mut cursor = raw;
    while !cursor.is_empty() {
        match std::str::from_utf8(cursor) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    out.push_str(std::str::from_utf8(&cursor[..valid_len]).unwrap());
                }
                let bad_len = err.error_len().unwrap_or(cursor.len() - valid_len);
                replaced += bad_len;
                out.push('\u{FFFD}');
                cursor = &cursor[valid_len + bad_len..];
            }
        }
    }
    (out, replaced)
}

/// Export a [`ReplayRecording`] into Asciicast JSON lines format (version 2),
/// honestly counting every non-UTF-8 byte replaced with `U+FFFD`.
pub fn export_to_cast(rec: &ReplayRecording) -> CastExportResult {
    let base = rec.base_ts_ms();
    let header = serde_json::json!({
        "version": 2,
        "width": rec.cols,
        "height": rec.rows,
        "timestamp": rec.started_unix_ms / 1000,
        "title": format!("{} ({})", rec.session_label, rec.device),
    });
    let mut content = String::new();
    content.push_str(&header.to_string());
    content.push('\n');

    let mut sanitizer = ReplaySanitizer::new();
    let mut event_count = 0usize;
    let mut replaced_non_utf8_bytes = 0usize;

    for ev in &rec.events {
        let rel_secs = ev.ts_ms.saturating_sub(base) as f64 / 1000.0;
        match ev.kind {
            ReplayFrameKind::Output => {
                let safe = sanitizer.push(&ev.payload);
                let (text, replaced) = lossy_utf8_with_replaced_byte_count(&safe);
                replaced_non_utf8_bytes += replaced;
                if !text.is_empty() {
                    let row = serde_json::json!([rel_secs, "o", text]);
                    content.push_str(&row.to_string());
                    content.push('\n');
                    event_count += 1;
                }
            }
            ReplayFrameKind::CommandMarker => {
                let (text, replaced) = lossy_utf8_with_replaced_byte_count(&ev.payload);
                replaced_non_utf8_bytes += replaced;
                let row = serde_json::json!([rel_secs, "m", text]);
                content.push_str(&row.to_string());
                content.push('\n');
                event_count += 1;
            }
            _ => {}
        }
    }

    CastExportResult {
        content,
        event_count,
        replaced_non_utf8_bytes,
    }
}

/// Export a [`ReplayRecording`] to disk as `.cast` or `.mhrec` based on extension.
pub fn export_recording_to_file(rec: &ReplayRecording, path: &Path) -> Result<String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "cast" => {
            let res = export_to_cast(rec);
            std::fs::write(path, res.content.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
            if res.replaced_non_utf8_bytes > 0 {
                Ok(format!(
                    "Exported {} events to {} (UTF-8 loss notice: {} non-UTF-8 byte(s) replaced with U+FFFD).",
                    res.event_count,
                    path.display(),
                    res.replaced_non_utf8_bytes
                ))
            } else {
                Ok(format!(
                    "Exported {} events to {} (0 non-UTF-8 bytes replaced).",
                    res.event_count,
                    path.display()
                ))
            }
        }
        "mhrec" => {
            let bytes = rec.encode_mhrec_bytes()?;
            std::fs::write(path, &bytes)
                .with_context(|| format!("writing {}", path.display()))?;
            Ok(format!(
                "Exported byte-exact MHRec ({} bytes, {} frames) to {}.",
                bytes.len(),
                rec.events.len(),
                path.display()
            ))
        }
        other => bail!(
            "unsupported export extension `.{other}` — use `.cast` or `.mhrec`"
        ),
    }
}

/// Parse `--at MM:SS`, `HH:MM:SS`, or plain seconds into relative milliseconds.
pub fn parse_timestamp_ms(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("timestamp cannot be empty");
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [secs] => {
            let s: f64 = secs
                .parse()
                .with_context(|| format!("invalid timestamp seconds {raw:?}"))?;
            if s < 0.0 || !s.is_finite() {
                bail!("timestamp must be non-negative");
            }
            Ok((s * 1000.0).round() as u64)
        }
        [mins, secs] => {
            let m: u64 = mins
                .parse()
                .with_context(|| format!("invalid timestamp minutes {raw:?}"))?;
            let s: f64 = secs
                .parse()
                .with_context(|| format!("invalid timestamp seconds {raw:?}"))?;
            if s < 0.0 || s >= 60.0 || !s.is_finite() {
                bail!("seconds component must be in 0..60 in {raw:?}");
            }
            Ok(m.saturating_mul(60_000) + (s * 1000.0).round() as u64)
        }
        [hrs, mins, secs] => {
            let h: u64 = hrs
                .parse()
                .with_context(|| format!("invalid timestamp hours {raw:?}"))?;
            let m: u64 = mins
                .parse()
                .with_context(|| format!("invalid timestamp minutes {raw:?}"))?;
            let s: f64 = secs
                .parse()
                .with_context(|| format!("invalid timestamp seconds {raw:?}"))?;
            if m >= 60 || s < 0.0 || s >= 60.0 || !s.is_finite() {
                bail!("invalid HH:MM:SS timestamp {raw:?}");
            }
            Ok(h.saturating_mul(3_600_000)
                + m.saturating_mul(60_000)
                + (s * 1000.0).round() as u64)
        }
        _ => bail!("invalid timestamp {raw:?}; expected SS, MM:SS, or HH:MM:SS"),
    }
}

pub fn format_mm_ss(ms: u64) -> String {
    let total_secs = ms / 1000;
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    format!("{mins:02}:{secs:02}")
}

// ────────────────────────────────────────────────────────────────────────────
// Interactive Teleport-Style Replay State Machine & Renderer
// ────────────────────────────────────────────────────────────────────────────

/// Interactive playback controller state for `mh ssh replay`.
#[derive(Debug, Clone)]
pub struct ReplayPlayerState {
    pub recording: ReplayRecording,
    pub position_ms: u64,
    pub playing: bool,
    pub speed_index: usize,
    pub search_mode: bool,
    pub search_query: String,
    pub status_message: Option<String>,
}

impl ReplayPlayerState {
    pub fn new(recording: ReplayRecording, start_at_ms: u64) -> Self {
        let dur = recording.duration_ms();
        Self {
            recording,
            position_ms: start_at_ms.min(dur),
            playing: false,
            speed_index: 1, // 1.0x
            search_mode: false,
            search_query: String::new(),
            status_message: None,
        }
    }

    pub fn speed(&self) -> f64 {
        PLAYBACK_SPEEDS[self.speed_index.min(PLAYBACK_SPEEDS.len() - 1)]
    }

    pub fn toggle_play(&mut self) {
        self.playing = !self.playing;
    }

    pub fn seek_delta_ms(&mut self, delta_ms: i64) {
        let dur = self.recording.duration_ms() as i64;
        let next = (self.position_ms as i64 + delta_ms).clamp(0, dur);
        self.position_ms = next as u64;
    }

    pub fn speed_up(&mut self) {
        if self.speed_index + 1 < PLAYBACK_SPEEDS.len() {
            self.speed_index += 1;
        }
    }

    pub fn speed_down(&mut self) {
        self.speed_index = self.speed_index.saturating_sub(1);
    }

    pub fn jump_next_chapter(&mut self) -> Option<&ReplayChapter> {
        let base = self.recording.base_ts_ms();
        let abs_pos = base.saturating_add(self.position_ms);
        let next = self
            .recording
            .chapters
            .iter()
            .find(|c| c.ts_ms > abs_pos)?;
        self.position_ms = next.ts_ms.saturating_sub(base);
        Some(next)
    }

    pub fn jump_prev_chapter(&mut self) -> Option<&ReplayChapter> {
        let base = self.recording.base_ts_ms();
        let abs_pos = base.saturating_add(self.position_ms);
        let prev = self
            .recording
            .chapters
            .iter()
            .rev()
            .find(|c| c.ts_ms < abs_pos)?;
        self.position_ms = prev.ts_ms.saturating_sub(base);
        Some(prev)
    }

    /// Full-text search jumping to the first event matching `query` after current position
    /// (wrapping around to start if needed).
    pub fn search_jump(&mut self, query: &str) -> bool {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return false;
        }
        let base = self.recording.base_ts_ms();
        let cur_abs = base.saturating_add(self.position_ms);

        let mut matches = Vec::new();
        for ev in &self.recording.events {
            if ev.kind == ReplayFrameKind::Output || ev.kind == ReplayFrameKind::CommandMarker {
                let safe = sanitize_replay_bytes(&ev.payload);
                let plain = strip_ansi(&String::from_utf8_lossy(&safe)).to_ascii_lowercase();
                if plain.contains(&q) {
                    matches.push(ev.ts_ms);
                }
            }
        }
        if matches.is_empty() {
            self.status_message = Some(format!("No matches for `{}`", query.trim()));
            return false;
        }
        let target = matches
            .iter()
            .copied()
            .find(|&ts| ts > cur_abs)
            .unwrap_or(matches[0]);
        self.position_ms = target.saturating_sub(base);
        self.status_message = Some(format!(
            "Jumped to `{}` at {}",
            query.trim(),
            format_mm_ss(self.position_ms)
        ));
        true
    }

    /// Advance playback clock when playing.
    pub fn tick(&mut self, elapsed: Duration) {
        if !self.playing {
            return;
        }
        let advance = (elapsed.as_secs_f64() * 1000.0 * self.speed()).round() as u64;
        let dur = self.recording.duration_ms();
        self.position_ms = self.position_ms.saturating_add(advance).min(dur);
        if self.position_ms >= dur {
            self.playing = false;
        }
    }

    /// Collect sanitized viewport lines rendered up to `self.position_ms`.
    pub fn viewport_lines(&self, max_lines: usize) -> Vec<String> {
        let base = self.recording.base_ts_ms();
        let cutoff = base.saturating_add(self.position_ms);
        let mut sanitizer = ReplaySanitizer::new();
        let mut combined = String::new();

        for ev in &self.recording.events {
            if ev.ts_ms > cutoff {
                break;
            }
            match ev.kind {
                ReplayFrameKind::Output => {
                    let safe = sanitizer.push(&ev.payload);
                    combined.push_str(&strip_ansi(&String::from_utf8_lossy(&safe)));
                }
                ReplayFrameKind::CompactionGap => {
                    combined.push_str("\n⋯ [compacted segment gap] ⋯\n");
                }
                _ => {}
            }
        }

        let all_lines: Vec<String> = combined
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect();
        if all_lines.len() <= max_lines {
            all_lines
        } else {
            all_lines[all_lines.len() - max_lines..].to_vec()
        }
    }

    /// Render one complete Replay Player frame guaranteed to fit within `cols × rows`.
    pub fn render_frame(
        &self,
        cols: u16,
        rows: u16,
        theme: &Theme,
        cjk_mode: CjkWidthMode,
    ) -> String {
        let w = usize::from(cols.max(40));
        let h = usize::from(rows.max(12));
        let dur = self.recording.duration_ms();
        let state_badge = if self.playing {
            theme.badge(StatusGlyph::Active, "Playing")
        } else {
            theme.badge(StatusGlyph::Idle, "Paused")
        };

        let header_left = format!(
            "Replay · {} ({})",
            self.recording.session_label, self.recording.device
        );
        let header_right = format!(
            "{} / {} · {:.1}x",
            format_mm_ss(self.position_ms),
            format_mm_ss(dur),
            self.speed()
        );
        let right_w = display_width(&header_right, cjk_mode);
        let left_clip = truncate_end(&header_left, w.saturating_sub(right_w + 14).max(12), cjk_mode);
        let mut lines = Vec::with_capacity(h);
        lines.push(format!(
            "{}  {}  {}",
            theme.primary(&left_clip),
            state_badge,
            theme.secondary(&header_right)
        ));
        lines.push(theme.divider(w));

        let viewport_rows = h.saturating_sub(6).max(3);
        let vp = self.viewport_lines(viewport_rows);
        for line in &vp {
            lines.push(truncate_end(line, w, cjk_mode));
        }
        for _ in vp.len()..viewport_rows {
            lines.push(String::new());
        }

        // Timeline scrubber with command-block chapter markers.
        let bar_w = w.saturating_sub(2).max(10);
        let progress = if dur == 0 {
            bar_w
        } else {
            ((self.position_ms as f64 / dur as f64) * bar_w as f64).round() as usize
        }
        .min(bar_w);
        let mut bar_chars: Vec<char> = (0..bar_w)
            .map(|i| if i <= progress { '━' } else { '─' })
            .collect();
        let base = self.recording.base_ts_ms();
        if dur > 0 {
            for ch in &self.recording.chapters {
                let rel = ch.ts_ms.saturating_sub(base);
                let pos = ((rel as f64 / dur as f64) * (bar_w.saturating_sub(1)) as f64).round()
                    as usize;
                if pos < bar_chars.len() {
                    bar_chars[pos] = '◆';
                }
            }
        }
        let bar_str: String = bar_chars.into_iter().collect();
        lines.push(theme.focus(&bar_str));

        // Active chapter / search prompt / status line.
        let status_line = if self.search_mode {
            format!("/{}", self.search_query)
        } else if let Some(msg) = &self.status_message {
            msg.clone()
        } else if let Some(ch) = self
            .recording
            .chapters
            .iter()
            .rev()
            .find(|c| c.ts_ms <= base.saturating_add(self.position_ms))
        {
            let exit_s = ch
                .exit_code
                .map(|c| format!(" · exit {c}"))
                .unwrap_or_default();
            format!(
                "Chapter {}/{}: {}{}",
                ch.index + 1,
                self.recording.chapters.len(),
                ch.command_text,
                exit_s
            )
        } else {
            format!("{} frame(s) · Restricted safe renderer", self.recording.events.len())
        };
        lines.push(theme.secondary(&pad_right(&status_line, w, cjk_mode)));

        lines.push(render_keybar(
            &[
                ("space", "Play/Pause"),
                ("←/→", "±5s"),
                ("[/]", "Chapter"),
                ("-/+", "Speed"),
                ("/", "Search"),
                ("e", "Export"),
                ("q", "Quit"),
            ],
            cols,
            theme,
            cjk_mode,
        ));

        lines.join("\n")
    }
}

/// Run the interactive Teleport-style Replay Player TUI on an interactive TTY.
pub fn run_interactive_replay(
    recording: ReplayRecording,
    start_at_ms: u64,
    theme: &Theme,
    cjk_mode: CjkWidthMode,
) -> Result<i32> {
    let mut guard = TuiTerminalGuard::enter().context("entering Replay TUI mode")?;
    let mut writer = TuiFrameWriter::new(std::io::stdout(), true);
    let mut state = ReplayPlayerState::new(recording, start_at_ms);
    let mut last_tick = Instant::now();

    loop {
        let now = Instant::now();
        state.tick(now.saturating_duration_since(last_tick));
        last_tick = now;

        let (cols, rows) = crossterm::terminal::size().unwrap_or((100, 30));
        let frame = state.render_frame(cols, rows, theme, cjk_mode);
        writer.paint_full_frame(&frame)?;

        if event::poll(Duration::from_millis(60))?
            && let Event::Key(key) = event::read()?
        {
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                break;
            }
            if state.search_mode {
                match key.code {
                    KeyCode::Esc => {
                        state.search_mode = false;
                        state.search_query.clear();
                    }
                    KeyCode::Enter => {
                        let q = state.search_query.clone();
                        state.search_mode = false;
                        state.search_jump(&q);
                    }
                    KeyCode::Backspace => {
                        state.search_query.pop();
                    }
                    KeyCode::Char(c) => {
                        state.search_query.push(c);
                    }
                    _ => {}
                }
                continue;
            }

            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Char(' ') => state.toggle_play(),
                KeyCode::Left => state.seek_delta_ms(-5_000),
                KeyCode::Right => state.seek_delta_ms(5_000),
                KeyCode::Char('[') => {
                    let _ = state.jump_prev_chapter();
                }
                KeyCode::Char(']') => {
                    let _ = state.jump_next_chapter();
                }
                KeyCode::Char('-') => state.speed_down(),
                KeyCode::Char('+') | KeyCode::Char('=') => state.speed_up(),
                KeyCode::Char('/') => {
                    state.search_mode = true;
                    state.search_query.clear();
                }
                KeyCode::Char('e') => {
                    let filename = format!("{}.cast", state.recording.session_label);
                    match export_recording_to_file(&state.recording, Path::new(&filename)) {
                        Ok(msg) => state.status_message = Some(msg),
                        Err(err) => state.status_message = Some(format!("Export failed: {err}")),
                    }
                }
                _ => {}
            }
        }
    }

    guard.restore_now();
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_replay_renderer_strips_all_side_effecting_sequences() {
        let hostile = concat!(
            "hello ",
            "\x1b]52;c;c2VjcmV0\x07",                // OSC 52 clipboard
            "\x1b[c\x1b[0c\x1b[>c\x1b[=0c",           // DA1/DA2/DA3
            "\x1b[5n\x1b[6n\x1b[?6n",                 // DSR / CPR
            "\x1b]10;?\x1b\\\x1b]11;?\x07",           // OSC 10/11 color queries
            "\x1b[14t\x1b[18t\x1b[21t",               // Window manipulation
            "\x07",                                   // Standalone BEL
            "\x1b_Ga=T,f=100;AAAA\x1b\\",             // Kitty graphics
            "\x1bPq#0;2;0;0;0#0!10~\x1b\\",           // Sixel graphics
            "\x1b]1337;File=inline=1:AAAA\x07",       // iTerm2 graphics
            "\x1b[32mworld\x1b[0m"                    // Safe SGR preserved!
        );
        let safe = sanitize_replay_bytes(hostile.as_bytes());
        let text = String::from_utf8(safe).unwrap();
        assert_eq!(text, "hello \x1b[32mworld\x1b[0m");
        assert!(!text.contains("\x1b]52"));
        assert!(!text.contains("\x1b]10"));
        assert!(!text.contains("\x1b]11"));
        assert!(!text.contains("\x1b[6n"));
        assert!(!text.contains("\x1b[c"));
        assert!(!text.contains("\x1b[18t"));
        assert!(!text.contains('\x07'));
        assert!(!text.contains("\x1b_G"));
        assert!(!text.contains("\x1bPq"));
    }

    #[test]
    fn cast_export_reports_exact_replaced_non_utf8_byte_count() {
        let rec = ReplayRecording {
            session_label: "gpu-run".into(),
            device: "gpu-box".into(),
            cols: 120,
            rows: 40,
            started_unix_ms: 1_700_000_000_000,
            events: vec![ReplayEvent {
                frame_seq: 1,
                ts_ms: 1_700_000_001_000,
                raw_offset_start: 0,
                raw_offset_end: 8,
                kind: ReplayFrameKind::Output,
                payload: vec![b'o', b'k', 0xFF, 0xFE, b'!', b'\n'],
            }],
            chapters: Vec::new(),
            raw_mhrec_bytes: None,
        };
        let exported = export_to_cast(&rec);
        assert_eq!(exported.event_count, 1);
        assert_eq!(exported.replaced_non_utf8_bytes, 2);
        assert!(exported.content.contains("\\ufffd") || exported.content.contains('\u{FFFD}'));
    }

    #[test]
    fn mhrec_roundtrip_and_chapter_search_controls() {
        let rec = ReplayRecording {
            session_label: "deploy".into(),
            device: "prod-1".into(),
            cols: 100,
            rows: 30,
            started_unix_ms: 10_000,
            events: vec![
                ReplayEvent {
                    frame_seq: 1,
                    ts_ms: 10_000,
                    raw_offset_start: 0,
                    raw_offset_end: 20,
                    kind: ReplayFrameKind::CommandMarker,
                    payload: br#"{"command":"cargo build","exit_code":0}"#.to_vec(),
                },
                ReplayEvent {
                    frame_seq: 2,
                    ts_ms: 12_000,
                    raw_offset_start: 20,
                    raw_offset_end: 36,
                    kind: ReplayFrameKind::Output,
                    payload: b"Compiling app...\n".to_vec(),
                },
                ReplayEvent {
                    frame_seq: 3,
                    ts_ms: 20_000,
                    raw_offset_start: 36,
                    raw_offset_end: 60,
                    kind: ReplayFrameKind::CommandMarker,
                    payload: br#"{"command":"pytest","exit_code":137}"#.to_vec(),
                },
                ReplayEvent {
                    frame_seq: 4,
                    ts_ms: 22_000,
                    raw_offset_start: 60,
                    raw_offset_end: 82,
                    kind: ReplayFrameKind::Output,
                    payload: b"Killed with exit 137\n".to_vec(),
                },
            ],
            chapters: Vec::new(),
            raw_mhrec_bytes: None,
        };
        let wire = rec.encode_mhrec_bytes().unwrap();
        let decoded = ReplayRecording::from_mhrec_bytes("deploy", "prod-1", &wire).unwrap();
        assert_eq!(decoded.events.len(), 4);
        assert_eq!(decoded.chapters.len(), 2);
        assert_eq!(decoded.chapters[1].exit_code, Some(137));

        let mut player = ReplayPlayerState::new(decoded, 0);
        assert_eq!(player.speed(), 1.0);
        player.speed_up();
        assert_eq!(player.speed(), 2.0);
        player.jump_next_chapter().unwrap();
        assert_eq!(player.position_ms, 10_000);
        assert!(player.search_jump("exit 137"));
        assert_eq!(player.position_ms, 12_000);

        let frame = player.render_frame(100, 24, &Theme::plain(), CjkWidthMode::Narrow);
        assert!(frame.contains("exit 137"));
        assert!(!frame.contains("OOM"));
        assert_eq!(parse_timestamp_ms("01:30").unwrap(), 90_000);
    }

    #[test]
    fn utf8_cjk_and_emoji_continuation_bytes_survive_chunk_boundaries_while_c1_stripped() {
        // Contains 0x80..=0x9F UTF-8 continuation bytes:
        // '🚀' = F0 9F 9A 80 (contains 0x9F, 0x9A, 0x80!)
        // '中' = E4 B8 AD, '终' = E7 BB 88, '端' = E7 AB AF, 'é' = C3 A9
        let payload = "中文终端 🚀 测试 é\n";
        let mut sanitizer = ReplaySanitizer::new();
        let mut reconstructed = Vec::new();
        // Feed 1 byte at a time to stress chunk-boundary UTF-8 continuation tracking!
        for &b in payload.as_bytes() {
            reconstructed.extend_from_slice(&sanitizer.push(&[b]));
        }
        assert_eq!(String::from_utf8(reconstructed).unwrap(), payload);
        assert_eq!(sanitizer.stripped_count(), 0);

        // Now ensure real 8-bit C1 controls (0x9B CSI DSR + 0x9D OSC 52 + 0x9C ST) ARE stripped
        // while immediately following UTF-8 emoji still survives intact!
        let mut mixed = Vec::new();
        mixed.extend_from_slice(b"before ");
        mixed.extend_from_slice(&[0x9b, b'6', b'n']); // 8-bit CSI 6n DSR
        mixed.extend_from_slice(&[0x9d]); // 8-bit OSC 52
        mixed.extend_from_slice(b"52;c;c2VjcmV0");
        mixed.extend_from_slice(&[0x9c]); // 8-bit ST
        mixed.extend_from_slice(" 🚀 after".as_bytes());

        let mut s2 = ReplaySanitizer::new();
        let cleaned = s2.push(&mixed);
        assert_eq!(String::from_utf8(cleaned).unwrap(), "before  🚀 after");
        assert!(s2.stripped_count() >= 2);
    }
}
