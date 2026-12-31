// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Typed wire codecs for all MeshHarbor Remote-Control WebRTC DataChannels:
//! - `"video-bytes"`: 13-byte frame header, FR-17 chunk prefix, `dc-fec` single &
//!   interleaved multi-parity XOR recovery, `FLAG_LOSSLESS_TILES` 64x64 RGBA tiles,
//!   and 12-byte `MHT1` telemetry trailer.
//! - `"input"` & `"input-reliable"`: max 4096 B UTF-8 JSON `InputMsg` with capability
//!   gating (`mouse_rel`, `sas`) and QoS-neutral `heartbeat`.
//! - `"control"`: reliable ordered JSON (`rc:*`), even-dimension `rc:resolution`
//!   (>= 160x90), `rc:annotate` validation, forbidden `rc:admin.takeover` guard.
//! - `"clipboard"`: v2/v2.1/v2.2 JSON + binary chunks, canonical LF normalization,
//!   1 MiB cap, strictly <= 14 KiB per wire JSON envelope (< 64 KiB SCTP limit).
//! - `"cursor"`: `cursor:shape`, `cursor:pos`, `cursor:hide`, `cursor:clip`.
//! - `"files"`: typed file-transfer control messages gated on `Permissions::FILES`.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

use crate::decode::VideoCodec;
use crate::error::{Result, ViewerError};

// ────────────────────────────────────────────────────────────────────────────
// Frozen DataChannel Labels & Wire Constants
// ────────────────────────────────────────────────────────────────────────────

pub const DC_CONTROL: &str = "control";
pub const DC_VIDEO_BYTES: &str = "video-bytes";
pub const DC_INPUT: &str = "input";
pub const DC_INPUT_RELIABLE: &str = "input-reliable";
pub const DC_CLIPBOARD: &str = "clipboard";
pub const DC_CURSOR: &str = "cursor";
pub const DC_FILES: &str = "files";
pub const DC_PRIVACY: &str = "privacy";

pub const MAX_INPUT_PAYLOAD_BYTES: usize = 4096;
pub const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
/// Strictly below `webrtc-rs`'s 64 KiB SCTP max message size (uniform across JSON and binary chunks).
pub const CLIPBOARD_CHUNK_BYTES: usize = 14 * 1024;
pub const CLIPBOARD_BINARY_CHUNK_BYTES: usize = CLIPBOARD_CHUNK_BYTES;
/// SCTP-safe binary chunk ceiling for `"files"` DataChannel writes (`16 KiB` < 64 KiB SCTP limit).
pub const FILES_DC_CHUNK_BYTES: usize = 16 * 1024;
/// Maximum JSON control payload size on the `"files"` channel (`64 KiB`).
pub const MAX_FILES_CONTROL_JSON_BYTES: usize = 64 * 1024;
/// Maximum concurrent incomplete inbound clipboard text reassemblies.
pub const MAX_INCOMPLETE_CLIPBOARD_REASSEMBLIES: usize = 16;
/// Expiry TTL for incomplete inbound clipboard text reassemblies (15 s).
pub const CLIPBOARD_REASSEMBLY_TTL: Duration = Duration::from_secs(15);

pub const VIDEO_FRAME_HEADER_BYTES: usize = 13;
pub const FLAG_KEYFRAME: u8 = 0x01;
pub const FLAG_LOSSLESS_TILES: u8 = 0x02;
pub const FLAG_TELEMETRY_TRAILER: u8 = 0x04;

pub const TELEMETRY_TRAILER_BYTES: usize = 12;
pub const TELEMETRY_TRAILER_MAGIC: u32 = 0x4D48_5431; // "MHT1"

pub const FR17_CHUNK_HEADER_BYTES: usize = 8;
pub const FEC_FLAG_BIT: u16 = 0x8000;
pub const FEC_MULTI_FLAG_BIT: u16 = 0x4000;
pub const FEC_MULTI_COUNT_MASK: u16 = 0x3FFF;
pub const FEC_BLOCK_LEN_BYTES: usize = 2;
pub const FEC_MULTI_META_BYTES: usize = 2;
pub const MAX_IN_FLIGHT_FR17_FRAMES: usize = 64;

pub const TILE_CODEC_RAW_RGBA: u8 = 0;
pub const TILE_CODEC_ZLIB_RGBA: u8 = 1;
pub const MAX_TILES_PER_BATCH: usize = 4096;
pub const MAX_TILE_EDGE: u16 = 512;

pub const MIN_RESOLUTION_WIDTH: u32 = 160;
pub const MIN_RESOLUTION_HEIGHT: u32 = 90;

pub const MAX_ANNOTATE_POINTS: usize = 64;
pub const MIN_ANNOTATE_TTL_MS: u32 = 500;
pub const MAX_ANNOTATE_TTL_MS: u32 = 8000;

/// Round requested resolution down to even dimensions (`& !1`), clamping to at least
/// `160x90` so hardware encoders (especially Media Foundation HEVC) never fail on
/// odd dimensions.
#[inline]
pub fn normalize_resolution_dims(width: u32, height: u32) -> (u32, u32) {
    let w = (width.max(MIN_RESOLUTION_WIDTH)) & !1;
    let h = (height.max(MIN_RESOLUTION_HEIGHT)) & !1;
    (w.max(MIN_RESOLUTION_WIDTH), h.max(MIN_RESOLUTION_HEIGHT))
}

// ────────────────────────────────────────────────────────────────────────────
// "video-bytes" Binary Framing + FR-17 / dc-fec + Lossless Tiles + MHT1
// ────────────────────────────────────────────────────────────────────────────

/// Optional 12-byte telemetry trailer appended when `flags & FLAG_TELEMETRY_TRAILER != 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetryTrailer {
    pub host_encode_us: u32,
    pub last_input_seq: u32,
}

/// Decoded single 64x64 lossless still-refinement RGBA tile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LosslessTile {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    /// Uncompressed opaque RGBA pixels (`w * h * 4` bytes).
    pub rgba: Vec<u8>,
}

/// Batch of 64x64 lossless RGBA still-refinement tiles (`FLAG_LOSSLESS_TILES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LosslessTileBatch {
    pub base_frame_seq: u32,
    pub tiles: Vec<LosslessTile>,
}

/// Parsed inner `"video-bytes"` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoBytesFrame {
    /// Wire frame sequence number (populated by FR-17 chunk reassembler or QUIC media framing).
    pub frame_seq: Option<u32>,
    pub flags: u8,
    pub timestamp_us: u64,
    pub payload: Vec<u8>,
    pub telemetry: Option<TelemetryTrailer>,
}

impl VideoBytesFrame {
    #[inline]
    pub fn is_keyframe(&self) -> bool {
        (self.flags & FLAG_KEYFRAME) != 0
    }

    #[inline]
    pub fn is_lossless_tiles(&self) -> bool {
        (self.flags & FLAG_LOSSLESS_TILES) != 0
    }

    /// Parse lossless tile batch payload if `FLAG_LOSSLESS_TILES` is set.
    pub fn parse_lossless_tiles(&self) -> Result<Option<LosslessTileBatch>> {
        if !self.is_lossless_tiles() {
            return Ok(None);
        }
        parse_lossless_tile_batch(&self.payload).map(Some)
    }
}

/// Parse the 13-byte `"video-bytes"` inner frame envelope and optional `MHT1` trailer.
pub fn parse_video_bytes_frame(raw: &[u8]) -> Result<VideoBytesFrame> {
    if raw.len() < VIDEO_FRAME_HEADER_BYTES {
        return Err(ViewerError::DataChannel(format!(
            "video-bytes frame truncated: {} < {VIDEO_FRAME_HEADER_BYTES}",
            raw.len()
        )));
    }
    let declared_size = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let flags = raw[4];
    let timestamp_us = u64::from_le_bytes(raw[5..13].try_into().unwrap());
    let body = &raw[VIDEO_FRAME_HEADER_BYTES..];
    if body.len() < declared_size {
        return Err(ViewerError::DataChannel(format!(
            "video-bytes payload shorter than declared size: {} < {declared_size}",
            body.len()
        )));
    }
    let slice = &body[..declared_size];

    let (payload_slice, telemetry) = if (flags & FLAG_TELEMETRY_TRAILER) != 0 {
        if slice.len() < TELEMETRY_TRAILER_BYTES {
            return Err(ViewerError::DataChannel(
                "video-bytes FLAG_TELEMETRY_TRAILER set but payload < 12 bytes".to_string(),
            ));
        }
        let split = slice.len() - TELEMETRY_TRAILER_BYTES;
        let tr = &slice[split..];
        let host_encode_us = u32::from_le_bytes(tr[0..4].try_into().unwrap());
        let last_input_seq = u32::from_le_bytes(tr[4..8].try_into().unwrap());
        let magic = u32::from_le_bytes(tr[8..12].try_into().unwrap());
        if magic != TELEMETRY_TRAILER_MAGIC {
            return Err(ViewerError::DataChannel(format!(
                "invalid MHT1 telemetry trailer magic: 0x{magic:08x}"
            )));
        }
        (
            &slice[..split],
            Some(TelemetryTrailer {
                host_encode_us,
                last_input_seq,
            }),
        )
    } else {
        (slice, None)
    };

    Ok(VideoBytesFrame {
        frame_seq: None,
        flags,
        timestamp_us,
        payload: payload_slice.to_vec(),
        telemetry,
    })
}

/// Encode a 13-byte `"video-bytes"` inner frame envelope (helper for tests & loopback).
pub fn encode_video_bytes_frame(
    flags: u8,
    timestamp_us: u64,
    payload: &[u8],
    telemetry: Option<TelemetryTrailer>,
) -> Vec<u8> {
    let mut wire_flags = flags;
    let total_size = if telemetry.is_some() {
        wire_flags |= FLAG_TELEMETRY_TRAILER;
        payload.len() + TELEMETRY_TRAILER_BYTES
    } else {
        wire_flags &= !FLAG_TELEMETRY_TRAILER;
        payload.len()
    };

    let mut out = Vec::with_capacity(VIDEO_FRAME_HEADER_BYTES + total_size);
    out.extend_from_slice(&(total_size as u32).to_le_bytes());
    out.push(wire_flags);
    out.extend_from_slice(&timestamp_us.to_le_bytes());
    out.extend_from_slice(payload);
    if let Some(tr) = telemetry {
        out.extend_from_slice(&tr.host_encode_us.to_le_bytes());
        out.extend_from_slice(&tr.last_input_seq.to_le_bytes());
        out.extend_from_slice(&TELEMETRY_TRAILER_MAGIC.to_le_bytes());
    }
    out
}

/// Parse a `FLAG_LOSSLESS_TILES` payload into uncompressed RGBA tiles (supporting both
/// `codec=0` raw RGBA and `codec=1` zlib-compressed RGBA with strict bounds).
pub fn parse_lossless_tile_batch(data: &[u8]) -> Result<LosslessTileBatch> {
    if data.len() < 6 {
        return Err(ViewerError::DataChannel(
            "lossless tile batch shorter than 6-byte header".to_string(),
        ));
    }
    let base_frame_seq = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let tile_count = u16::from_le_bytes(data[4..6].try_into().unwrap()) as usize;
    if tile_count > MAX_TILES_PER_BATCH {
        return Err(ViewerError::DataChannel(format!(
            "lossless tile batch exceeds max {MAX_TILES_PER_BATCH}: {tile_count}"
        )));
    }

    let mut off = 6usize;
    let mut tiles = Vec::with_capacity(tile_count);
    for _ in 0..tile_count {
        if off + 13 > data.len() {
            return Err(ViewerError::DataChannel(
                "truncated lossless tile record header".to_string(),
            ));
        }
        let x = u16::from_le_bytes(data[off..off + 2].try_into().unwrap());
        let y = u16::from_le_bytes(data[off + 2..off + 4].try_into().unwrap());
        let w = u16::from_le_bytes(data[off + 4..off + 6].try_into().unwrap());
        let h = u16::from_le_bytes(data[off + 6..off + 8].try_into().unwrap());
        let codec = data[off + 8];
        let payload_len = u32::from_le_bytes(data[off + 9..off + 13].try_into().unwrap()) as usize;
        off += 13;

        if w == 0 || h == 0 || w > MAX_TILE_EDGE || h > MAX_TILE_EDGE {
            return Err(ViewerError::DataChannel(format!(
                "invalid lossless tile dimensions {w}x{h}"
            )));
        }
        if off + payload_len > data.len() {
            return Err(ViewerError::DataChannel(
                "truncated lossless tile payload".to_string(),
            ));
        }
        let raw_slice = &data[off..off + payload_len];
        off += payload_len;

        let expected_rgba = (w as usize)
            .checked_mul(h as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| ViewerError::DataChannel("tile RGBA byte size overflow".to_string()))?;

        let rgba = match codec {
            TILE_CODEC_RAW_RGBA => {
                if raw_slice.len() != expected_rgba {
                    return Err(ViewerError::DataChannel(format!(
                        "raw lossless tile size mismatch: got {}, expected {expected_rgba}",
                        raw_slice.len()
                    )));
                }
                raw_slice.to_vec()
            }
            TILE_CODEC_ZLIB_RGBA => {
                let mut decoder = ZlibDecoder::new(raw_slice);
                let mut buf = Vec::with_capacity(expected_rgba);
                let mut limited = (&mut decoder).take((expected_rgba as u64) + 1);
                limited.read_to_end(&mut buf).map_err(|e| {
                    ViewerError::DataChannel(format!("zlib tile decompress failed: {e}"))
                })?;
                if buf.len() != expected_rgba {
                    return Err(ViewerError::DataChannel(format!(
                        "decompressed lossless tile size mismatch: got {}, expected {expected_rgba}",
                        buf.len()
                    )));
                }
                buf
            }
            other => {
                return Err(ViewerError::DataChannel(format!(
                    "unsupported lossless tile codec: {other}"
                )));
            }
        };

        tiles.push(LosslessTile { x, y, w, h, rgba });
    }

    Ok(LosslessTileBatch {
        base_frame_seq,
        tiles,
    })
}

/// State of a single FR-17 / `dc-fec` in-flight frame being reassembled.
struct Fr17FrameSlot {
    wire_count: u16,
    data_chunks: usize,
    is_fec: bool,
    is_multi_fec: bool,
    data_parts: Vec<Option<Vec<u8>>>,
    received_data: usize,
    single_parity: Option<Vec<u8>>,
    multi_group_count: Option<usize>,
    multi_parity: HashMap<usize, Vec<u8>>,
}

impl Fr17FrameSlot {
    fn new(wire_count: u16) -> Result<Self> {
        let is_fec = (wire_count & FEC_FLAG_BIT) != 0;
        let is_multi_fec = is_fec && (wire_count & FEC_MULTI_FLAG_BIT) != 0;
        let data_chunks = if is_multi_fec {
            (wire_count & FEC_MULTI_COUNT_MASK) as usize
        } else if is_fec {
            (wire_count & !FEC_FLAG_BIT) as usize
        } else {
            wire_count as usize
        };
        if data_chunks == 0 {
            return Err(ViewerError::DataChannel(
                "FR-17 chunk_count cannot be 0".to_string(),
            ));
        }
        Ok(Self {
            wire_count,
            data_chunks,
            is_fec,
            is_multi_fec,
            data_parts: vec![None; data_chunks],
            received_data: 0,
            single_parity: None,
            multi_group_count: None,
            multi_parity: HashMap::new(),
        })
    }

    fn insert(&mut self, idx: usize, body: &[u8]) -> Result<()> {
        if idx < self.data_chunks {
            if self.data_parts[idx].is_none() {
                self.data_parts[idx] = Some(body.to_vec());
                self.received_data += 1;
            }
            return Ok(());
        }
        if !self.is_fec {
            return Err(ViewerError::DataChannel(format!(
                "plain FR-17 chunk index {idx} out of range {}",
                self.data_chunks
            )));
        }
        if self.is_multi_fec {
            if body.len() < FEC_MULTI_META_BYTES {
                return Err(ViewerError::DataChannel(
                    "truncated multi-FEC parity header".to_string(),
                ));
            }
            let gc = body[0] as usize;
            let gi = body[1] as usize;
            if gc == 0 || gi >= gc || idx != self.data_chunks + gi {
                return Err(ViewerError::DataChannel(
                    "invalid multi-FEC group metadata".to_string(),
                ));
            }
            if let Some(prev) = self.multi_group_count
                && prev != gc
            {
                return Err(ViewerError::DataChannel(
                    "inconsistent multi-FEC group_count".to_string(),
                ));
            }
            self.multi_group_count = Some(gc);
            self.multi_parity
                .entry(gi)
                .or_insert_with(|| body[FEC_MULTI_META_BYTES..].to_vec());
        } else if idx == self.data_chunks {
            if self.single_parity.is_none() {
                self.single_parity = Some(body.to_vec());
            }
        } else {
            return Err(ViewerError::DataChannel(format!(
                "single-FEC chunk index {idx} out of range {}",
                self.data_chunks
            )));
        }
        Ok(())
    }

    fn try_assemble(&self) -> Result<Option<Vec<u8>>> {
        if !self.is_fec {
            if self.received_data < self.data_chunks {
                return Ok(None);
            }
            let mut out = Vec::new();
            for part in &self.data_parts {
                out.extend_from_slice(part.as_deref().unwrap_or_default());
            }
            return Ok(Some(out));
        }

        if !self.is_multi_fec {
            let missing = self.data_chunks - self.received_data;
            if missing == 0 {
                return self.unpack_fec_blocks(&[]);
            }
            if missing == 1
                && let Some(parity) = self.single_parity.as_deref()
            {
                let miss_idx = self.data_parts.iter().position(Option::is_none).unwrap();
                let mut rec = parity.to_vec();
                for block in self.data_parts.iter().flatten() {
                    if rec.len() < block.len() {
                        rec.resize(block.len(), 0);
                    }
                    for (r, &b) in rec.iter_mut().zip(block.iter()) {
                        *r ^= b;
                    }
                }
                return self.unpack_fec_blocks(&[(miss_idx, rec)]);
            }
            return Ok(None);
        }

        // Interleaved multi-parity FEC (`chunk i` belongs to group `i % gc`).
        if self.received_data == self.data_chunks {
            return self.unpack_fec_blocks(&[]);
        }
        let Some(gc) = self.multi_group_count else {
            return Ok(None);
        };
        let mut recovered: Vec<(usize, Vec<u8>)> = Vec::new();
        for g in 0..gc {
            let missing_in_group: Vec<usize> = (g..self.data_chunks)
                .step_by(gc)
                .filter(|&i| self.data_parts[i].is_none())
                .collect();
            match missing_in_group.len() {
                0 => {}
                1 => {
                    let Some(parity) = self.multi_parity.get(&g) else {
                        return Ok(None);
                    };
                    let miss_idx = missing_in_group[0];
                    let mut rec = parity.clone();
                    for i in (g..self.data_chunks).step_by(gc) {
                        if let Some(block) = self.data_parts[i].as_deref() {
                            if rec.len() < block.len() {
                                rec.resize(block.len(), 0);
                            }
                            for (r, &b) in rec.iter_mut().zip(block.iter()) {
                                *r ^= b;
                            }
                        }
                    }
                    recovered.push((miss_idx, rec));
                }
                _ => return Ok(None),
            }
        }
        self.unpack_fec_blocks(&recovered)
    }

    fn unpack_fec_blocks(&self, recovered: &[(usize, Vec<u8>)]) -> Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        for i in 0..self.data_chunks {
            let block: &[u8] = if let Some(b) = self.data_parts[i].as_deref() {
                b
            } else if let Some((_, b)) = recovered.iter().find(|(idx, _)| *idx == i) {
                b.as_slice()
            } else {
                return Ok(None);
            };
            if block.len() < FEC_BLOCK_LEN_BYTES {
                return Err(ViewerError::DataChannel(format!(
                    "FEC data block {i} truncated"
                )));
            }
            let actual_len = u16::from_le_bytes(block[0..2].try_into().unwrap()) as usize;
            if block.len() < FEC_BLOCK_LEN_BYTES + actual_len {
                return Err(ViewerError::DataChannel(format!(
                    "FEC data block {i} shorter than declared actual_len {actual_len}"
                )));
            }
            out.extend_from_slice(&block[2..2 + actual_len]);
        }
        Ok(Some(out))
    }
}

/// Bounded streaming FR-17 + `dc-fec` reassembler for `"video-bytes"` messages.
#[derive(Default)]
pub struct Fr17ChunkReassembler {
    slots: BTreeMap<u32, Fr17FrameSlot>,
    completed_watermark: Option<u32>,
}

impl Fr17ChunkReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push one raw `"video-bytes"` DataChannel binary message carrying an 8-byte
    /// FR-17 prefix. Returns `Ok(Some(VideoBytesFrame))` as soon as the frame is
    /// complete (either all data chunks arrived or XOR parity recovered the drop).
    pub fn push_chunk(&mut self, raw: &[u8]) -> Result<Option<VideoBytesFrame>> {
        if raw.len() < FR17_CHUNK_HEADER_BYTES {
            return Err(ViewerError::DataChannel(
                "FR-17 message shorter than 8-byte chunk prefix".to_string(),
            ));
        }
        let frame_seq = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let chunk_idx = u16::from_le_bytes(raw[4..6].try_into().unwrap()) as usize;
        let wire_count = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let body = &raw[FR17_CHUNK_HEADER_BYTES..];

        // Ignore late chunks for an already-completed frame_seq.
        if let Some(done) = self.completed_watermark
            && frame_seq == done
        {
            return Ok(None);
        }

        // Fast path for single unflagged chunk (`chunk_count == 1`).
        if wire_count == 1 && chunk_idx == 0 {
            self.completed_watermark = Some(frame_seq);
            let mut frame = parse_video_bytes_frame(body)?;
            frame.frame_seq = Some(frame_seq);
            return Ok(Some(frame));
        }

        if !self.slots.contains_key(&frame_seq) {
            while self.slots.len() >= MAX_IN_FLIGHT_FR17_FRAMES {
                if let Some((&oldest, _)) = self.slots.iter().next() {
                    self.slots.remove(&oldest);
                }
            }
            self.slots.insert(frame_seq, Fr17FrameSlot::new(wire_count)?);
        }

        let slot = self.slots.get_mut(&frame_seq).unwrap();
        if slot.wire_count != wire_count {
            return Err(ViewerError::DataChannel(format!(
                "FR-17 wire_count mismatch on frame_seq {frame_seq}"
            )));
        }
        slot.insert(chunk_idx, body)?;
        if let Some(assembled) = slot.try_assemble()? {
            self.slots.remove(&frame_seq);
            self.completed_watermark = Some(frame_seq);
            let mut frame = parse_video_bytes_frame(&assembled)?;
            frame.frame_seq = Some(frame_seq);
            return Ok(Some(frame));
        }
        Ok(None)
    }

    pub fn clear(&mut self) {
        self.slots.clear();
        self.completed_watermark = None;
    }
}

// ────────────────────────────────────────────────────────────────────────────
// "input" & "input-reliable" Wire Codec
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WheelMode {
    Pixel,
    Line,
    Page,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchPhase {
    Start,
    Move,
    End,
    Cancel,
}

/// Wire-compatible `InputMsg` matching `agents/meshharbord/src/input/mod.rs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum InputMsg {
    MouseMove {
        x: f32,
        y: f32,
        mon: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    MouseButton {
        btn: MouseButton,
        down: bool,
        x: f32,
        y: f32,
        mon: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    MousePress {
        btn: MouseButton,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    MouseRelease {
        btn: MouseButton,
    },
    MouseRel {
        dx: i32,
        dy: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    MouseWheel {
        dx: f32,
        dy: f32,
        mode: WheelMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    Key {
        code: u32,
        down: bool,
        mods: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    KeyText {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u32>,
    },
    Touch {
        id: u32,
        phase: TouchPhase,
        x: f32,
        y: f32,
        mon: u8,
    },
    Heartbeat {
        seq: u64,
        ts_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        held_keys: Option<Vec<u32>>,
    },
    Sas,
}

/// Host input capability flags negotiated via `AgentCaps.input`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostInputCaps {
    pub mouse_rel: bool,
    pub sas: bool,
}

impl HostInputCaps {
    /// Parse host input capability tokens (`"sas"`, `"mouse-rel"` / `"mouse_rel"`).
    pub fn from_wire_caps<S: AsRef<str>>(caps: &[S]) -> Self {
        let mut out = Self::default();
        for raw in caps {
            match raw.as_ref().trim().to_ascii_lowercase().as_str() {
                "sas" => out.sas = true,
                "mouse-rel" | "mouse_rel" => out.mouse_rel = true,
                _ => {}
            }
        }
        out
    }

    /// Parse optional host input capabilities from either a JSON array (`["sas","mouse-rel"]`)
    /// or a JSON object (`{"sas":true,"mouse_rel":true}` / `{"mouse-rel":true}`).
    pub fn from_json_value(val: &serde_json::Value) -> Option<Self> {
        if let Some(arr) = val.as_array() {
            let tokens: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            return Some(Self::from_wire_caps(&tokens));
        }
        if let Some(obj) = val.as_object() {
            let sas = obj.get("sas").and_then(|v| v.as_bool()).unwrap_or(false);
            let mouse_rel = obj
                .get("mouse_rel")
                .or_else(|| obj.get("mouse-rel"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            return Some(Self { mouse_rel, sas });
        }
        None
    }
}

impl InputMsg {
    /// Heartbeats keep the controlled host's 1500 ms input lease alive without
    /// counting as interactive user motion for video QoS / lossless still tiles.
    #[inline]
    pub fn is_heartbeat(&self) -> bool {
        matches!(self, Self::Heartbeat { .. })
    }

    /// True if this input event counts as interactive user activity for QoS.
    #[inline]
    pub fn wakes_video_qos(&self) -> bool {
        !self.is_heartbeat()
    }

    /// High-rate `MouseMove` / `MouseRel` may ride unreliable `"input"`, whereas
    /// state-changing events (keys, buttons, text, heartbeat, SAS) MUST go over
    /// ordered reliable `"input-reliable"`.
    #[inline]
    pub fn requires_reliable_channel(&self) -> bool {
        !matches!(self, Self::MouseMove { .. } | Self::MouseRel { .. })
    }
}

/// Validate capability gates and serialize `InputMsg` enforcing the 4096 B ceiling.
pub fn serialize_input_msg(msg: &InputMsg, caps: HostInputCaps) -> Result<String> {
    match msg {
        InputMsg::MouseRel { .. } if !caps.mouse_rel => {
            return Err(ViewerError::Input(
                "mouse_rel requires host mouse-rel capability".to_string(),
            ));
        }
        InputMsg::Sas if !caps.sas => {
            return Err(ViewerError::Input(
                "sas requires host sas capability".to_string(),
            ));
        }
        InputMsg::MouseMove { x, y, .. }
        | InputMsg::MouseButton { x, y, .. }
        | InputMsg::Touch { x, y, .. }
            if !x.is_finite() || !y.is_finite() =>
        {
            return Err(ViewerError::Input(
                "non-finite pointer coordinate".to_string(),
            ));
        }
        InputMsg::MouseWheel { dx, dy, .. } if !dx.is_finite() || !dy.is_finite() => {
            return Err(ViewerError::Input(
                "non-finite wheel delta".to_string(),
            ));
        }
        _ => {}
    }

    let encoded = serde_json::to_string(msg)?;
    if encoded.len() > MAX_INPUT_PAYLOAD_BYTES {
        return Err(ViewerError::Input(format!(
            "serialized InputMsg exceeds {MAX_INPUT_PAYLOAD_BYTES} B limit: {} B",
            encoded.len()
        )));
    }
    Ok(encoded)
}

// ────────────────────────────────────────────────────────────────────────────
// "control" Wire Codec
// ────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityPreset {
    Low,
    Auto,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityMode {
    Balanced,
    Sharper,
    Smoother,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionMode {
    Original,
    Fit,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnnotateCommand {
    pub kind: String,
    pub color: String,
    pub points: Vec<[f32; 2]>,
    pub ttl_ms: u32,
}

/// Controller -> Agent messages sent over the reliable `"control"` DataChannel.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlOutMsg {
    Keyframe,
    Quality(QualityPreset),
    Priority(PriorityMode),
    Resolution {
        mode: ResolutionMode,
        width: Option<u32>,
        height: Option<u32>,
    },
    Fps(u32),
    Clock {
        t0: serde_json::Value,
    },
    DecodeStat {
        fps: u32,
        struggling: bool,
        age_ms: Option<f64>,
        probe_rtt_ms: Option<f64>,
        loss_ratio: Option<f32>,
    },
    DisplayMatch {
        enable: bool,
        width: Option<u32>,
        height: Option<u32>,
    },
    ControlRequest,
    ControlGrant {
        session: String,
    },
    ControlDismiss,
    ControlMode {
        mode: String,
    },
    KeepBusySet {
        enable: bool,
    },
    KeepBusyGet,
    LayoutSet {
        hkl: String,
    },
    Annotate(AnnotateCommand),
    LogsFetch {
        lines: Option<u32>,
        id: Option<String>,
    },
    AppsList,
    AppsFocus {
        id: String,
    },
    AppsLaunch {
        id: String,
    },
    /// Request a wire codec / chroma switch on `"video-bytes"` or QUIC `VideoBytes`
    /// (`{"t":"rc:codec","codec":"h264"|"h265"|"vp9","chroma":"420"|"444"}`).
    CodecPref {
        codec: String,
        chroma: Option<String>,
    },
    /// Transactional multi-monitor switch (`{"t":"rc:monitor","monitor":<idx>}`).
    Monitor {
        monitor: u8,
    },
    /// Query host display list (`{"t":"rc:displays.list"}`).
    ListDisplays,
    /// Toggle host Opus audio capture/pump (`{"t":"rc:audio.set","enabled":bool}`).
    AudioSet {
        enabled: bool,
    },
}

/// Guard against forbidden control messages on the DataChannel (`rc:admin.takeover` is
/// server-WS-only and unconditionally dropped by the agent on DC).
pub fn validate_control_dc_json(raw: &str) -> Result<()> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    if val.get("t").and_then(|v| v.as_str()) == Some("rc:admin.takeover") {
        return Err(ViewerError::DataChannel(
            "rc:admin.takeover is forbidden on the control DataChannel".to_string(),
        ));
    }
    Ok(())
}

impl ControlOutMsg {
    /// Serialize into canonical `"rc:*"` JSON, normalizing `rc:resolution` and
    /// `rc:display-match` to even dimensions (>= 160x90) and validating `rc:annotate`.
    pub fn to_wire_json(&self) -> Result<String> {
        let val = match self {
            Self::Keyframe => serde_json::json!({ "t": "rc:keyframe" }),
            Self::Quality(q) => serde_json::json!({ "t": "rc:quality", "quality": q }),
            Self::Priority(m) => serde_json::json!({ "t": "rc:priority", "mode": m }),
            Self::Resolution {
                mode,
                width,
                height,
            } => {
                let mut obj = serde_json::Map::new();
                obj.insert("t".into(), serde_json::json!("rc:resolution"));
                obj.insert("mode".into(), serde_json::to_value(mode)?);
                if let (Some(w), Some(h)) = (*width, *height) {
                    let (ew, eh) = normalize_resolution_dims(w, h);
                    obj.insert("width".into(), serde_json::json!(ew));
                    obj.insert("height".into(), serde_json::json!(eh));
                }
                serde_json::Value::Object(obj)
            }
            Self::Fps(fps) => serde_json::json!({ "t": "rc:fps", "fps": (*fps).clamp(1, 240) }),
            Self::Clock { t0 } => serde_json::json!({ "t": "rc:clock", "t0": t0 }),
            Self::DecodeStat {
                fps,
                struggling,
                age_ms,
                probe_rtt_ms,
                loss_ratio,
            } => {
                let mut obj = serde_json::Map::new();
                obj.insert("t".into(), serde_json::json!("rc:decodestat"));
                obj.insert("fps".into(), serde_json::json!(fps));
                obj.insert("struggling".into(), serde_json::json!(struggling));
                if let Some(a) = age_ms {
                    obj.insert("age_ms".into(), serde_json::json!(a));
                }
                if let Some(r) = probe_rtt_ms {
                    obj.insert("probe_rtt_ms".into(), serde_json::json!(r));
                }
                if let Some(l) = loss_ratio {
                    obj.insert("loss_ratio".into(), serde_json::json!(l.clamp(0.0, 1.0)));
                }
                serde_json::Value::Object(obj)
            }
            Self::DisplayMatch {
                enable,
                width,
                height,
            } => {
                let mut obj = serde_json::Map::new();
                obj.insert("t".into(), serde_json::json!("rc:display-match"));
                obj.insert("enable".into(), serde_json::json!(enable));
                if let (Some(w), Some(h)) = (*width, *height) {
                    let (ew, eh) = normalize_resolution_dims(w, h);
                    obj.insert("width".into(), serde_json::json!(ew));
                    obj.insert("height".into(), serde_json::json!(eh));
                }
                serde_json::Value::Object(obj)
            }
            Self::ControlRequest => serde_json::json!({ "t": "rc:control.request" }),
            Self::ControlGrant { session } => {
                serde_json::json!({ "t": "rc:control.grant", "session": session })
            }
            Self::ControlDismiss => serde_json::json!({ "t": "rc:control.dismiss" }),
            Self::ControlMode { mode } => {
                serde_json::json!({ "t": "rc:control.mode", "mode": mode })
            }
            Self::KeepBusySet { enable } => {
                serde_json::json!({ "t": "rc:keep-busy.set", "enable": enable })
            }
            Self::KeepBusyGet => serde_json::json!({ "t": "rc:keep-busy.get" }),
            Self::LayoutSet { hkl } => {
                let clean = hkl.trim();
                if clean.is_empty() || clean.len() > 16 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(ViewerError::DataChannel(format!(
                        "invalid rc:layout.set hkl: {hkl:?}"
                    )));
                }
                serde_json::json!({ "t": "rc:layout.set", "hkl": clean })
            }
            Self::Annotate(cmd) => validate_annotate_value(cmd)?,
            Self::LogsFetch { lines, id } => {
                let mut obj = serde_json::Map::new();
                obj.insert("t".into(), serde_json::json!("rc:logs-fetch"));
                if let Some(n) = lines {
                    obj.insert("lines".into(), serde_json::json!((*n).clamp(1, 5000)));
                }
                if let Some(req_id) = id {
                    obj.insert("id".into(), serde_json::json!(req_id));
                }
                serde_json::Value::Object(obj)
            }
            Self::AppsList => serde_json::json!({ "t": "rc:apps.list" }),
            Self::AppsFocus { id } => serde_json::json!({ "t": "rc:apps.focus", "id": id }),
            Self::AppsLaunch { id } => serde_json::json!({ "t": "rc:apps.launch", "id": id }),
            Self::CodecPref { codec, chroma } => {
                let clean = codec.trim().to_ascii_lowercase();
                if !matches!(clean.as_str(), "h264" | "h265" | "hevc" | "vp9" | "av1") {
                    return Err(ViewerError::DataChannel(format!(
                        "invalid rc:codec value: {codec:?}"
                    )));
                }
                let mut obj = serde_json::Map::new();
                obj.insert("t".into(), serde_json::json!("rc:codec"));
                obj.insert("codec".into(), serde_json::json!(clean));
                if let Some(c) = chroma
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    obj.insert("chroma".into(), serde_json::json!(c));
                }
                serde_json::Value::Object(obj)
            }
            Self::Monitor { monitor } => serde_json::json!({
                "t": "rc:monitor",
                "monitor": monitor,
            }),
            Self::ListDisplays => serde_json::json!({ "t": "rc:displays.list" }),
            Self::AudioSet { enabled } => serde_json::json!({
                "t": "rc:audio.set",
                "enabled": enabled,
            }),
        };
        Ok(serde_json::to_string(&val)?)
    }
}

fn validate_annotate_value(cmd: &AnnotateCommand) -> Result<serde_json::Value> {
    let kind = cmd.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "laser" | "stroke" | "circle" | "clear") {
        return Err(ViewerError::DataChannel(format!(
            "invalid annotate kind {:?}",
            cmd.kind
        )));
    }
    let color = cmd.color.trim();
    let cb = color.as_bytes();
    if cb.len() != 7 || cb[0] != b'#' || !cb[1..].iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(ViewerError::DataChannel(format!(
            "invalid annotate color {:?}",
            cmd.color
        )));
    }
    for pt in &cmd.points {
        if !pt[0].is_finite() || !pt[1].is_finite() {
            return Err(ViewerError::DataChannel(
                "non-finite annotate coordinate".to_string(),
            ));
        }
    }
    let points: Vec<[f32; 2]> = if kind == "clear" {
        Vec::new()
    } else {
        if cmd.points.is_empty() {
            return Err(ViewerError::DataChannel(
                "annotate requires at least one point".to_string(),
            ));
        }
        cmd.points
            .iter()
            .take(MAX_ANNOTATE_POINTS)
            .map(|&[x, y]| [x.clamp(0.0, 1.0), y.clamp(0.0, 1.0)])
            .collect()
    };
    let ttl_ms = cmd.ttl_ms.clamp(MIN_ANNOTATE_TTL_MS, MAX_ANNOTATE_TTL_MS);
    Ok(serde_json::json!({
        "t": "rc:annotate",
        "kind": kind,
        "color": color,
        "points": points,
        "ttl_ms": ttl_ms,
    }))
}

/// Participant entry broadcast inside `rc:control.state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlParticipant {
    pub session: String,
    pub input: bool,
}

/// Remote host display descriptor returned by `rc:displays`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayDescriptor {
    pub index: u8,
    pub name: String,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub primary: bool,
}

/// Agent -> Controller messages arriving on the `"control"` DataChannel.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlInMsg {
    VideoInfo {
        codec: Option<VideoCodec>,
        encoder: String,
        hardware: bool,
        chroma: Option<String>,
        transport: Option<String>,
        native_w: u32,
        native_h: u32,
        viewers: u32,
        /// Monotonic stream generation incremented on monitor/codec switches.
        stream_gen: u64,
        /// Active captured monitor index, when reported by host.
        monitor: Option<u8>,
        /// Optional host input capabilities advertised by the host (`"input_caps"` / `"host_caps"`).
        host_input_caps: Option<HostInputCaps>,
    },
    MonitorState {
        ok: bool,
        monitor: u8,
        stream_gen: u64,
        error: Option<String>,
    },
    Displays {
        active: u8,
        displays: Vec<DisplayDescriptor>,
    },
    MediaUnavailable {
        code: String,
        detail: String,
        hint: String,
    },
    AudioUnavailable {
        detail: String,
    },
    MediaWaiting {
        for_what: String,
        waits_ms: u64,
        hint: String,
    },
    HostLocked {
        locked: bool,
        input: Option<String>,
    },
    ControlState {
        mode: String,
        holder: Option<String>,
        participants: Vec<ControlParticipant>,
        admin_takeover: bool,
    },
    Permissions {
        permissions: String,
    },
    DesktopNote {
        code: String,
        text: String,
    },
    ClockEcho {
        t0: serde_json::Value,
        agent_us: u64,
    },
    Other(serde_json::Value),
}

pub fn parse_control_in_msg(raw: &str) -> Result<ControlInMsg> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let tag = val.get("t").and_then(|v| v.as_str()).unwrap_or_default();
    let msg = match tag {
        "rc:video-info" => ControlInMsg::VideoInfo {
            codec: val
                .get("codec")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(VideoCodec::from_wire_name),
            encoder: val
                .get("encoder")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            hardware: val
                .get("hardware")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            chroma: val
                .get("chroma")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            transport: val
                .get("transport")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            native_w: val.get("native_w").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            native_h: val.get("native_h").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            viewers: val.get("viewers").and_then(|v| v.as_u64()).unwrap_or(1) as u32,
            stream_gen: val.get("stream_gen").and_then(|v| v.as_u64()).unwrap_or(0),
            monitor: val
                .get("monitor")
                .and_then(|v| v.as_u64())
                .and_then(|m| u8::try_from(m).ok()),
            host_input_caps: val
                .get("input_caps")
                .or_else(|| val.get("host_caps"))
                .and_then(HostInputCaps::from_json_value),
        },
        "rc:monitor.state" => ControlInMsg::MonitorState {
            ok: val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
            monitor: val
                .get("monitor")
                .and_then(|v| v.as_u64())
                .and_then(|m| u8::try_from(m).ok())
                .unwrap_or(0),
            stream_gen: val.get("stream_gen").and_then(|v| v.as_u64()).unwrap_or(0),
            error: val
                .get("error")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        },
        "rc:displays" => {
            let active = val
                .get("active")
                .and_then(|v| v.as_u64())
                .and_then(|m| u8::try_from(m).ok())
                .unwrap_or(0);
            let displays: Vec<DisplayDescriptor> = val
                .get("displays")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            ControlInMsg::Displays { active, displays }
        }
        "rc:media-unavailable" => ControlInMsg::MediaUnavailable {
            code: val
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            detail: val
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            hint: val
                .get("hint")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        },
        "rc:audio-unavailable" => ControlInMsg::AudioUnavailable {
            detail: val
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        },
        "rc:media-waiting" => ControlInMsg::MediaWaiting {
            for_what: val
                .get("for")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            waits_ms: val.get("waits_ms").and_then(|v| v.as_u64()).unwrap_or(0),
            hint: val
                .get("hint")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        },
        "rc:host_locked" => ControlInMsg::HostLocked {
            locked: val.get("locked").and_then(|v| v.as_bool()).unwrap_or(false),
            input: val
                .get("input")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        },
        "rc:control.state" => {
            let mode = val
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("free")
                .to_string();
            let holder = val
                .get("holder")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let participants = val
                .get("participants")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            Some(ControlParticipant {
                                session: p.get("session")?.as_str()?.to_string(),
                                input: p.get("input").and_then(|v| v.as_bool()).unwrap_or(false),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let admin_takeover = val
                .get("admin_takeover")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            ControlInMsg::ControlState {
                mode,
                holder,
                participants,
                admin_takeover,
            }
        }
        "rc:permissions" | "rc:session.permissions" => ControlInMsg::Permissions {
            permissions: val
                .get("permissions")
                .and_then(|v| v.as_str())
                .unwrap_or("VIEW")
                .to_string(),
        },
        "rc:desktop_note" => ControlInMsg::DesktopNote {
            code: val
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            text: val
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        },
        "rc:clock.echo" => ControlInMsg::ClockEcho {
            t0: val.get("t0").cloned().unwrap_or(serde_json::Value::Null),
            agent_us: val.get("agent_us").and_then(|v| v.as_u64()).unwrap_or(0),
        },
        _ => ControlInMsg::Other(val),
    };
    Ok(msg)
}

// ────────────────────────────────────────────────────────────────────────────
// "clipboard" v2/v2.1/v2.2 Wire Codec (<= 14 KiB SCTP-Safe Chunks, LF Wire)
// ────────────────────────────────────────────────────────────────────────────

/// Canonicalize line endings to LF (`\n`) for the clipboard wire protocol.
pub fn normalize_clipboard_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Outbound clipboard frame (either a UTF-8 JSON envelope or a <= 14 KiB binary chunk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardWireFrame {
    TextJson(String),
    Binary(Vec<u8>),
}

/// Validate that a single clipboard wire frame (UTF-8 JSON envelope or binary chunk)
/// obeys the uniform `<= CLIPBOARD_CHUNK_BYTES` (14 KiB) SCTP-safe frame limit.
pub fn validate_clipboard_wire_frame(frame: &ClipboardWireFrame) -> Result<()> {
    let len = match frame {
        ClipboardWireFrame::TextJson(s) => s.len(),
        ClipboardWireFrame::Binary(b) => b.len(),
    };
    if len > CLIPBOARD_CHUNK_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard wire frame ({len} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B limit"
        )));
    }
    Ok(())
}

/// Encode text into one `clipboard:write` envelope (if <= 14 KiB serialized JSON)
/// or a sequence of `clipboard:write-chunk` envelopes where EVERY serialized JSON
/// message is guaranteed `<= CLIPBOARD_CHUNK_BYTES` (14 KiB) and split strictly on
/// UTF-8 character boundaries.
pub fn encode_clipboard_write(text: &str, id: &str) -> Result<Vec<ClipboardWireFrame>> {
    let normalized = normalize_clipboard_lf(text);
    if normalized.len() > MAX_CLIPBOARD_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard text exceeds 1 MiB ceiling: {} B",
            normalized.len()
        )));
    }

    let single = serde_json::to_string(&serde_json::json!({
        "t": "clipboard:write",
        "text": normalized,
        "id": id,
    }))?;
    if single.len() <= CLIPBOARD_CHUNK_BYTES {
        return Ok(vec![ClipboardWireFrame::TextJson(single)]);
    }
    if normalized.is_empty() {
        return Err(ViewerError::Clipboard(format!(
            "clipboard:write envelope ({} B) for empty text exceeds uniform {CLIPBOARD_CHUNK_BYTES} B wire limit",
            single.len()
        )));
    }

    // Reserve generous envelope overhead (~128 B + id len) and respect JSON escaping
    // (worst-case escaping can expand bytes, so we shrink slice dynamically if needed).
    let mut frames = Vec::new();
    let mut start = 0usize;
    let mut seq = 0u32;
    let max_raw_budget = CLIPBOARD_CHUNK_BYTES.saturating_sub(256 + id.len());

    while start < normalized.len() {
        let mut end = (start + max_raw_budget).min(normalized.len());
        while end > start && !normalized.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            // Advance by one UTF-8 scalar if string starts with multi-byte char.
            end = normalized[start..]
                .char_indices()
                .nth(1)
                .map(|(i, _)| start + i)
                .unwrap_or(normalized.len());
        }

        // Verify JSON-escaped serialized size strictly stays <= CLIPBOARD_CHUNK_BYTES.
        loop {
            let chunk_str = &normalized[start..end];
            let last = end >= normalized.len();
            let msg = serde_json::to_string(&serde_json::json!({
                "t": "clipboard:write-chunk",
                "id": id,
                "seq": seq,
                "text": chunk_str,
                "last": last,
            }))?;
            if msg.len() <= CLIPBOARD_CHUNK_BYTES {
                frames.push(ClipboardWireFrame::TextJson(msg));
                start = end;
                seq += 1;
                break;
            }
            if chunk_str.chars().count() <= 1 {
                return Err(ViewerError::Clipboard(format!(
                    "clipboard:write-chunk envelope ({} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B wire limit",
                    msg.len()
                )));
            }
            // Shrink by half while preserving UTF-8 char boundary.
            let mid = start + (end - start) / 2;
            end = mid;
            while end > start && !normalized.is_char_boundary(end) {
                end -= 1;
            }
            if end == start {
                // Keep at least one scalar so the next iteration cleanly rejects if still too big.
                end = normalized[start..]
                    .char_indices()
                    .nth(1)
                    .map(|(i, _)| start + i)
                    .unwrap_or(normalized.len());
            }
        }
    }

    Ok(frames)
}

/// Encode a v2 PNG image clipboard write (`clipboard:img-begin` + <= 14 KiB binary
/// frames + `clipboard:img-end`), enforcing the uniform `<= CLIPBOARD_CHUNK_BYTES`
/// limit on BOTH JSON envelopes and binary chunks.
pub fn encode_clipboard_image(
    id: &str,
    width: u32,
    height: u32,
    png_bytes: &[u8],
) -> Result<Vec<ClipboardWireFrame>> {
    if png_bytes.len() > MAX_CLIPBOARD_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard PNG exceeds 1 MiB ceiling: {} B",
            png_bytes.len()
        )));
    }
    let begin_json = serde_json::to_string(&serde_json::json!({
        "t": "clipboard:img-begin",
        "id": id,
        "w": width,
        "h": height,
        "bytes": png_bytes.len(),
        "format": "png",
    }))?;
    if begin_json.len() > CLIPBOARD_CHUNK_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard:img-begin envelope ({} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B wire limit",
            begin_json.len()
        )));
    }
    let end_json = serde_json::to_string(&serde_json::json!({
        "t": "clipboard:img-end",
        "id": id,
    }))?;
    if end_json.len() > CLIPBOARD_CHUNK_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard:img-end envelope ({} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B wire limit",
            end_json.len()
        )));
    }

    let mut frames = Vec::with_capacity(2 + png_bytes.len().div_ceil(CLIPBOARD_CHUNK_BYTES));
    frames.push(ClipboardWireFrame::TextJson(begin_json));
    for chunk in png_bytes.chunks(CLIPBOARD_CHUNK_BYTES) {
        frames.push(ClipboardWireFrame::Binary(chunk.to_vec()));
    }
    frames.push(ClipboardWireFrame::TextJson(end_json));
    Ok(frames)
}

/// Encode `clipboard:subscribe` / `clipboard:unsubscribe` / `clipboard:read`,
/// enforcing the uniform `<= CLIPBOARD_CHUNK_BYTES` (14 KiB) wire frame limit.
pub fn encode_clipboard_subscribe(events: &[&str]) -> Result<String> {
    let json = serde_json::to_string(&serde_json::json!({
        "t": "clipboard:subscribe",
        "events": events,
    }))?;
    if json.len() > CLIPBOARD_CHUNK_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard:subscribe envelope ({} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B wire limit",
            json.len()
        )));
    }
    Ok(json)
}

pub fn encode_clipboard_unsubscribe() -> String {
    r#"{"t":"clipboard:unsubscribe"}"#.to_string()
}

pub fn encode_clipboard_read(req_id: u64, accept: &[&str]) -> Result<String> {
    let json = serde_json::to_string(&serde_json::json!({
        "t": "clipboard:read",
        "req_id": req_id,
        "accept": accept,
    }))?;
    if json.len() > CLIPBOARD_CHUNK_BYTES {
        return Err(ViewerError::Clipboard(format!(
            "clipboard:read envelope ({} B) exceeds uniform {CLIPBOARD_CHUNK_BYTES} B wire limit",
            json.len()
        )));
    }
    Ok(json)
}

/// Inbound parsed `"clipboard"` JSON events from the host agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardInMsg {
    Content {
        text: String,
        req_id: Option<u64>,
    },
    ContentChunk {
        req_id: u64,
        seq: u32,
        text: String,
        last: bool,
    },
    EventText {
        text: String,
    },
    EventChunk {
        event_id: String,
        seq: u32,
        text: String,
        last: bool,
    },
    WriteAck {
        id: String,
        bytes: usize,
    },
    ImgBegin {
        id: String,
        w: u32,
        h: u32,
        bytes: usize,
        req_id: Option<u64>,
    },
    ImgEnd {
        id: String,
    },
    Error {
        message: String,
        req_id: Option<u64>,
        id: Option<String>,
    },
}

pub fn parse_clipboard_in_msg(raw: &str) -> Result<ClipboardInMsg> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let tag = val
        .get("t")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ViewerError::Clipboard("clipboard frame missing 't'".to_string()))?;

    match tag {
        "clipboard:content" => Ok(ClipboardInMsg::Content {
            text: val
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            req_id: val.get("req_id").and_then(|v| v.as_u64()),
        }),
        "clipboard:content-chunk" => Ok(ClipboardInMsg::ContentChunk {
            req_id: val.get("req_id").and_then(|v| v.as_u64()).unwrap_or(0),
            seq: val.get("seq").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            text: val
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            last: val.get("last").and_then(|v| v.as_bool()).unwrap_or(false),
        }),
        "clipboard:event" => Ok(ClipboardInMsg::EventText {
            text: val
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        }),
        "clipboard:event-chunk" => Ok(ClipboardInMsg::EventChunk {
            event_id: val
                .get("event_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            seq: val.get("seq").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            text: val
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            last: val.get("last").and_then(|v| v.as_bool()).unwrap_or(false),
        }),
        "clipboard:write-ack" => Ok(ClipboardInMsg::WriteAck {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            bytes: val.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
        }),
        "clipboard:img-begin" => Ok(ClipboardInMsg::ImgBegin {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            w: val.get("w").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            h: val.get("h").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            bytes: val.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            req_id: val.get("req_id").and_then(|v| v.as_u64()),
        }),
        "clipboard:img-end" => Ok(ClipboardInMsg::ImgEnd {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        }),
        "clipboard:error" => Ok(ClipboardInMsg::Error {
            message: val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            req_id: val.get("req_id").and_then(|v| v.as_u64()),
            id: val.get("id").and_then(|v| v.as_str()).map(str::to_string),
        }),
        other => Err(ViewerError::Clipboard(format!(
            "unknown clipboard message tag: {other}"
        ))),
    }
}

struct PendingClipboardAssembly {
    next_seq: u32,
    buf: String,
    last_updated: Instant,
}

/// Bounded reassembler for chunked inbound `clipboard:content-chunk` and
/// `clipboard:event-chunk` messages enforcing [`MAX_CLIPBOARD_BYTES`],
/// [`MAX_INCOMPLETE_CLIPBOARD_REASSEMBLIES`] entry ceiling, and
/// [`CLIPBOARD_REASSEMBLY_TTL`] expiry.
#[derive(Default)]
pub struct ClipboardTextReassembler {
    pending: HashMap<String, PendingClipboardAssembly>,
}

impl ClipboardTextReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.pending
            .retain(|_, v| now.saturating_duration_since(v.last_updated) < CLIPBOARD_REASSEMBLY_TTL);
    }

    pub fn push_chunk(
        &mut self,
        key: &str,
        seq: u32,
        text: &str,
        last: bool,
    ) -> Result<Option<String>> {
        self.push_chunk_at(key, seq, text, last, Instant::now())
    }

    pub fn push_chunk_at(
        &mut self,
        key: &str,
        seq: u32,
        text: &str,
        last: bool,
        now: Instant,
    ) -> Result<Option<String>> {
        self.prune_expired(now);

        if !self.pending.contains_key(key) {
            while self.pending.len() >= MAX_INCOMPLETE_CLIPBOARD_REASSEMBLIES {
                let oldest_key = self
                    .pending
                    .iter()
                    .min_by(|(ka, va), (kb, vb)| {
                        va.last_updated.cmp(&vb.last_updated).then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, _)| k.clone());
                if let Some(evict) = oldest_key {
                    self.pending.remove(&evict);
                } else {
                    break;
                }
            }
            self.pending.insert(
                key.to_string(),
                PendingClipboardAssembly {
                    next_seq: 0,
                    buf: String::new(),
                    last_updated: now,
                },
            );
        }

        let expected_seq = {
            let entry = self.pending.get(key).unwrap();
            if seq != entry.next_seq {
                Some(entry.next_seq)
            } else {
                None
            }
        };
        if let Some(expected) = expected_seq {
            self.pending.remove(key);
            return Err(ViewerError::Clipboard(format!(
                "clipboard chunk sequence mismatch on {key}: expected {expected}, got {seq}"
            )));
        }
        let entry = self.pending.get_mut(key).unwrap();
        if entry.buf.len().saturating_add(text.len()) > MAX_CLIPBOARD_BYTES {
            self.pending.remove(key);
            return Err(ViewerError::Clipboard(
                "reassembled clipboard payload exceeds 1 MiB ceiling".to_string(),
            ));
        }
        entry.buf.push_str(text);
        entry.next_seq += 1;
        entry.last_updated = now;
        if last {
            let completed = self.pending.remove(key).unwrap();
            return Ok(Some(normalize_clipboard_lf(&completed.buf)));
        }
        Ok(None)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// "cursor" & "files" Wire Codecs
// ────────────────────────────────────────────────────────────────────────────

/// Decoded remote cursor shape and position updates from the `"cursor"` DataChannel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorMsg {
    Shape {
        id: u64,
        w: u32,
        h: u32,
        hx: i32,
        hy: i32,
        bgra: Vec<u8>,
        css: Option<String>,
    },
    Pos {
        id: u64,
        x: i32,
        y: i32,
    },
    Hide,
    Clip {
        confined: bool,
    },
}

pub fn parse_cursor_msg(raw: &str) -> Result<CursorMsg> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let tag = val
        .get("t")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ViewerError::DataChannel("cursor frame missing 't'".to_string()))?;
    match tag {
        "cursor:shape" => {
            let id = val.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let w = val.get("w").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let h = val.get("h").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let hx = val.get("hx").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let hy = val.get("hy").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let b64 = val
                .get("bgra")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let bgra = BASE64_STANDARD.decode(b64).map_err(|e| {
                ViewerError::DataChannel(format!("invalid cursor:shape bgra base64: {e}"))
            })?;
            let expected = (w as usize)
                .checked_mul(h as usize)
                .and_then(|px| px.checked_mul(4))
                .ok_or_else(|| ViewerError::DataChannel("cursor dimensions overflow".to_string()))?;
            if w > 512 || h > 512 || (!bgra.is_empty() && bgra.len() != expected) {
                return Err(ViewerError::DataChannel(format!(
                    "cursor:shape size mismatch: {} B for {w}x{h}",
                    bgra.len()
                )));
            }
            let css = val.get("css").and_then(|v| v.as_str()).map(str::to_string);
            Ok(CursorMsg::Shape {
                id,
                w,
                h,
                hx,
                hy,
                bgra,
                css,
            })
        }
        "cursor:pos" => Ok(CursorMsg::Pos {
            id: val.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
            x: val.get("x").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
            y: val.get("y").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
        }),
        "cursor:hide" => Ok(CursorMsg::Hide),
        "cursor:clip" => Ok(CursorMsg::Clip {
            confined: val
                .get("confined")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        }),
        other => Err(ViewerError::DataChannel(format!(
            "unknown cursor message tag: {other}"
        ))),
    }
}

/// Controller -> Agent messages sent over the `"privacy"` channel (gated on `Permissions::PRIVACY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyOutMsg {
    Set { id: String, on: bool },
    Status { id: String },
}

impl PrivacyOutMsg {
    pub fn to_wire_json(&self) -> Result<String> {
        let val = match self {
            Self::Set { id, on } => serde_json::json!({
                "t": "rc:privacy.set",
                "id": id,
                "on": on,
            }),
            Self::Status { id } => serde_json::json!({
                "t": "rc:privacy.status",
                "id": id,
            }),
        };
        Ok(serde_json::to_string(&val)?)
    }
}

/// Agent -> Controller privacy curtain state (`rc:privacy.state` matching `meshharbord/src/privacy.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyStateMsg {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub on: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub host_muted: bool,
}

pub fn parse_privacy_state_msg(raw: &str) -> Result<PrivacyStateMsg> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let tag = val.get("t").and_then(|v| v.as_str()).unwrap_or_default();
    if tag != "rc:privacy.state" {
        return Err(ViewerError::DataChannel(format!(
            "unexpected privacy message tag: {tag:?}"
        )));
    }
    Ok(PrivacyStateMsg {
        id: val.get("id").and_then(|v| v.as_str()).map(str::to_string),
        on: val.get("on").and_then(|v| v.as_bool()).unwrap_or(false),
        reason: val
            .get("reason")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        host_muted: val
            .get("host_muted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })
}

/// Outbound frame on the `"files"` WebRTC DataChannel or `QuicChannelId::Files` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesWireFrame {
    TextJson(String),
    Binary(Vec<u8>),
}

/// Validate that a JSON payload destined for `"files"` is valid UTF-8 JSON carrying a
/// `"files:*"` discriminator tag within [`MAX_FILES_CONTROL_JSON_BYTES`].
pub fn validate_files_control_json(raw: &str) -> Result<()> {
    if raw.len() > MAX_FILES_CONTROL_JSON_BYTES {
        return Err(ViewerError::DataChannel(format!(
            "files control JSON ({} B) exceeds {MAX_FILES_CONTROL_JSON_BYTES} B limit",
            raw.len()
        )));
    }
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let Some(tag) = val.get("t").and_then(|v| v.as_str()) else {
        return Err(ViewerError::DataChannel(
            "files control JSON missing string 't' discriminator".into(),
        ));
    };
    if !tag.starts_with("files:") {
        return Err(ViewerError::DataChannel(format!(
            "unexpected files control tag {tag:?}"
        )));
    }
    Ok(())
}

/// Typed control messages sent on the `"files"` channel (`Permissions::FILES`), matching
/// `agents/meshharbord/src/files.rs::FilesIncoming` and `agents/meshharbord/src/rc_quic_host.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum FilesControlMsg {
    #[serde(rename = "files:begin")]
    Begin {
        id: String,
        name: String,
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mime: Option<String>,
    },
    #[serde(rename = "files:end")]
    End {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
    },
    #[serde(rename = "files:cancel")]
    Cancel { id: String },
    #[serde(rename = "files:dir")]
    Dir { req_id: String, path: String },
    #[serde(rename = "files:get")]
    Get { id: String, path: String },
    #[serde(rename = "files:error")]
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        message: String,
    },
}

/// Typed host-to-viewer status events arriving on the `"files"` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilesInMsg {
    Accepted {
        id: String,
        path: String,
    },
    Progress {
        id: String,
        bytes: u64,
    },
    Complete {
        id: String,
        path: String,
        bytes: u64,
        sha256: Option<String>,
    },
    Error {
        id: Option<String>,
        message: String,
    },
    Other(serde_json::Value),
}

pub fn parse_files_in_msg(raw: &[u8]) -> Result<FilesInMsg> {
    if raw.len() > MAX_FILES_CONTROL_JSON_BYTES {
        return Err(ViewerError::DataChannel(format!(
            "inbound files control frame ({} B) exceeds {MAX_FILES_CONTROL_JSON_BYTES} B limit",
            raw.len()
        )));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| ViewerError::DataChannel(format!("inbound files message invalid UTF-8: {e}")))?;
    let val: serde_json::Value = serde_json::from_str(text)?;
    let tag = val.get("t").and_then(|v| v.as_str()).unwrap_or_default();
    let msg = match tag {
        "files:accepted" => FilesInMsg::Accepted {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            path: val
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        },
        "files:progress" => FilesInMsg::Progress {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            bytes: val.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
        },
        "files:complete" => FilesInMsg::Complete {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            path: val
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            bytes: val.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
            sha256: val
                .get("sha256")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        },
        "files:error" => FilesInMsg::Error {
            id: val
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            message: val
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("remote file transfer failed")
                .to_string(),
        },
        _ => FilesInMsg::Other(val),
    };
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    #[test]
    fn resolution_rounding_enforces_even_dimensions_and_minimum_160x90() {
        assert_eq!(normalize_resolution_dims(1921, 1081), (1920, 1080));
        assert_eq!(normalize_resolution_dims(1365, 767), (1364, 766));
        assert_eq!(normalize_resolution_dims(50, 40), (160, 90));
        assert_eq!(normalize_resolution_dims(161, 91), (160, 90));

        let msg = ControlOutMsg::Resolution {
            mode: ResolutionMode::Custom,
            width: Some(1281),
            height: Some(721),
        }
        .to_wire_json()
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&msg).unwrap();
        assert_eq!(val["t"], "rc:resolution");
        assert_eq!(val["width"], 1280);
        assert_eq!(val["height"], 720);
    }

    #[test]
    fn clipboard_chunking_keeps_every_wire_json_envelope_under_14kib_and_normalizes_lf() {
        // 45 KiB payload containing CRLF + multibyte UTF-8 characters.
        let mut big = String::new();
        for i in 0..1500 {
            big.push_str(&format!("line-{i:04}: 你好 MeshHarbor\r\n"));
        }
        let frames = encode_clipboard_write(&big, "cb-test-1").unwrap();
        assert!(frames.len() >= 3, "must split into multiple chunks");

        let mut reassembled = String::new();
        for (idx, frame) in frames.iter().enumerate() {
            let ClipboardWireFrame::TextJson(json) = frame else {
                panic!("expected TextJson");
            };
            assert!(
                json.len() <= CLIPBOARD_CHUNK_BYTES,
                "chunk {idx} exceeded 14 KiB SCTP safe cap: {} B",
                json.len()
            );
            let v: serde_json::Value = serde_json::from_str(json).unwrap();
            assert_eq!(v["t"], "clipboard:write-chunk");
            assert_eq!(v["seq"], idx as u64);
            assert_eq!(v["last"], idx + 1 == frames.len());
            reassembled.push_str(v["text"].as_str().unwrap());
        }
        assert!(!reassembled.contains('\r'));
        assert_eq!(reassembled, normalize_clipboard_lf(&big));
    }

    #[test]
    fn video_bytes_fr17_single_and_multi_parity_fec_recover_dropped_chunks_and_mht1_trailer() {
        let raw_payload = vec![0xABu8; 3200];
        let trailer = TelemetryTrailer {
            host_encode_us: 4321,
            last_input_seq: 99,
        };
        let inner = encode_video_bytes_frame(FLAG_KEYFRAME, 123_456_789, &raw_payload, Some(trailer));

        // Build 4 data chunks + 1 XOR parity chunk (single-parity dc-fec).
        let max_chunk = 900usize;
        let slices: Vec<&[u8]> = inner.chunks(max_chunk).collect();
        let data_chunks = slices.len();
        assert!(data_chunks >= 3);
        let wire_count = FEC_FLAG_BIT | (data_chunks as u16);
        let max_len = slices.iter().map(|s| s.len()).max().unwrap();
        let mut parity = vec![0u8; 2 + max_len];
        let mut chunks = Vec::new();
        for (idx, s) in slices.iter().enumerate() {
            let len_le = (s.len() as u16).to_le_bytes();
            let mut m = Vec::new();
            m.extend_from_slice(&42u32.to_le_bytes());
            m.extend_from_slice(&(idx as u16).to_le_bytes());
            m.extend_from_slice(&wire_count.to_le_bytes());
            m.extend_from_slice(&len_le);
            m.extend_from_slice(s);
            parity[0] ^= len_le[0];
            parity[1] ^= len_le[1];
            for (p, &b) in parity[2..2 + s.len()].iter_mut().zip(s.iter()) {
                *p ^= b;
            }
            chunks.push(m);
        }
        let mut pm = Vec::new();
        pm.extend_from_slice(&42u32.to_le_bytes());
        pm.extend_from_slice(&(data_chunks as u16).to_le_bytes());
        pm.extend_from_slice(&wire_count.to_le_bytes());
        pm.extend_from_slice(&parity);
        chunks.push(pm);

        // Drop data chunk 1 and deliver remaining chunks out of order.
        let mut reasm = Fr17ChunkReassembler::new();
        assert!(reasm.push_chunk(&chunks[2]).unwrap().is_none());
        assert!(reasm.push_chunk(&chunks[0]).unwrap().is_none());
        assert!(reasm.push_chunk(&chunks[chunks.len() - 1]).unwrap().is_none());
        let recovered = reasm.push_chunk(&chunks[3]).unwrap().expect("FEC recovered");
        assert!(recovered.is_keyframe());
        assert_eq!(recovered.timestamp_us, 123_456_789);
        assert_eq!(recovered.payload, raw_payload);
        assert_eq!(recovered.telemetry, Some(trailer));
    }

    #[test]
    fn lossless_tile_batch_parses_raw_and_zlib_tiles() {
        let mut raw_rgba = vec![0u8; 4 * 4 * 4];
        for px in raw_rgba.chunks_exact_mut(4) {
            px.copy_from_slice(&[10, 20, 30, 255]);
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&raw_rgba).unwrap();
        let compressed = encoder.finish().unwrap();

        let mut batch = Vec::new();
        batch.extend_from_slice(&7u32.to_le_bytes());
        batch.extend_from_slice(&1u16.to_le_bytes());
        batch.extend_from_slice(&64u16.to_le_bytes()); // x
        batch.extend_from_slice(&128u16.to_le_bytes()); // y
        batch.extend_from_slice(&4u16.to_le_bytes()); // w
        batch.extend_from_slice(&4u16.to_le_bytes()); // h
        batch.push(TILE_CODEC_ZLIB_RGBA);
        batch.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        batch.extend_from_slice(&compressed);

        let frame_bytes = encode_video_bytes_frame(FLAG_LOSSLESS_TILES, 999, &batch, None);
        let frame = parse_video_bytes_frame(&frame_bytes).unwrap();
        let parsed = frame.parse_lossless_tiles().unwrap().unwrap();
        assert_eq!(parsed.base_frame_seq, 7);
        assert_eq!(parsed.tiles.len(), 1);
        assert_eq!(parsed.tiles[0].x, 64);
        assert_eq!(parsed.tiles[0].y, 128);
        assert_eq!(parsed.tiles[0].rgba, raw_rgba);
    }

    #[test]
    fn input_msg_enforces_4096_cap_capability_gates_and_heartbeat_qos_flag() {
        let hb = InputMsg::Heartbeat {
            seq: 1,
            ts_ms: 1000,
            held_keys: Some(vec![224]),
        };
        assert!(hb.is_heartbeat());
        assert!(!hb.wakes_video_qos());
        assert!(hb.requires_reliable_channel());

        let caps_none = HostInputCaps::default();
        assert!(serialize_input_msg(&InputMsg::MouseRel { dx: 5, dy: -3, seq: None }, caps_none).is_err());
        assert!(serialize_input_msg(&InputMsg::Sas, caps_none).is_err());

        let caps_all = HostInputCaps {
            mouse_rel: true,
            sas: true,
        };
        assert!(serialize_input_msg(&InputMsg::MouseRel { dx: 5, dy: -3, seq: None }, caps_all).is_ok());
        assert!(serialize_input_msg(&InputMsg::Sas, caps_all).is_ok());

        let huge = InputMsg::KeyText {
            text: "a".repeat(5000),
            seq: None,
        };
        assert!(serialize_input_msg(&huge, caps_all).is_err());
    }

    #[test]
    fn control_dc_forbids_admin_takeover() {
        assert!(validate_control_dc_json(r#"{"t":"rc:admin.takeover"}"#).is_err());
        assert!(validate_control_dc_json(r#"{"t":"rc:keyframe"}"#).is_ok());
    }

    #[test]
    fn video_bytes_interleaved_multi_parity_fec_recovers_consecutive_burst_loss() {
        let raw_payload: Vec<u8> = (0..4000u32).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect();
        let inner = encode_video_bytes_frame(FLAG_KEYFRAME, 555_000, &raw_payload, None);

        // Split into 6 data chunks interleaved across G=2 parity groups (even idx -> g0, odd idx -> g1).
        let slices: Vec<&[u8]> = inner.chunks(700).collect();
        let data_chunks = slices.len();
        assert_eq!(data_chunks, 6);
        let groups = 2usize;
        let wire_count = FEC_FLAG_BIT | FEC_MULTI_FLAG_BIT | (data_chunks as u16);
        let max_len = slices.iter().map(|s| s.len()).max().unwrap();
        let mut parities = vec![vec![0u8; 2 + max_len]; groups];
        let mut chunks = Vec::new();
        for (idx, s) in slices.iter().enumerate() {
            let len_le = (s.len() as u16).to_le_bytes();
            let mut m = Vec::new();
            m.extend_from_slice(&88u32.to_le_bytes());
            m.extend_from_slice(&(idx as u16).to_le_bytes());
            m.extend_from_slice(&wire_count.to_le_bytes());
            m.extend_from_slice(&len_le);
            m.extend_from_slice(s);
            let pb = &mut parities[idx % groups];
            pb[0] ^= len_le[0];
            pb[1] ^= len_le[1];
            for (p, &b) in pb[2..2 + s.len()].iter_mut().zip(s.iter()) {
                *p ^= b;
            }
            chunks.push(m);
        }
        for (g, pb) in parities.into_iter().enumerate() {
            let mut pm = Vec::new();
            pm.extend_from_slice(&88u32.to_le_bytes());
            pm.extend_from_slice(&((data_chunks + g) as u16).to_le_bytes());
            pm.extend_from_slice(&wire_count.to_le_bytes());
            pm.push(groups as u8);
            pm.push(g as u8);
            pm.extend_from_slice(&pb);
            chunks.push(pm);
        }

        // Drop a 2-packet consecutive burst (chunk 2 in group 0 AND chunk 3 in group 1)!
        let mut reasm = Fr17ChunkReassembler::new();
        let mut assembled = None;
        for (idx, ch) in chunks.iter().enumerate() {
            if idx == 2 || idx == 3 {
                continue;
            }
            if let Some(f) = reasm.push_chunk(ch).unwrap() {
                assembled = Some(f);
            }
        }
        let recovered = assembled.expect("interleaved multi-parity FEC must recover 2-packet burst");
        assert_eq!(recovered.payload, raw_payload);
        assert_eq!(recovered.timestamp_us, 555_000);
        assert_eq!(recovered.frame_seq, Some(88));
    }

    #[test]
    fn clipboard_enforces_uniform_14kib_limit_on_binary_and_rejects_oversized_envelopes() {
        assert_eq!(CLIPBOARD_BINARY_CHUNK_BYTES, CLIPBOARD_CHUNK_BYTES);

        // 40 KiB PNG must chunk strictly into <= 14 KiB binary frames.
        let png = vec![0x5Au8; 40 * 1024];
        let img_frames = encode_clipboard_image("img-1", 64, 64, &png).unwrap();
        assert!(img_frames.len() >= 5);
        for f in &img_frames {
            match f {
                ClipboardWireFrame::TextJson(s) => assert!(s.len() <= CLIPBOARD_CHUNK_BYTES),
                ClipboardWireFrame::Binary(b) => assert!(b.len() <= CLIPBOARD_CHUNK_BYTES),
            }
        }

        // Oversized `id` that cannot fit even a single character in <= 14 KiB must fail loudly!
        let huge_id = "x".repeat(CLIPBOARD_CHUNK_BYTES);
        assert!(encode_clipboard_write("a", &huge_id).is_err());
        // Oversized empty-text envelope MUST also fail explicitly (never return Ok(vec![])!).
        assert!(encode_clipboard_write("", &huge_id).is_err());
        assert!(encode_clipboard_image(&huge_id, 1, 1, &[1, 2, 3]).is_err());

        // Subscribe / read / centralized raw frame validation also enforce <= 14 KiB!
        assert!(encode_clipboard_subscribe(&[huge_id.as_str()]).is_err());
        assert!(encode_clipboard_read(1, &[huge_id.as_str()]).is_err());
        assert!(
            validate_clipboard_wire_frame(&ClipboardWireFrame::TextJson(
                "a".repeat(CLIPBOARD_CHUNK_BYTES + 1)
            ))
            .is_err()
        );
        assert!(
            validate_clipboard_wire_frame(&ClipboardWireFrame::Binary(vec![
                0u8;
                CLIPBOARD_CHUNK_BYTES + 1
            ]))
            .is_err()
        );
        assert!(
            validate_clipboard_wire_frame(&ClipboardWireFrame::Binary(vec![
                0u8;
                CLIPBOARD_CHUNK_BYTES
            ]))
            .is_ok()
        );
    }

    #[test]
    fn video_info_does_not_default_missing_or_non_string_codec_to_h264() {
        let missing = parse_control_in_msg(r#"{"t":"rc:video-info","encoder":"x"}"#).unwrap();
        assert!(matches!(missing, ControlInMsg::VideoInfo { codec: None, .. }));

        let numeric = parse_control_in_msg(r#"{"t":"rc:video-info","codec":264}"#).unwrap();
        assert!(matches!(numeric, ControlInMsg::VideoInfo { codec: None, .. }));

        let unknown = parse_control_in_msg(r#"{"t":"rc:video-info","codec":"theora"}"#).unwrap();
        assert!(matches!(unknown, ControlInMsg::VideoInfo { codec: None, .. }));

        let valid = parse_control_in_msg(r#"{"t":"rc:video-info","codec":"h264"}"#).unwrap();
        assert!(matches!(
            valid,
            ControlInMsg::VideoInfo {
                codec: Some(VideoCodec::H264),
                ..
            }
        ));
    }

    #[test]
    fn clipboard_reassembler_enforces_entry_cap_and_15s_ttl_expiry() {
        let mut r = ClipboardTextReassembler::new();
        let t0 = Instant::now();
        for i in 0..(MAX_INCOMPLETE_CLIPBOARD_REASSEMBLIES + 5) {
            let ts = t0 + Duration::from_millis(i as u64 * 10);
            assert!(
                r.push_chunk_at(&format!("ev:{i}"), 0, "part0-", false, ts)
                    .unwrap()
                    .is_none()
            );
            assert!(r.pending_len() <= MAX_INCOMPLETE_CLIPBOARD_REASSEMBLIES);
        }
        assert_eq!(r.pending_len(), MAX_INCOMPLETE_CLIPBOARD_REASSEMBLIES);

        // After 15s TTL, stale incomplete entries are pruned automatically.
        let t_expired = t0 + CLIPBOARD_REASSEMBLY_TTL + Duration::from_secs(1);
        assert!(
            r.push_chunk_at("ev:fresh", 0, "hello", false, t_expired)
                .unwrap()
                .is_none()
        );
        assert_eq!(r.pending_len(), 1);
        let done = r
            .push_chunk_at("ev:fresh", 1, " world", true, t_expired + Duration::from_millis(5))
            .unwrap();
        assert_eq!(done.as_deref(), Some("hello world"));
        assert_eq!(r.pending_len(), 0);
    }

    #[test]
    fn privacy_monitor_codec_pref_and_stream_gen_roundtrip_cleanly() {
        let priv_set = PrivacyOutMsg::Set {
            id: "req-1".into(),
            on: true,
        }
        .to_wire_json()
        .unwrap();
        let pv: serde_json::Value = serde_json::from_str(&priv_set).unwrap();
        assert_eq!(pv["t"], "rc:privacy.set");
        assert_eq!(pv["id"], "req-1");
        assert_eq!(pv["on"], true);

        let st = parse_privacy_state_msg(
            r#"{"t":"rc:privacy.state","id":"req-1","on":true,"host_muted":true}"#,
        )
        .unwrap();
        assert!(st.on);
        assert!(st.host_muted);
        assert_eq!(st.reason, None);

        let codec_msg = ControlOutMsg::CodecPref {
            codec: "vp9".into(),
            chroma: Some("444".into()),
        }
        .to_wire_json()
        .unwrap();
        let cv: serde_json::Value = serde_json::from_str(&codec_msg).unwrap();
        assert_eq!(cv["t"], "rc:codec");
        assert_eq!(cv["codec"], "vp9");
        assert_eq!(cv["chroma"], "444");

        let vi = parse_control_in_msg(
            r#"{"t":"rc:video-info","codec":"h265","encoder":"nvenc","hardware":true,"native_w":2560,"native_h":1440,"stream_gen":3,"monitor":1}"#,
        )
        .unwrap();
        assert!(matches!(
            vi,
            ControlInMsg::VideoInfo {
                codec: Some(VideoCodec::H265),
                stream_gen: 3,
                monitor: Some(1),
                ..
            }
        ));

        let ms = parse_control_in_msg(
            r#"{"t":"rc:monitor.state","ok":true,"monitor":1,"stream_gen":3}"#,
        )
        .unwrap();
        assert!(matches!(
            ms,
            ControlInMsg::MonitorState {
                ok: true,
                monitor: 1,
                stream_gen: 3,
                error: None
            }
        ));
    }
}
