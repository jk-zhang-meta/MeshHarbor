// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! 64×64 lossless still-tile progressive refinement (`FLAG_LOSSLESS_TILES = 0x02`).
//!
//! Lossy YUV/temporal codecs (VP9/HEVC/H.264) blur fine sub-pixel text and CAD
//! line art during motion. Once a captured frame stays still for at least
//! [`STILL_THRESHOLD`] (200 ms) AND the QoS coordinator grants opportunistic
//! headroom, [`TileRefiner`] hashes 64×64 BGRA tiles, picks unsettled tiles
//! within a strict per-tick byte budget ([`DEFAULT_MAX_BYTES_PER_TICK`] =
//! 128 KiB), converts BGRA → opaque RGBA, and compresses each tile with zlib
//! (`codec = 1`, falling back to `codec = 0` raw RGBA when compressed output
//! does not shrink).
//!
//! Any new capture motion or input event invalidates pending still refinement
//! immediately so interactive frames never wait on background tiles.
//!
//! ## Wire payload format (`FLAG_LOSSLESS_TILES`)
//! ```text
//! [base_frame_seq: u32 LE]
//! [tile_count: u16 LE]
//! repeated `tile_count` times:
//!   [x: u16 LE][y: u16 LE][w: u16 LE][h: u16 LE]
//!   [codec: u8]             // 0 = raw RGBA, 1 = zlib/deflate RGBA
//!   [payload_len: u32 LE]
//!   [bytes; payload_len]
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::capture::{Damage, DirtyRect, Frame, PixelFormat};

/// Tile edge dimension in pixels.
pub const TILE_SIZE: usize = 64;
/// Minimum screen stillness duration before emitting lossless still tiles.
pub const STILL_THRESHOLD: Duration = Duration::from_millis(200);
/// Maximum serialized payload bytes emitted in one refinement tick (128 KiB).
pub const DEFAULT_MAX_BYTES_PER_TICK: usize = 128 * 1024;

pub const TILE_CODEC_RAW_RGBA: u8 = 0;
pub const TILE_CODEC_ZLIB_RGBA: u8 = 1;
/// Matches browser worker `MAX_TILE_COUNT` ceiling (`rc-lossless-tiles.ts`).
pub const MAX_TILES_PER_BATCH: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedTile {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub codec: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileCommit {
    pub generation: u64,
    pub tiles: Vec<(usize, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedTileBatch {
    pub payload: Vec<u8>,
    pub commit: TileCommit,
}

/// Progressive 64×64 BGRA tile differ & lossless refinement emitter.
pub struct TileRefiner {
    width: usize,
    height: usize,
    cols: usize,
    rows: usize,
    stride: usize,
    /// Monotonic generation bumped on geometry/stride changes to fence stale commits.
    generation: u64,
    /// Latest active BGRA frame snapshot retained zero-copy until `STILL_THRESHOLD`
    /// elapses; hashed lazily on settle instead of memcpy+hashing every motion frame.
    pending_frame: Option<Arc<Frame>>,
    /// Materialized BGRA frame whose `cur_hashes` are up to date for tile extraction.
    settled_frame: Option<Arc<Frame>>,
    /// Accumulated dirty tile flags from active frames' `Damage::Tracked` rects.
    pending_dirty_tiles: Vec<bool>,
    /// True when any active frame arrived with `Damage::Unknown` or geometry reset,
    /// forcing a full tile-grid hash pass once stillness arrives.
    pending_full_dirty: bool,
    /// FNV-1a hashes of each 64×64 tile in `settled_frame`.
    cur_hashes: Vec<u64>,
    /// Hashes already delivered losslessly for the settled screen state.
    settled_hashes: Vec<u64>,
    /// Per-tile unsettled flag (`cur_hashes[i] != settled_hashes[i]`).
    dirty: Vec<bool>,
    /// Tiles currently queued/sending on the DataChannel, awaiting final commit.
    in_flight: Vec<bool>,
    /// Cursor into `dirty` so multi-tick refinement progresses fairly across tiles.
    next_cursor: usize,
    /// Last instant capture changed or motion/input interrupted stillness.
    last_activity: Option<Instant>,
    /// Set by external motion/input to suppress emitting tiles until `STILL_THRESHOLD`
    /// has elapsed without new activity.
    motion_pending: bool,
    /// Number of deferred tile-hash passes executed (diagnostic / test seam).
    hash_passes: u64,
}

impl Default for TileRefiner {
    fn default() -> Self {
        Self::new()
    }
}

impl TileRefiner {
    pub fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            cols: 0,
            rows: 0,
            stride: 0,
            generation: 0,
            pending_frame: None,
            settled_frame: None,
            pending_dirty_tiles: Vec::new(),
            pending_full_dirty: false,
            cur_hashes: Vec::new(),
            settled_hashes: Vec::new(),
            dirty: Vec::new(),
            in_flight: Vec::new(),
            next_cursor: 0,
            last_activity: None,
            motion_pending: false,
            hash_passes: 0,
        }
    }

    /// Observed frame dimensions `(width, height)`, if initialized.
    pub fn dims(&self) -> Option<(usize, usize)> {
        (self.width > 0 && self.height > 0).then_some((self.width, self.height))
    }

    /// Immediately cancel pending refinement on remote input or detected motion.
    pub fn on_motion_or_input(&mut self, now: Instant) {
        self.last_activity = Some(now);
        self.motion_pending = true;
    }

    /// Number of tiles currently awaiting lossless refinement.
    pub fn pending_tile_count(&self) -> usize {
        if self.pending_frame.is_some() && self.pending_full_dirty {
            return self.dirty.len();
        }
        self.dirty
            .iter()
            .enumerate()
            .filter(|&(idx, &d)| d || self.pending_dirty_tiles.get(idx).copied().unwrap_or(false))
            .count()
    }

    /// Number of tile-hashing passes executed so far (zero during active motion).
    pub fn hash_passes(&self) -> u64 {
        self.hash_passes
    }

    /// True when an un-hashed zero-copy frame snapshot is waiting for stillness.
    pub fn has_pending_snapshot(&self) -> bool {
        self.pending_frame.is_some()
    }

    fn reset_geometry(&mut self, width: usize, height: usize, stride: usize, now: Instant) {
        let cols = width.div_ceil(TILE_SIZE);
        let rows = height.div_ceil(TILE_SIZE);
        let tile_count = cols * rows;
        self.width = width;
        self.height = height;
        self.cols = cols;
        self.rows = rows;
        self.stride = stride;
        self.generation = self.generation.wrapping_add(1);
        self.pending_frame = None;
        self.settled_frame = None;
        self.pending_dirty_tiles.clear();
        self.pending_dirty_tiles.resize(tile_count, false);
        self.pending_full_dirty = true;
        self.cur_hashes.clear();
        self.cur_hashes.resize(tile_count, 0);
        self.settled_hashes.clear();
        self.settled_hashes.resize(tile_count, u64::MAX);
        self.dirty.clear();
        self.dirty.resize(tile_count, true);
        self.in_flight.clear();
        self.in_flight.resize(tile_count, false);
        self.next_cursor = 0;
        self.last_activity = Some(now);
    }

    fn mark_dirty_rects(&mut self, rects: &[DirtyRect]) {
        for r in rects {
            let x0 = (r.x as usize).min(self.width);
            let y0 = (r.y as usize).min(self.height);
            let x1 = (r.x as usize).saturating_add(r.w as usize).min(self.width);
            let y1 = (r.y as usize).saturating_add(r.h as usize).min(self.height);
            if x1 <= x0 || y1 <= y0 {
                continue;
            }
            let tx0 = x0 / TILE_SIZE;
            let ty0 = y0 / TILE_SIZE;
            let tx1 = (x1 - 1) / TILE_SIZE;
            let ty1 = (y1 - 1) / TILE_SIZE;
            for ty in ty0..=ty1.min(self.rows.saturating_sub(1)) {
                for tx in tx0..=tx1.min(self.cols.saturating_sub(1)) {
                    let idx = ty * self.cols + tx;
                    if let Some(slot) = self.pending_dirty_tiles.get_mut(idx) {
                        *slot = true;
                    }
                }
            }
        }
    }

    /// Record a newly captured BGRA `Arc<Frame>` zero-copy without synchronous
    /// memcpy or per-frame tile hashing.
    ///
    /// Dirty regions from `frame.damage` are accumulated (`Damage::Unknown`
    /// marks the full grid dirty) and tile hashing runs lazily in
    /// [`Self::finalize_pending_if_settled`] only after [`STILL_THRESHOLD`]
    /// (200 ms) of stillness.
    pub fn observe_frame(&mut self, frame: Arc<Frame>, is_motion: bool, now: Instant) {
        self.observe_frame_inner(frame, is_motion, false, now);
    }

    /// Record a newly captured BGRA `Arc<Frame>` whose post-encode content was
    /// quiet (e.g. tiny delta on an always-returning capture backend without
    /// XDamage, where `frame.damage` is always `Damage::Unknown`).
    ///
    /// Retains the latest frame zero-copy while a pending snapshot or recent
    /// motion/input is waiting to settle, without resetting `last_activity` so
    /// [`STILL_THRESHOLD`] can still be reached; avoids re-dirtying an already
    /// settled static screen on every subsequent quiet tick.
    pub fn observe_quiet_frame(&mut self, frame: Arc<Frame>, now: Instant) {
        self.observe_frame_inner(frame, false, true, now);
    }

    fn observe_frame_inner(
        &mut self,
        frame: Arc<Frame>,
        is_motion: bool,
        is_quiet_content: bool,
        now: Instant,
    ) {
        if frame.pixel_format != PixelFormat::Bgra {
            return;
        }
        let width = frame.width as usize;
        let height = frame.height as usize;
        let stride = frame.stride as usize;
        if width == 0 || height == 0 || stride < width * 4 || frame.data.len() < height * stride {
            return;
        }

        let geom_changed = self.width != width || self.height != height || self.stride != stride;
        if geom_changed {
            self.reset_geometry(width, height, stride, now);
        }

        let has_damage = match &frame.damage {
            Damage::Unknown => {
                if is_quiet_content && !is_motion && !geom_changed {
                    if self.settled_frame.is_none()
                        || self.pending_frame.is_some()
                        || self.motion_pending
                    {
                        self.pending_full_dirty = true;
                        self.pending_frame = Some(frame);
                    }
                    if self.last_activity.is_none() {
                        self.last_activity = Some(now);
                    }
                    return;
                }
                self.pending_full_dirty = true;
                true
            }
            Damage::Tracked(rects) if rects.is_empty() => {
                if self.settled_frame.is_none() && self.pending_frame.is_none() {
                    self.pending_full_dirty = true;
                }
                false
            }
            Damage::Tracked(rects) => {
                if !self.pending_full_dirty {
                    self.mark_dirty_rects(rects);
                }
                true
            }
        };

        self.pending_frame = Some(frame);
        if is_motion || geom_changed || has_damage || self.last_activity.is_none() {
            self.last_activity = Some(now);
        }
        self.motion_pending = is_motion;
    }

    /// Hash accumulated dirty tiles of the deferred `pending_frame` snapshot.
    /// Returns `true` if any tile hash changed relative to the previous state.
    fn materialize_pending(&mut self) -> bool {
        let Some(frame) = self.pending_frame.take() else {
            return false;
        };
        let full = self.pending_full_dirty || self.settled_frame.is_none();
        self.pending_full_dirty = false;
        let mut any_changed = false;
        for ty in 0..self.rows {
            for tx in 0..self.cols {
                let idx = ty * self.cols + tx;
                if !full && !self.pending_dirty_tiles[idx] {
                    continue;
                }
                self.pending_dirty_tiles[idx] = false;
                let h = hash_bgra_tile(
                    &frame.data,
                    self.width,
                    self.height,
                    self.stride,
                    tx * TILE_SIZE,
                    ty * TILE_SIZE,
                );
                if self.cur_hashes[idx] != h {
                    self.cur_hashes[idx] = h;
                    any_changed = true;
                }
                self.dirty[idx] = self.cur_hashes[idx] != self.settled_hashes[idx];
            }
        }
        self.pending_dirty_tiles.fill(false);
        self.settled_frame = Some(frame);
        self.hash_passes = self.hash_passes.saturating_add(1);
        any_changed
    }

    /// Finalize any deferred frame snapshot once [`STILL_THRESHOLD`] (200 ms)
    /// has elapsed since the last motion/input/damage activity.
    ///
    /// Crucial for damage-driven capture (XDamage/DXGI/WGC): once the screen
    /// becomes static, no further frames arrive, so the pump's idle tick MUST
    /// flush the pending snapshot here so lossless tile refinement still runs.
    pub fn finalize_pending_if_settled(&mut self, now: Instant) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        let Some(settled_since) = self.last_activity else {
            return false;
        };
        if now.saturating_duration_since(settled_since) < STILL_THRESHOLD {
            return false;
        }
        // Stillness cooldown has elapsed without new motion or input.
        self.motion_pending = false;
        if self.pending_frame.is_some() {
            self.materialize_pending();
            return true;
        }
        false
    }

    /// Feed a newly captured BGRA slice into the tile refiner (legacy/test API).
    ///
    /// Production DC pumps should use [`Self::observe_frame`] for zero-copy
    /// `Arc<Frame>` retention and deferred hashing. When `is_motion` is true
    /// this also defers hashing until [`STILL_THRESHOLD`] elapses.
    pub fn observe_bgra(
        &mut self,
        bgra: &[u8],
        width: usize,
        height: usize,
        stride: usize,
        is_motion: bool,
        now: Instant,
    ) {
        if width == 0 || height == 0 || stride < width * 4 || bgra.len() < height * stride {
            return;
        }
        let needed = height * stride;
        let frame = Arc::new(Frame {
            width: width as u32,
            height: height as u32,
            stride: stride as u32,
            pixel_format: PixelFormat::Bgra,
            data: bgra[..needed].to_vec(),
            monotonic_us: 0,
            monitor: 0,
            damage: Damage::Unknown,
            source: None,
            move_rects: Vec::new(),
            gpu_surface: None,
        });
        if is_motion {
            self.observe_frame(frame, true, now);
            return;
        }
        let geom_changed = self.width != width || self.height != height || self.stride != stride;
        if geom_changed {
            self.reset_geometry(width, height, stride, now);
        }
        self.pending_full_dirty = true;
        self.pending_frame = Some(frame);
        let any_changed = self.materialize_pending();
        if geom_changed || any_changed || self.last_activity.is_none() {
            self.last_activity = Some(now);
        }
        self.motion_pending = false;
    }

    /// Poll for a progressive batch of lossless 64×64 tiles without committing
    /// `settled_hashes`. Callers MUST call [`Self::commit_batch`] only after
    /// `qos_budget` admission and actual DataChannel send success, or
    /// [`Self::rollback_batch`] on drop/rejection.
    pub fn poll_staged_refinement(
        &mut self,
        base_frame_seq: u32,
        max_bytes: usize,
        now: Instant,
    ) -> Option<StagedTileBatch> {
        if self.width == 0 || self.height == 0 {
            return None;
        }
        let settled_since = self.last_activity?;
        if now.saturating_duration_since(settled_since) < STILL_THRESHOLD {
            return None;
        }
        self.finalize_pending_if_settled(now);
        if self.motion_pending {
            return None;
        }
        let settled_bgra = &self.settled_frame.as_ref()?.data;
        let total = self.dirty.len();
        if total == 0 || !self.dirty.iter().zip(self.in_flight.iter()).any(|(&d, &f)| d && !f) {
            return None;
        }

        let budget = max_bytes.min(DEFAULT_MAX_BYTES_PER_TICK).max(1);
        // Reserve 6-byte outer header `[base_frame_seq: u32][tile_count: u16]`.
        let mut used = 6usize;
        let mut tiles = Vec::new();
        let mut staged_tiles = Vec::new();
        let mut rgba_scratch = Vec::with_capacity(TILE_SIZE * TILE_SIZE * 4);

        let start = self.next_cursor % total;
        for step in 0..total {
            let idx = (start + step) % total;
            if !self.dirty[idx] || self.in_flight[idx] {
                continue;
            }
            let tx = idx % self.cols;
            let ty = idx / self.cols;
            let x = tx * TILE_SIZE;
            let y = ty * TILE_SIZE;
            let w = (self.width - x).min(TILE_SIZE);
            let h = (self.height - y).min(TILE_SIZE);

            extract_bgra_tile_as_rgba(settled_bgra, self.stride, x, y, w, h, &mut rgba_scratch);
            let (codec, bytes) = compress_rgba_or_raw(&rgba_scratch);
            let wire_tile_len = 13 + bytes.len(); // x(2)+y(2)+w(2)+h(2)+codec(1)+len(4)+data

            // Always allow at least 1 tile if tiles.is_empty() and it fits u16 budget or cap,
            // otherwise stop cleanly at per-tick byte budget.
            if !tiles.is_empty() && used + wire_tile_len > budget {
                break;
            }
            if tiles.is_empty() && used + wire_tile_len > budget && budget < 6 + 13 + w * h * 4 {
                // Respect tight explicit caller budget cleanly if even 1 tile exceeds it.
                return None;
            }

            used += wire_tile_len;
            self.in_flight[idx] = true;
            self.next_cursor = (idx + 1) % total;
            staged_tiles.push((idx, self.cur_hashes[idx]));

            tiles.push(EncodedTile {
                x: x as u16,
                y: y as u16,
                w: w as u16,
                h: h as u16,
                codec,
                data: bytes,
            });
            if tiles.len() == MAX_TILES_PER_BATCH {
                break;
            }
        }

        if tiles.is_empty() {
            return None;
        }
        Some(StagedTileBatch {
            payload: serialize_tiles_payload(base_frame_seq, &tiles),
            commit: TileCommit {
                generation: self.generation,
                tiles: staged_tiles,
            },
        })
    }

    /// Commit settled tile hashes after QoS admission AND successful DC transmission.
    pub fn commit_batch(&mut self, commit: &TileCommit) {
        if commit.generation != self.generation {
            return;
        }
        for &(idx, staged_hash) in &commit.tiles {
            if idx < self.cur_hashes.len() {
                self.in_flight[idx] = false;
                if self.cur_hashes[idx] == staged_hash {
                    self.settled_hashes[idx] = staged_hash;
                    self.dirty[idx] = false;
                }
            }
        }
    }

    /// Release in-flight flags when a staged batch is rejected by QoS or fails DC send,
    /// keeping `settled_hashes` untouched and tiles dirty for retry.
    pub fn rollback_batch(&mut self, commit: &TileCommit) {
        if commit.generation != self.generation {
            return;
        }
        for &(idx, _) in &commit.tiles {
            if idx < self.in_flight.len() {
                self.in_flight[idx] = false;
            }
        }
    }

    /// Poll for a progressive batch of lossless 64×64 tiles if the screen has
    /// been still for at least [`STILL_THRESHOLD`] (200 ms), committing immediately.
    pub fn poll_refinement(
        &mut self,
        base_frame_seq: u32,
        max_bytes: usize,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let staged = self.poll_staged_refinement(base_frame_seq, max_bytes, now)?;
        self.commit_batch(&staged.commit);
        Some(staged.payload)
    }
}

/// Serialize lossless tile refinement payload for `FLAG_LOSSLESS_TILES`.
pub fn serialize_tiles_payload(base_frame_seq: u32, tiles: &[EncodedTile]) -> Vec<u8> {
    let total_bytes: usize = 6 + tiles.iter().map(|t| 13 + t.data.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&base_frame_seq.to_le_bytes());
    out.extend_from_slice(&(tiles.len() as u16).to_le_bytes());
    for tile in tiles {
        out.extend_from_slice(&tile.x.to_le_bytes());
        out.extend_from_slice(&tile.y.to_le_bytes());
        out.extend_from_slice(&tile.w.to_le_bytes());
        out.extend_from_slice(&tile.h.to_le_bytes());
        out.push(tile.codec);
        out.extend_from_slice(&(tile.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&tile.data);
    }
    out
}

/// Parse a serialized `FLAG_LOSSLESS_TILES` payload into `(base_frame_seq, Vec<EncodedTile>)`.
pub fn parse_tiles_payload(payload: &[u8]) -> Result<(u32, Vec<EncodedTile>), String> {
    if payload.len() < 6 {
        return Err("lossless tile payload truncated (< 6 bytes)".to_string());
    }
    let base_seq = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let count = u16::from_le_bytes(payload[4..6].try_into().unwrap()) as usize;
    let mut off = 6usize;
    let mut tiles = Vec::with_capacity(count);

    for i in 0..count {
        if off + 13 > payload.len() {
            return Err(format!("tile {i} header truncated"));
        }
        let x = u16::from_le_bytes(payload[off..off + 2].try_into().unwrap());
        let y = u16::from_le_bytes(payload[off + 2..off + 4].try_into().unwrap());
        let w = u16::from_le_bytes(payload[off + 4..off + 6].try_into().unwrap());
        let h = u16::from_le_bytes(payload[off + 6..off + 8].try_into().unwrap());
        let codec = payload[off + 8];
        let len = u32::from_le_bytes(payload[off + 9..off + 13].try_into().unwrap()) as usize;
        off += 13;
        if off + len > payload.len() {
            return Err(format!("tile {i} bytes truncated ({len} > {})", payload.len() - off));
        }
        tiles.push(EncodedTile {
            x,
            y,
            w,
            h,
            codec,
            data: payload[off..off + len].to_vec(),
        });
        off += len;
    }
    Ok((base_seq, tiles))
}

#[inline]
fn hash_bgra_tile(
    bgra: &[u8],
    width: usize,
    height: usize,
    stride: usize,
    x: usize,
    y: usize,
) -> u64 {
    let w = (width - x).min(TILE_SIZE);
    let h = (height - y).min(TILE_SIZE);
    // 64-bit FNV-1a across each row of pixels.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for row in 0..h {
        let start = (y + row) * stride + x * 4;
        let row_bytes = &bgra[start..start + w * 4];
        for &b in row_bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

fn extract_bgra_tile_as_rgba(
    bgra: &[u8],
    stride: usize,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(w * h * 4);
    for row in 0..h {
        let start = (y + row) * stride + x * 4;
        let row_bytes = &bgra[start..start + w * 4];
        for px in row_bytes.chunks_exact(4) {
            out.push(px[2]); // R
            out.push(px[1]); // G
            out.push(px[0]); // B
            out.push(0xff); // Opaque desktop alpha
        }
    }
}

fn compress_rgba_or_raw(rgba: &[u8]) -> (u8, Vec<u8>) {
    if let Some(compressed) = zlib_compress_bytes(rgba) {
        if compressed.len() < rgba.len() {
            return (TILE_CODEC_ZLIB_RGBA, compressed);
        }
    }
    (TILE_CODEC_RAW_RGBA, rgba.to_vec())
}

#[cfg(feature = "ssh-server")]
fn zlib_compress_bytes(input: &[u8]) -> Option<Vec<u8>> {
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;
    let mut enc = ZlibEncoder::new(Vec::with_capacity(input.len() / 2), Compression::fast());
    enc.write_all(input).ok()?;
    enc.finish().ok()
}

#[cfg(not(feature = "ssh-server"))]
fn zlib_compress_bytes(input: &[u8]) -> Option<Vec<u8>> {
    Some(rfc1950_fixed_zlib_compress(input))
}

#[cfg(not(feature = "ssh-server"))]
fn rfc1950_fixed_zlib_compress(input: &[u8]) -> Vec<u8> {
    // Pure-Rust RFC 1950 zlib wrapper + RFC 1951 fixed-Huffman encoder with
    // distance-4 (same RGBA pixel repeat) & distance-1 run matching.
    struct BitWriter {
        buf: Vec<u8>,
        bit_buf: u32,
        bit_cnt: u8,
    }
    impl BitWriter {
        fn new(cap: usize) -> Self {
            Self {
                buf: Vec::with_capacity(cap),
                bit_buf: 0,
                bit_cnt: 0,
            }
        }
        #[inline]
        fn write_bits_lsb(&mut self, val: u32, n: u8) {
            self.bit_buf |= (val & ((1u32 << n) - 1)) << self.bit_cnt;
            self.bit_cnt += n;
            while self.bit_cnt >= 8 {
                self.buf.push((self.bit_buf & 0xff) as u8);
                self.bit_buf >>= 8;
                self.bit_cnt -= 8;
            }
        }
        #[inline]
        fn write_huff_msb(&mut self, code: u16, len: u8) {
            for shift in (0..len).rev() {
                self.write_bits_lsb(u32::from((code >> shift) & 1), 1);
            }
        }
        fn write_lit(&mut self, sym: u16) {
            match sym {
                0..=143 => self.write_huff_msb(0x30 + sym, 8),
                144..=255 => self.write_huff_msb(0x190 + (sym - 144), 9),
                256..=279 => self.write_huff_msb(sym - 256, 7),
                280..=287 => self.write_huff_msb(0xc0 + (sym - 280), 8),
                _ => unreachable!(),
            }
        }
        fn write_match(&mut self, len: usize, dist_code: u16) {
            let (sym, extra_bits, extra_val) = match len {
                3..=10 => (257 + (len - 3) as u16, 0, 0),
                11..=18 => {
                    let v = len - 11;
                    (265 + (v >> 1) as u16, 1, (v & 1) as u32)
                }
                19..=34 => {
                    let v = len - 19;
                    (269 + (v >> 2) as u16, 2, (v & 3) as u32)
                }
                35..=66 => {
                    let v = len - 35;
                    (273 + (v >> 3) as u16, 3, (v & 7) as u32)
                }
                67..=130 => {
                    let v = len - 67;
                    (277 + (v >> 4) as u16, 4, (v & 15) as u32)
                }
                131..=257 => {
                    let v = len - 131;
                    (281 + (v >> 5) as u16, 5, (v & 31) as u32)
                }
                258 => (285, 0, 0),
                _ => unreachable!(),
            };
            self.write_lit(sym);
            if extra_bits > 0 {
                self.write_bits_lsb(extra_val, extra_bits);
            }
            self.write_huff_msb(dist_code, 5);
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bit_cnt > 0 {
                self.buf.push((self.bit_buf & 0xff) as u8);
            }
            self.buf
        }
    }

    let mut bw = BitWriter::new(input.len() / 2 + 16);
    bw.buf.push(0x78); // CMF: DEFLATE 32K window
    bw.buf.push(0x01); // FLG: fastest level, FCHECK valid ((0x7801 % 31) == 0)
    bw.write_bits_lsb(1, 1); // BFINAL = 1
    bw.write_bits_lsb(1, 2); // BTYPE = 01 (fixed Huffman)

    let mut i = 0usize;
    let n = input.len();
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist_code = 0u16;
        // Check distance=4 (RGBA pixel repeat) and distance=1 (byte repeat).
        for &(dist, dcode) in &[(4usize, 3u16), (1usize, 0u16)] {
            if i >= dist && i + 3 <= n {
                let mut mlen = 0usize;
                let max_m = (n - i).min(258);
                while mlen < max_m && input[i + mlen] == input[i - dist + mlen] {
                    mlen += 1;
                }
                if mlen >= 3 && mlen > best_len {
                    best_len = mlen;
                    best_dist_code = dcode;
                }
            }
        }
        if best_len >= 3 {
            bw.write_match(best_len, best_dist_code);
            i += best_len;
        } else {
            bw.write_lit(u16::from(input[i]));
            i += 1;
        }
    }
    bw.write_lit(256); // EOB

    let mut out = bw.finish();
    let adler = adler32(input);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

#[cfg(not(feature = "ssh-server"))]
fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

#[cfg(test)]
pub(crate) fn decompress_tile_zlib(data: &[u8]) -> Result<Vec<u8>, String> {
    #[cfg(feature = "ssh-server")]
    {
        use flate2::read::ZlibDecoder;
        use std::io::Read;
        let mut dec = ZlibDecoder::new(data);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
        return Ok(out);
    }

    #[cfg(not(feature = "ssh-server"))]
    {
        // Minimal fixed-Huffman + stored DEFLATE reader + Adler-32 check for tests.
        if data.len() < 6 || (data[0] & 0x0f) != 8 {
            return Err("invalid zlib header".to_string());
        }
        let header_u16 = u16::from_be_bytes([data[0], data[1]]);
        if header_u16 % 31 != 0 {
            return Err("invalid zlib FCHECK".to_string());
        }
        let mut bit_pos = 16usize;
        let bytes = data;
        let read_bit = |pos: &mut usize| -> Result<u32, String> {
            let byte_idx = *pos / 8;
            if byte_idx >= bytes.len().saturating_sub(4) {
                return Err("unexpected EOF in deflate stream".to_string());
            }
            let b = (bytes[byte_idx] >> (*pos % 8)) & 1;
            *pos += 1;
            Ok(u32::from(b))
        };
        let read_bits = |pos: &mut usize, n: u8| -> Result<u32, String> {
            let mut v = 0u32;
            for i in 0..n {
                v |= read_bit(pos)? << i;
            }
            Ok(v)
        };
        let read_fixed_lit = |pos: &mut usize| -> Result<u16, String> {
            // Read 7 bits MSB-first.
            let mut code = 0u16;
            for _ in 0..7 {
                code = (code << 1) | read_bit(pos)? as u16;
            }
            if code <= 0b0010_111 {
                return Ok(256 + code);
            }
            code = (code << 1) | read_bit(pos)? as u16;
            if (0b0011_0000..=0b1011_1111).contains(&code) {
                return Ok(code - 0x30);
            }
            if (0b1100_0000..=0b1100_0111).contains(&code) {
                return Ok(280 + (code - 0xc0));
            }
            code = (code << 1) | read_bit(pos)? as u16;
            Ok(144 + (code - 0x190))
        };

        let len_base: [usize; 29] = [
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
            115, 131, 163, 195, 227, 258,
        ];
        let len_extra: [u8; 29] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
            0,
        ];
        let dist_base: [usize; 30] = [
            1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
            1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
        ];
        let dist_extra: [u8; 30] = [
            0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
            12, 13, 13,
        ];

        let mut out = Vec::new();
        loop {
            let bfinal = read_bits(&mut bit_pos, 1)?;
            let btype = read_bits(&mut bit_pos, 2)?;
            if btype != 1 {
                return Err(format!("unsupported BTYPE {btype}"));
            }
            loop {
                let sym = read_fixed_lit(&mut bit_pos)?;
                if sym < 256 {
                    out.push(sym as u8);
                } else if sym == 256 {
                    break;
                } else {
                    let lidx = (sym - 257) as usize;
                    let length = len_base[lidx] + read_bits(&mut bit_pos, len_extra[lidx])? as usize;
                    let mut dcode = 0u16;
                    for _ in 0..5 {
                        dcode = (dcode << 1) | read_bit(&mut bit_pos)? as u16;
                    }
                    let didx = dcode as usize;
                    let dist = dist_base[didx] + read_bits(&mut bit_pos, dist_extra[didx])? as usize;
                    for _ in 0..length {
                        let b = out[out.len() - dist];
                        out.push(b);
                    }
                }
            }
            if bfinal == 1 {
                break;
            }
        }
        let expected_adler = u32::from_be_bytes(data[data.len() - 4..].try_into().unwrap());
        if adler32(&out) != expected_adler {
            return Err("zlib Adler-32 mismatch".to_string());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_solid_bgra(w: usize, h: usize, b: u8, g: u8, r: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(w * h * 4);
        for _ in 0..(w * h) {
            out.extend_from_slice(&[b, g, r, 0x00]); // X11/DXGI 0 alpha input
        }
        out
    }

    #[test]
    fn stillness_200ms_gate_and_motion_invalidation() {
        let mut refiner = TileRefiner::new();
        let t0 = Instant::now();
        let bgra = make_solid_bgra(128, 64, 10, 20, 30);

        refiner.observe_bgra(&bgra, 128, 64, 128 * 4, false, t0);
        assert_eq!(refiner.pending_tile_count(), 2);

        // Before 200ms: must NOT emit.
        assert!(refiner
            .poll_refinement(10, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(199))
            .is_none());

        // Remote input invalidates stillness and resets clock!
        refiner.on_motion_or_input(t0 + Duration::from_millis(180));
        assert!(refiner
            .poll_refinement(10, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(250))
            .is_none());

        // New still observation, then wait >= 200ms -> emits both 64x64 tiles!
        let t1 = t0 + Duration::from_millis(300);
        refiner.observe_bgra(&bgra, 128, 64, 128 * 4, false, t1);
        let payload = refiner
            .poll_refinement(42, DEFAULT_MAX_BYTES_PER_TICK, t1 + Duration::from_millis(210))
            .expect("should emit lossless tiles after 200ms stillness");
        assert_eq!(refiner.pending_tile_count(), 0);

        let (base_seq, tiles) = parse_tiles_payload(&payload).expect("parse payload");
        assert_eq!(base_seq, 42);
        assert_eq!(tiles.len(), 2);
        assert_eq!((tiles[0].x, tiles[0].y, tiles[0].w, tiles[0].h), (0, 0, 64, 64));
        assert_eq!((tiles[1].x, tiles[1].y, tiles[1].w, tiles[1].h), (64, 0, 64, 64));

        // Verify zlib compression shrank flat desktop tile AND decompresses to exact opaque RGBA!
        assert_eq!(tiles[0].codec, TILE_CODEC_ZLIB_RGBA);
        let raw = decompress_tile_zlib(&tiles[0].data).expect("zlib decode");
        assert_eq!(raw.len(), 64 * 64 * 4);
        assert_eq!(&raw[0..4], &[30, 20, 10, 0xff]);
    }

    #[test]
    fn raw_fallback_for_incompressible_noise_and_128k_tick_budget() {
        let mut refiner = TileRefiner::new();
        let t0 = Instant::now();
        // 512x128 (16 tiles of 64x64 = 16 * 16 KiB = 256 KiB raw) noisy incompressible desktop
        let w = 512usize;
        let h = 128usize;
        let mut bgra = Vec::with_capacity(w * h * 4);
        let mut rng: u32 = 0x1234_5678;
        for _ in 0..(w * h * 4) {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            bgra.push((rng >> 24) as u8);
        }

        refiner.observe_bgra(&bgra, w, h, w * 4, false, t0);
        assert_eq!(refiner.pending_tile_count(), 16);

        // First tick bounded by 128 KiB emits a partial batch cleanly.
        let p1 = refiner
            .poll_refinement(7, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(250))
            .expect("tick 1");
        assert!(p1.len() <= DEFAULT_MAX_BYTES_PER_TICK);
        let (_, t_batch_1) = parse_tiles_payload(&p1).unwrap();
        assert!(!t_batch_1.is_empty());
        let first_rgba = match t_batch_1[0].codec {
            TILE_CODEC_RAW_RGBA => t_batch_1[0].data.clone(),
            TILE_CODEC_ZLIB_RGBA => decompress_tile_zlib(&t_batch_1[0].data).unwrap(),
            other => panic!("unexpected codec {other}"),
        };
        assert_eq!(first_rgba.len(), 64 * 64 * 4);
        assert_eq!(first_rgba[3], 0xff);

        // Guaranteed raw fallback when zlib output cannot beat input size (1 px = 4 bytes).
        let (tiny_codec, tiny_bytes) = compress_rgba_or_raw(&[11, 22, 33, 255]);
        assert_eq!(tiny_codec, TILE_CODEC_RAW_RGBA);
        assert_eq!(tiny_bytes, vec![11, 22, 33, 255]);

        // Remaining ticks finish all 16 tiles.
        let mut total_tiles = t_batch_1.len();
        while let Some(p_next) =
            refiner.poll_refinement(7, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(260))
        {
            assert!(p_next.len() <= DEFAULT_MAX_BYTES_PER_TICK);
            let (_, batch) = parse_tiles_payload(&p_next).unwrap();
            total_tiles += batch.len();
        }
        assert_eq!(total_tiles, 16);
        assert_eq!(refiner.pending_tile_count(), 0);
    }

    #[test]
    fn dirty_tile_reemit_only_touches_changed_tiles_on_partial_edge() {
        let mut refiner = TileRefiner::new();
        let t0 = Instant::now();
        // Non-multiple 100x70 frame -> 2x2 tiles (64x64, 36x64, 64x6, 36x6)
        let mut bgra = make_solid_bgra(100, 70, 5, 6, 7);
        refiner.observe_bgra(&bgra, 100, 70, 400, false, t0);
        let p1 = refiner
            .poll_refinement(1, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(250))
            .unwrap();
        let (_, tiles1) = parse_tiles_payload(&p1).unwrap();
        assert_eq!(tiles1.len(), 4);
        assert_eq!((tiles1[3].x, tiles1[3].y, tiles1[3].w, tiles1[3].h), (64, 64, 36, 6));

        // Modify only pixel (70, 66) -> inside bottom-right edge tile (idx 3)
        let px_off = 66 * 400 + 70 * 4;
        bgra[px_off] = 200;
        let t1 = t0 + Duration::from_millis(500);
        refiner.observe_bgra(&bgra, 100, 70, 400, false, t1);
        assert_eq!(refiner.pending_tile_count(), 1);
        let p2 = refiner
            .poll_refinement(2, DEFAULT_MAX_BYTES_PER_TICK, t1 + Duration::from_millis(210))
            .unwrap();
        let (seq2, tiles2) = parse_tiles_payload(&p2).unwrap();
        assert_eq!(seq2, 2);
        assert_eq!(tiles2.len(), 1);
        assert_eq!((tiles2[0].x, tiles2[0].y, tiles2[0].w, tiles2[0].h), (64, 64, 36, 6));
    }

    #[test]
    fn staged_refinement_commits_settled_hashes_only_after_explicit_commit() {
        let mut refiner = TileRefiner::new();
        let t0 = Instant::now();
        let bgra = make_solid_bgra(128, 64, 15, 25, 35);
        refiner.observe_bgra(&bgra, 128, 64, 128 * 4, false, t0);
        assert_eq!(refiner.pending_tile_count(), 2);

        let staged = refiner
            .poll_staged_refinement(11, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(250))
            .expect("staged batch");
        // Must NOT be marked settled before commit!
        assert_eq!(refiner.pending_tile_count(), 2);
        // While in flight, a concurrent poll must not emit duplicate tiles.
        assert!(refiner
            .poll_staged_refinement(11, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(260))
            .is_none());

        // Rollback on QoS rejection / DC send failure restores tiles for retry.
        refiner.rollback_batch(&staged.commit);
        assert_eq!(refiner.pending_tile_count(), 2);

        let staged_retry = refiner
            .poll_staged_refinement(12, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(270))
            .expect("retry batch after rollback");
        refiner.commit_batch(&staged_retry.commit);
        assert_eq!(refiner.pending_tile_count(), 0);
    }

    #[test]
    fn observe_frame_defers_hashing_on_motion_and_finalizes_on_idle_after_still_threshold() {
        let mut refiner = TileRefiner::new();
        let t0 = Instant::now();
        let make_frame = |b: u8, damage: Damage| {
            Arc::new(Frame {
                width: 128,
                height: 64,
                stride: 128 * 4,
                pixel_format: PixelFormat::Bgra,
                data: make_solid_bgra(128, 64, b, 20, 30),
                monotonic_us: 0,
                monitor: 0,
                damage,
                source: None,
                move_rects: Vec::new(),
                gpu_surface: None,
            })
        };

        // Feed multiple active motion frames — ZERO hashing must run during motion.
        refiner.observe_frame(make_frame(10, Damage::Unknown), true, t0);
        refiner.observe_frame(
            make_frame(20, Damage::Unknown),
            true,
            t0 + Duration::from_millis(33),
        );
        refiner.observe_frame(
            make_frame(30, Damage::Unknown),
            true,
            t0 + Duration::from_millis(66),
        );
        assert_eq!(
            refiner.hash_passes(),
            0,
            "motion frames must not trigger synchronous tile hashing"
        );
        assert!(refiner.has_pending_snapshot());

        // Before 200 ms stillness after the last motion frame: still deferred.
        assert!(refiner
            .poll_staged_refinement(5, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(260))
            .is_none());
        assert_eq!(refiner.hash_passes(), 0);

        // XDamage edge case: no further frames arrive once the screen stops moving!
        // Idle tick after STILL_THRESHOLD (200 ms after t0+66ms = t0+266ms) MUST
        // finalize the pending Arc<Frame> snapshot and emit both crisp tiles.
        let staged = refiner
            .poll_staged_refinement(5, DEFAULT_MAX_BYTES_PER_TICK, t0 + Duration::from_millis(270))
            .expect("idle tick after STILL_THRESHOLD must finalize pending motion snapshot");
        assert_eq!(refiner.hash_passes(), 1);
        assert!(!refiner.has_pending_snapshot());
        let (seq, tiles) = parse_tiles_payload(&staged.payload).unwrap();
        assert_eq!(seq, 5);
        assert_eq!(tiles.len(), 2);
        refiner.commit_batch(&staged.commit);
        assert_eq!(refiner.pending_tile_count(), 0);

        // Subsequent tracked damage touching only tile (64..128, 0..64) hashes
        // lazily on settle and emits ONLY that single tile.
        let t_edit = t0 + Duration::from_millis(600);
        let mut edited = make_solid_bgra(128, 64, 30, 20, 30);
        edited[64 * 4] = 99; // pixel (64, 0) in tile 1
        let tracked_frame = Arc::new(Frame {
            width: 128,
            height: 64,
            stride: 128 * 4,
            pixel_format: PixelFormat::Bgra,
            data: edited,
            monotonic_us: 0,
            monitor: 0,
            damage: Damage::Tracked(vec![DirtyRect {
                x: 64,
                y: 0,
                w: 8,
                h: 8,
            }]),
            source: None,
            move_rects: Vec::new(),
            gpu_surface: None,
        });
        refiner.observe_frame(tracked_frame, false, t_edit);
        assert_eq!(refiner.hash_passes(), 1, "still deferred before 200ms");
        let staged2 = refiner
            .poll_staged_refinement(
                6,
                DEFAULT_MAX_BYTES_PER_TICK,
                t_edit + Duration::from_millis(210),
            )
            .expect("tracked tile emitted after settle");
        assert_eq!(refiner.hash_passes(), 2);
        let (_, tiles2) = parse_tiles_payload(&staged2.payload).unwrap();
        assert_eq!(tiles2.len(), 1);
        assert_eq!((tiles2[0].x, tiles2[0].y), (64, 0));
    }

    #[test]
    fn continuous_unknown_damage_quiet_frames_settle_and_emit_lossless_tiles() {
        let mut refiner = TileRefiner::new();
        let t0 = Instant::now();
        let make_unknown = |bgra: Vec<u8>| {
            Arc::new(Frame {
                width: 128,
                height: 64,
                stride: 128 * 4,
                pixel_format: PixelFormat::Bgra,
                data: bgra,
                monotonic_us: 0,
                monitor: 0,
                damage: Damage::Unknown,
                source: None,
                move_rects: Vec::new(),
                gpu_surface: None,
            })
        };

        // Active motion frames on a non-XDamage backend (`Damage::Unknown`).
        refiner.observe_frame(make_unknown(make_solid_bgra(128, 64, 10, 20, 30)), true, t0);
        refiner.observe_frame(
            make_unknown(make_solid_bgra(128, 64, 25, 20, 30)),
            true,
            t0 + Duration::from_millis(33),
        );
        assert_eq!(refiner.hash_passes(), 0);

        // Motion stops, but the always-returning backend continues delivering
        // `Damage::Unknown` frames every 33 ms (flagged quiet by small deltas).
        let static_bgra = make_solid_bgra(128, 64, 25, 20, 30);
        for step in 2..=7 {
            let now = t0 + Duration::from_millis(step * 33); // 66..=231 ms (< 233 ms)
            refiner.observe_quiet_frame(make_unknown(static_bgra.clone()), now);
            assert!(
                !refiner.finalize_pending_if_settled(now),
                "must not settle before STILL_THRESHOLD (step {step})"
            );
            assert!(refiner
                .poll_staged_refinement(10, DEFAULT_MAX_BYTES_PER_TICK, now)
                .is_none());
        }
        assert_eq!(refiner.hash_passes(), 0);

        // At t0 + 240 ms (207 ms after last motion at t0 + 33 ms), a quiet tick
        // settles and emits lossless tiles even while `Damage::Unknown` frames keep arriving.
        let t_settled = t0 + Duration::from_millis(240);
        refiner.observe_quiet_frame(make_unknown(static_bgra.clone()), t_settled);
        assert!(refiner.finalize_pending_if_settled(t_settled));
        assert_eq!(refiner.hash_passes(), 1);
        let staged = refiner
            .poll_staged_refinement(10, DEFAULT_MAX_BYTES_PER_TICK, t_settled)
            .expect("quiet tick after STILL_THRESHOLD must emit lossless tiles");
        let (seq, tiles) = parse_tiles_payload(&staged.payload).unwrap();
        assert_eq!(seq, 10);
        assert_eq!(tiles.len(), 2);
        refiner.commit_batch(&staged.commit);
        assert_eq!(refiner.pending_tile_count(), 0);

        // Further quiet `Damage::Unknown` frames on the unchanged screen must NOT
        // re-dirty or re-hash at 30/60 fps.
        for step in 1..=5 {
            let now = t_settled + Duration::from_millis(step * 33);
            refiner.observe_quiet_frame(make_unknown(static_bgra.clone()), now);
            assert!(!refiner.finalize_pending_if_settled(now));
            assert!(refiner
                .poll_staged_refinement(10, DEFAULT_MAX_BYTES_PER_TICK, now)
                .is_none());
        }
        assert_eq!(refiner.hash_passes(), 1);

        // Remote input followed by a tiny-delta pixel edit (only tile 1 changed)
        // on a `Damage::Unknown` backend still settles and emits ONLY tile 1.
        let t_input = t_settled + Duration::from_millis(300);
        refiner.on_motion_or_input(t_input);
        let mut edited = static_bgra;
        edited[64 * 4] = 200; // pixel (64, 0) in tile 1
        refiner.observe_quiet_frame(make_unknown(edited.clone()), t_input + Duration::from_millis(33));
        assert_eq!(refiner.hash_passes(), 1);

        let t_input_settled = t_input + Duration::from_millis(210);
        refiner.observe_quiet_frame(make_unknown(edited), t_input_settled);
        let staged2 = refiner
            .poll_staged_refinement(11, DEFAULT_MAX_BYTES_PER_TICK, t_input_settled)
            .expect("single changed tile emitted after input settles");
        assert_eq!(refiner.hash_passes(), 2);
        let (_, tiles2) = parse_tiles_payload(&staged2.payload).unwrap();
        assert_eq!(tiles2.len(), 1);
        assert_eq!((tiles2[0].x, tiles2[0].y), (64, 0));
    }
}
