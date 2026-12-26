// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! HarborFabric Game Boost UDP Dual-Path, XOR-FEC & UDPspeeder-Grade `GF(2^8)` Reed-Solomon
//! Anti-Loss Engine (`MHG1`).
//!
//! Zero-heavy-dependency, bounded-memory packet redundancy and recovery layer
//! designed for latency-sensitive online gaming over lossy residential/mobile links.
//! Compiles cleanly across all `meshharbor-vpn-core` feature sets (including minimal
//! OpenWrt `--no-default-features` router builds).
//!
//! ## Wire Format (`MHG1`, 17-byte fixed header)
//! ```text
//! Offset  Size  Field
//! 0       4     magic       = b"MHG1"
//! 4       1     mode        = 0 (Off) | 1 (DualDuplicate) | 2 (XorData) | 3 (XorParity)
//!                           | 4 (RsData) | 5 (RsParity)
//! 5       4     seq         = u32 BE (data packet seq; for XorParity/RsParity = group's base_seq)
//! 9       4     group_id    = u32 BE (monotonic FEC group id; equals seq for Off/Dual)
//! 13      1     idx         = u8 (0..k for data, k for XorParity, k..k+r for RsParity, 0/1 for Dual)
//! 14      1     k           = u8 (group size: 1 for Off, 2 for Dual, 2..=8 for XorData/RsData;
//!                                 flushed tail parity may carry actual_k in 1..=8)
//! 15      2     payload_len = u16 BE (byte length immediately following the 17-byte header)
//! ```
//!
//! For `XorParity` (`mode == 3`) repair packets, each systematic data shard is
//! `[orig_len: u16 BE][payload_bytes...][zero_pad]`. For `RsData` (`mode == 4`) and
//! `RsParity` (`mode == 5`), each systematic shard carries a 6-byte integrity header
//! `[orig_len: u16 BE][crc32: u32 BE][payload_bytes...][zero_pad]` (IEEE 802.3 CRC-32),
//! allowing exact length-, byte-, and integrity-verified recovery of any `<= r` burst-lost
//! variable-length packets (Cauchy `GF(2^8)` Reed-Solomon, `0x11D` primitive polynomial).

use std::collections::VecDeque;
use std::sync::LazyLock;
use std::time::Instant;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

static FEC_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

#[inline]
fn monotonic_ms() -> u64 {
    FEC_EPOCH.elapsed().as_millis() as u64
}

/// 4-byte wire protocol magic (`"MHG1"`).
pub const GAME_FEC_MAGIC: [u8; 4] = *b"MHG1";
/// Fixed `MHG1` wire header length in bytes.
pub const GAME_FEC_HEADER_LEN: usize = 17;
/// Fixed Reed-Solomon shard integrity header length (`[orig_len: u16 BE][crc32: u32 BE]`).
pub const GAME_RS_SHARD_HEADER_LEN: usize = 6;
/// Minimum supported `XorParity`/`RsParity` data group size `k`.
pub const GAME_FEC_MIN_GROUP_SIZE: u8 = 2;
/// Maximum supported `XorParity`/`RsParity` data group size `k`.
pub const GAME_FEC_MAX_GROUP_SIZE: u8 = 8;
/// Minimum supported `RsParity` redundancy shard count `r`.
pub const GAME_FEC_MIN_RS_PARITY: u8 = 1;
/// Maximum supported `RsParity` redundancy shard count `r`.
pub const GAME_FEC_MAX_RS_PARITY: u8 = 4;
/// Maximum raw game UDP payload size carried inside one `MHG1` frame.
pub const MAX_GAME_FEC_PAYLOAD: usize = 1450;
/// Hard ceiling on in-flight FEC groups held by [`GameFecDecoder`] (prevents OOM).
pub const MAX_IN_FLIGHT_FEC_GROUPS: usize = 32;
/// Hard per-decoder payload byte ceiling across all buffered FEC recovery groups (256 KiB).
pub const MAX_DECODER_BUFFERED_BYTES: usize = 256 * 1024;
/// Width of the wrap-safe `u32` deduplication sliding window in packets.
pub const DEDUP_WINDOW_SIZE: usize = 128;

const WIRE_MODE_OFF: u8 = 0;
const WIRE_MODE_DUAL_DUP: u8 = 1;
const WIRE_MODE_XOR_DATA: u8 = 2;
const WIRE_MODE_XOR_PARITY: u8 = 3;
const WIRE_MODE_RS_DATA: u8 = 4;
const WIRE_MODE_RS_PARITY: u8 = 5;

// ────────────────────────────────────────────────────────────────────────────
// Zero-Dependency Compile-Time IEEE 802.3 CRC-32 Table (RS Shard Integrity)
// ────────────────────────────────────────────────────────────────────────────

const fn build_crc32_ieee_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_IEEE_TABLE: [u32; 256] = build_crc32_ieee_table();

#[inline]
fn crc32_ieee_update(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[((crc as u8) ^ b) as usize];
    }
    !crc
}

/// Compute standard IEEE 802.3 CRC-32 (`0xEDB88320`, check value `"123456789"` -> `0xCBF43926`).
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

#[inline]
fn rs_shard_crc32(orig_len: u16, payload: &[u8]) -> u32 {
    let c = crc32_ieee_update(0, &orig_len.to_be_bytes());
    crc32_ieee_update(c, payload)
}

// ────────────────────────────────────────────────────────────────────────────
// Pure-Rust Compile-Time GF(2^8) Arithmetic (Primitive Polynomial 0x11D)
// & Fixed Systematic Cauchy Encoding Matrix for Multi-Erasure Reed-Solomon
// ────────────────────────────────────────────────────────────────────────────

const GF_PRIM_POLY: u16 = 0x11D;

const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_PRIM_POLY;
        }
        i += 1;
    }
    let mut j = 255usize;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();
const GF_EXP: [u8; 512] = GF_TABLES.0;
const GF_LOG: [u8; 256] = GF_TABLES.1;

#[inline]
const fn gf_mul_const(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

#[inline]
const fn gf_inv_const(a: u8) -> u8 {
    if a == 0 {
        0
    } else {
        GF_EXP[255 - GF_LOG[a as usize] as usize]
    }
}

/// Systematic Cauchy parity rows `C[p][j] = inv((8 + p) ^ j)` over `GF(2^8)`.
/// Every square submatrix is guaranteed invertible (MDS property), and rows are
/// independent of actual `k` so partial tail flushes work seamlessly.
const fn build_rs_cauchy_matrix()
-> [[u8; GAME_FEC_MAX_GROUP_SIZE as usize]; GAME_FEC_MAX_RS_PARITY as usize] {
    let mut mat = [[0u8; GAME_FEC_MAX_GROUP_SIZE as usize]; GAME_FEC_MAX_RS_PARITY as usize];
    let mut p = 0usize;
    while p < GAME_FEC_MAX_RS_PARITY as usize {
        let mut j = 0usize;
        while j < GAME_FEC_MAX_GROUP_SIZE as usize {
            let x_xor_y = (GAME_FEC_MAX_GROUP_SIZE + p as u8) ^ (j as u8);
            mat[p][j] = gf_inv_const(x_xor_y);
            j += 1;
        }
        p += 1;
    }
    mat
}

const RS_CAUCHY: [[u8; GAME_FEC_MAX_GROUP_SIZE as usize]; GAME_FEC_MAX_RS_PARITY as usize] =
    build_rs_cauchy_matrix();

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    gf_mul_const(a, b)
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    gf_inv_const(a)
}

#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let log_c = GF_LOG[coeff as usize] as usize;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s != 0 {
            *d ^= GF_EXP[GF_LOG[s as usize] as usize + log_c];
        }
    }
}

/// Invert an `n x n` (`n <= 4`) matrix over `GF(2^8)` using Gauss-Jordan elimination.
fn gf_invert_small_matrix(
    mat: &mut [[u8; GAME_FEC_MAX_RS_PARITY as usize]; GAME_FEC_MAX_RS_PARITY as usize],
    inv: &mut [[u8; GAME_FEC_MAX_RS_PARITY as usize]; GAME_FEC_MAX_RS_PARITY as usize],
    n: usize,
) -> bool {
    for (i, row) in inv.iter_mut().enumerate().take(n) {
        for (j, cell) in row.iter_mut().enumerate().take(n) {
            *cell = u8::from(i == j);
        }
    }

    for col in 0..n {
        let mut pivot_row = None;
        for (r, row) in mat.iter().enumerate().take(n).skip(col) {
            if row[col] != 0 {
                pivot_row = Some(r);
                break;
            }
        }
        let Some(pr) = pivot_row else {
            return false;
        };
        if pr != col {
            mat.swap(col, pr);
            inv.swap(col, pr);
        }
        let pivot_inv = gf_inv(mat[col][col]);
        for j in 0..n {
            mat[col][j] = gf_mul(mat[col][j], pivot_inv);
            inv[col][j] = gf_mul(inv[col][j], pivot_inv);
        }
        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == 0 {
                continue;
            }
            for j in 0..n {
                let m_cj = mat[col][j];
                let i_cj = inv[col][j];
                mat[r][j] ^= gf_mul(factor, m_cj);
                inv[r][j] ^= gf_mul(factor, i_cj);
            }
        }
    }
    true
}

/// Anti-loss redundancy strategy for HarborFabric Game Boost UDP flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GameFecMode {
    /// Pass-through framing only (sequence tracking & telemetry, 0% overhead).
    #[default]
    Off,
    /// Dual-path / staggered 2x packet duplication (`idx = 0` primary, `idx = 1` backup).
    DualDuplicate,
    /// Block XOR single-parity FEC recovering any 1 lost packet per `group_size` (`2..=8`).
    XorParity { group_size: u8 },
    /// UDPspeeder-grade `GF(2^8)` systematic Reed-Solomon FEC recovering ANY `<= r` lost
    /// packets (including consecutive burst losses!) per `k + r` group (`k in 2..=8, r in 1..=4`).
    RsParity { k: u8, r: u8 },
}

impl GameFecMode {
    /// Construct a validated [`GameFecMode::XorParity`] with `group_size` in `2..=8`.
    pub fn xor_parity(group_size: u8) -> Result<Self> {
        let mode = Self::XorParity { group_size };
        mode.validate()?;
        Ok(mode)
    }

    /// Construct a validated [`GameFecMode::RsParity`] with `k` in `2..=8` and `r` in `1..=4`.
    pub fn rs_parity(k: u8, r: u8) -> Result<Self> {
        let mode = Self::RsParity { k, r };
        mode.validate()?;
        Ok(mode)
    }

    /// Validate mode parameters fail-closed.
    pub fn validate(&self) -> Result<()> {
        match *self {
            Self::XorParity { group_size } => {
                if !(GAME_FEC_MIN_GROUP_SIZE..=GAME_FEC_MAX_GROUP_SIZE).contains(&group_size) {
                    bail!(
                        "GameFecMode::XorParity group_size must be in {GAME_FEC_MIN_GROUP_SIZE}..={GAME_FEC_MAX_GROUP_SIZE}, got {group_size}"
                    );
                }
            }
            Self::RsParity { k, r } => {
                if !(GAME_FEC_MIN_GROUP_SIZE..=GAME_FEC_MAX_GROUP_SIZE).contains(&k) {
                    bail!(
                        "GameFecMode::RsParity k must be in {GAME_FEC_MIN_GROUP_SIZE}..={GAME_FEC_MAX_GROUP_SIZE}, got {k}"
                    );
                }
                if !(GAME_FEC_MIN_RS_PARITY..=GAME_FEC_MAX_RS_PARITY).contains(&r) {
                    bail!(
                        "GameFecMode::RsParity r must be in {GAME_FEC_MIN_RS_PARITY}..={GAME_FEC_MAX_RS_PARITY}, got {r}"
                    );
                }
            }
            Self::Off | Self::DualDuplicate => {}
        }
        Ok(())
    }
}

/// Decoded 17-byte `MHG1` wire header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GameFecHeader {
    pub mode: u8,
    pub seq: u32,
    pub group_id: u32,
    pub idx: u8,
    pub k: u8,
    pub payload_len: u16,
}

impl GameFecHeader {
    /// Serialize the 17-byte header into `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&GAME_FEC_MAGIC);
        out.push(self.mode);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.group_id.to_be_bytes());
        out.push(self.idx);
        out.push(self.k);
        out.extend_from_slice(&self.payload_len.to_be_bytes());
    }

    /// Parse and validate a `MHG1` wire frame, returning `(header, payload_slice)`.
    pub fn decode(wire: &[u8]) -> Result<(Self, &[u8])> {
        if wire.len() < GAME_FEC_HEADER_LEN {
            bail!(
                "MHG1 packet too short: {} < {GAME_FEC_HEADER_LEN}",
                wire.len()
            );
        }
        if wire[0..4] != GAME_FEC_MAGIC {
            bail!("invalid MHG1 magic");
        }
        let mode = wire[4];
        let seq = u32::from_be_bytes([wire[5], wire[6], wire[7], wire[8]]);
        let group_id = u32::from_be_bytes([wire[9], wire[10], wire[11], wire[12]]);
        let idx = wire[13];
        let k = wire[14];
        let payload_len = u16::from_be_bytes([wire[15], wire[16]]);
        let expected_total = GAME_FEC_HEADER_LEN + payload_len as usize;
        if wire.len() != expected_total {
            bail!(
                "MHG1 payload length mismatch: wire={} expected={expected_total}",
                wire.len()
            );
        }

        match mode {
            WIRE_MODE_OFF => {
                if k != 1 || idx != 0 || payload_len as usize > MAX_GAME_FEC_PAYLOAD {
                    bail!("invalid Off header fields: idx={idx} k={k} len={payload_len}");
                }
            }
            WIRE_MODE_DUAL_DUP => {
                if k != 2 || idx >= 2 || payload_len as usize > MAX_GAME_FEC_PAYLOAD {
                    bail!("invalid DualDuplicate header fields: idx={idx} k={k} len={payload_len}");
                }
            }
            WIRE_MODE_XOR_DATA => {
                if !(GAME_FEC_MIN_GROUP_SIZE..=GAME_FEC_MAX_GROUP_SIZE).contains(&k)
                    || idx >= k
                    || payload_len as usize > MAX_GAME_FEC_PAYLOAD
                {
                    bail!("invalid XorData header fields: idx={idx} k={k} len={payload_len}");
                }
            }
            WIRE_MODE_XOR_PARITY => {
                if k == 0
                    || k > GAME_FEC_MAX_GROUP_SIZE
                    || idx != k
                    || payload_len < 2
                    || (payload_len as usize) > MAX_GAME_FEC_PAYLOAD + 2
                {
                    bail!("invalid XorParity header fields: idx={idx} k={k} len={payload_len}");
                }
            }
            WIRE_MODE_RS_DATA => {
                if !(GAME_FEC_MIN_GROUP_SIZE..=GAME_FEC_MAX_GROUP_SIZE).contains(&k)
                    || idx >= k
                    || (payload_len as usize) < GAME_RS_SHARD_HEADER_LEN
                    || (payload_len as usize) > MAX_GAME_FEC_PAYLOAD + GAME_RS_SHARD_HEADER_LEN
                {
                    bail!("invalid RsData header fields: idx={idx} k={k} len={payload_len}");
                }
            }
            WIRE_MODE_RS_PARITY => {
                if k == 0
                    || k > GAME_FEC_MAX_GROUP_SIZE
                    || idx < k
                    || idx >= k.saturating_add(GAME_FEC_MAX_RS_PARITY)
                    || (payload_len as usize) < GAME_RS_SHARD_HEADER_LEN
                    || (payload_len as usize) > MAX_GAME_FEC_PAYLOAD + GAME_RS_SHARD_HEADER_LEN
                {
                    bail!("invalid RsParity header fields: idx={idx} k={k} len={payload_len}");
                }
            }
            other => bail!("unsupported MHG1 mode byte: {other}"),
        }

        Ok((
            Self {
                mode,
                seq,
                group_id,
                idx,
                k,
                payload_len,
            },
            &wire[GAME_FEC_HEADER_LEN..],
        ))
    }
}

/// Live Game Boost anti-loss telemetry snapshot exposed to Desktop/Mobile/CLI UI.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GameFecTelemetry {
    /// Original payloads emitted by the sender (0 when receiver-only / unsynchronized).
    pub raw_sent: u64,
    /// Total valid `MHG1` wire datagrams received (including parity and duplicate datagrams).
    pub wire_received: u64,
    /// Distinct original data payloads received directly on the wire (excludes FEC parity and
    /// FEC-only recoveries unless the late original payload also arrived).
    pub original_received: u64,
    /// Distinct original payloads delivered to the application (direct + FEC-recovered).
    pub unique_delivered: u64,
    pub raw_lost: u64,
    pub fec_recovered: u64,
    pub duplicate_dropped: u64,
    /// Packets dropped because their sequence fell behind the 128-packet sliding receive window.
    pub too_old_dropped: u64,
    pub raw_loss_pct: f64,
    pub effective_loss_pct: f64,
    pub rtt_ms: f64,
    pub jitter_ms: f64,
}

/// Stateful sender-side encoder producing `MHG1` UDP datagrams.
#[derive(Debug, Clone)]
pub struct GameFecEncoder {
    mode: GameFecMode,
    next_seq: u32,
    current_group_id: u32,
    group_base_seq: u32,
    group_count: u8,
    xor_len: u16,
    xor_buf: Vec<u8>,
    /// Reusable systematic data shard buffers for zero-allocation `RsParity` parity generation.
    rs_data_bufs: [Vec<u8>; GAME_FEC_MAX_GROUP_SIZE as usize],
    rs_max_len: usize,
    /// Reusable wire frame scratch buffer for zero-allocation hot-path encoding.
    tx_scratch: Vec<u8>,
    /// Reusable parity frame scratch buffer for zero-allocation hot-path encoding.
    parity_scratch: Vec<u8>,
    raw_sent: u64,
    wire_sent: u64,
}

impl GameFecEncoder {
    pub fn new(mode: GameFecMode) -> Result<Self> {
        mode.validate()?;
        Ok(Self {
            mode,
            next_seq: 0,
            current_group_id: 0,
            group_base_seq: 0,
            group_count: 0,
            xor_len: 0,
            xor_buf: Vec::new(),
            rs_data_bufs: Default::default(),
            rs_max_len: 0,
            tx_scratch: Vec::new(),
            parity_scratch: Vec::new(),
            raw_sent: 0,
            wire_sent: 0,
        })
    }

    /// Construct an encoder starting at an arbitrary sequence number (useful for
    /// wrap-around tests and session resumption).
    ///
    /// [`GameFecDecoder`] keys in-flight XOR groups by `(group_id, base_seq)`, so resuming
    /// with a new `initial_seq` against a retained decoder cannot mix stale bytes from an
    /// earlier incomplete group that happened to share `group_id == 0`.
    pub fn with_initial_seq(mode: GameFecMode, initial_seq: u32) -> Result<Self> {
        Self::with_initial_state(mode, initial_seq, 0)
    }

    /// Construct an encoder restoring both `next_seq` and `current_group_id`.
    pub fn with_initial_state(
        mode: GameFecMode,
        initial_seq: u32,
        initial_group_id: u32,
    ) -> Result<Self> {
        let mut enc = Self::new(mode)?;
        enc.next_seq = initial_seq;
        enc.current_group_id = initial_group_id;
        Ok(enc)
    }

    pub fn mode(&self) -> GameFecMode {
        self.mode
    }

    pub fn raw_sent(&self) -> u64 {
        self.raw_sent
    }

    pub fn wire_sent(&self) -> u64 {
        self.wire_sent
    }

    /// Returns `true` when an `XorParity` or `RsParity` group currently holds at least one
    /// un-flushed data packet.
    pub fn has_pending_fec_group(&self) -> bool {
        matches!(
            self.mode,
            GameFecMode::XorParity { .. } | GameFecMode::RsParity { .. }
        ) && self.group_count > 0
    }

    /// Returns `true` when an `XorParity` group currently holds at least one un-flushed data packet.
    pub fn has_pending_xor_group(&self) -> bool {
        self.has_pending_fec_group()
    }

    /// Number of data packets currently accumulated in the pending FEC group.
    pub fn pending_xor_group_count(&self) -> u8 {
        self.group_count
    }

    /// Base sequence number of the active pending FEC group.
    pub fn current_group_base_seq(&self) -> u32 {
        self.group_base_seq
    }

    /// Discard any un-flushed partial XOR/RS group without emitting parity frames.
    /// Keeps `next_seq` immediately after the last actually transmitted packet (zero gaps).
    pub fn discard_pending_group(&mut self) {
        if self.group_count > 0 {
            self.reset_current_group();
        }
    }

    /// Switch mode dynamically, flushing any pending partial XOR/RS parity packets first
    /// (suppressing wasteful singleton parity). Returns all flushed parity datagrams.
    pub fn set_mode_flushing(&mut self, mode: GameFecMode) -> Result<Vec<Vec<u8>>> {
        mode.validate()?;
        let flushed = self.flush_parities_checked(false);
        self.mode = mode;
        Ok(flushed)
    }

    /// Switch mode dynamically, flushing any pending partial XOR parity packet first
    /// (suppressing wasteful singleton parity in normal XOR mode).
    pub fn set_mode(&mut self, mode: GameFecMode) -> Result<Option<Vec<u8>>> {
        Ok(self.set_mode_flushing(mode)?.into_iter().next())
    }

    /// Zero-allocation hot-path encoder emitting `1..=5` `MHG1` wire frames via `emit`
    /// using internal reusable scratch buffers.
    pub fn encode_into(&mut self, payload: &[u8], mut emit: impl FnMut(&[u8])) -> Result<()> {
        if payload.len() > MAX_GAME_FEC_PAYLOAD {
            bail!(
                "game UDP payload {} exceeds MAX_GAME_FEC_PAYLOAD ({MAX_GAME_FEC_PAYLOAD})",
                payload.len()
            );
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.raw_sent = self.raw_sent.saturating_add(1);

        let emitted: u64 = match self.mode {
            GameFecMode::Off => {
                pack_frame_into(
                    &mut self.tx_scratch,
                    GameFecHeader {
                        mode: WIRE_MODE_OFF,
                        seq,
                        group_id: seq,
                        idx: 0,
                        k: 1,
                        payload_len: payload.len() as u16,
                    },
                    payload,
                );
                emit(&self.tx_scratch);
                1
            }
            GameFecMode::DualDuplicate => {
                pack_frame_into(
                    &mut self.tx_scratch,
                    GameFecHeader {
                        mode: WIRE_MODE_DUAL_DUP,
                        seq,
                        group_id: seq,
                        idx: 0,
                        k: 2,
                        payload_len: payload.len() as u16,
                    },
                    payload,
                );
                emit(&self.tx_scratch);
                // Flip `idx` byte in place (offset 13) for the second copy — zero extra copy!
                self.tx_scratch[13] = 1;
                emit(&self.tx_scratch);
                2
            }
            GameFecMode::XorParity { group_size } => {
                if self.group_count == 0 {
                    self.group_base_seq = seq;
                    self.xor_len = 0;
                    self.xor_buf.clear();
                }
                let idx = self.group_count;
                let group_id = self.current_group_id;

                pack_frame_into(
                    &mut self.tx_scratch,
                    GameFecHeader {
                        mode: WIRE_MODE_XOR_DATA,
                        seq,
                        group_id,
                        idx,
                        k: group_size,
                        payload_len: payload.len() as u16,
                    },
                    payload,
                );
                emit(&self.tx_scratch);
                let mut count = 1u64;

                self.xor_len ^= payload.len() as u16;
                if self.xor_buf.len() < payload.len() {
                    self.xor_buf.resize(payload.len(), 0);
                }
                for (dst, &src) in self.xor_buf.iter_mut().zip(payload.iter()) {
                    *dst ^= src;
                }
                self.group_count += 1;

                if self.group_count == group_size && self.build_xor_parity_into_scratch_and_reset()
                {
                    emit(&self.parity_scratch);
                    count += 1;
                }
                count
            }
            GameFecMode::RsParity { k, r } => {
                if self.group_count == 0 {
                    self.group_base_seq = seq;
                    self.rs_max_len = 0;
                }
                let idx = self.group_count;
                let group_id = self.current_group_id;
                let orig_len = payload.len() as u16;
                let crc = rs_shard_crc32(orig_len, payload);

                // Frame systematic RS data shard as `[orig_len: u16 BE][crc32: u32 BE][payload]`
                // so both direct delivery and RS parity recovery authenticate every byte.
                let slot = &mut self.rs_data_bufs[idx as usize];
                slot.clear();
                slot.reserve(GAME_RS_SHARD_HEADER_LEN + payload.len());
                slot.extend_from_slice(&orig_len.to_be_bytes());
                slot.extend_from_slice(&crc.to_be_bytes());
                slot.extend_from_slice(payload);
                self.rs_max_len = self.rs_max_len.max(payload.len());

                pack_frame_into(
                    &mut self.tx_scratch,
                    GameFecHeader {
                        mode: WIRE_MODE_RS_DATA,
                        seq,
                        group_id,
                        idx,
                        k,
                        payload_len: slot.len() as u16,
                    },
                    slot,
                );
                emit(&self.tx_scratch);
                let mut count = 1u64;

                self.group_count += 1;

                if self.group_count == k {
                    count += self.emit_rs_parities_and_reset(r, &mut emit);
                }
                count
            }
        };

        self.wire_sent = self.wire_sent.saturating_add(emitted);
        Ok(())
    }

    /// Encode one raw game UDP payload into `1..=5` `MHG1` wire datagrams.
    ///
    /// - `Off` -> 1 datagram.
    /// - `DualDuplicate` -> 2 datagrams (`idx=0` primary path, `idx=1` backup/staggered path).
    /// - `XorParity { group_size }` -> 1 data datagram, plus 1 parity datagram whenever the
    ///   `group_size`-th packet completes the group.
    /// - `RsParity { k, r }` -> 1 data datagram, plus `r` Cauchy RS parity datagrams whenever
    ///   the `k`-th packet completes the group.
    pub fn encode_packet(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(5);
        self.encode_into(payload, |frame| out.push(frame.to_vec()))?;
        Ok(out)
    }

    /// Zero-allocation partial group flush for the 10 ms tail timer.
    ///
    /// In normal XOR/RS mode (`allow_singleton == false`), suppresses singleton parity
    /// (`group_count == 1`) so a 10 ms tail timer on 60 Hz traffic does NOT degenerate into
    /// 100% overhead delayed duplication; the stale singleton group is cleanly reset without
    /// emitting parity frames. Pass `allow_singleton == true` only when explicit delayed
    /// duplication is requested.
    ///
    /// Returns `true` if one or more parity datagrams were emitted.
    pub fn flush_parity_into(
        &mut self,
        allow_singleton: bool,
        mut emit: impl FnMut(&[u8]),
    ) -> bool {
        if self.group_count == 0 {
            return false;
        }
        match self.mode {
            GameFecMode::XorParity { .. } => {
                if self.group_count == 1 && !allow_singleton {
                    self.reset_current_group();
                    return false;
                }
                if self.build_xor_parity_into_scratch_and_reset() {
                    self.wire_sent = self.wire_sent.saturating_add(1);
                    emit(&self.parity_scratch);
                    true
                } else {
                    false
                }
            }
            GameFecMode::RsParity { r, .. } => {
                if self.group_count == 1 && !allow_singleton {
                    self.reset_current_group();
                    return false;
                }
                let emitted = self.emit_rs_parities_and_reset(r, &mut emit);
                self.wire_sent = self.wire_sent.saturating_add(emitted);
                emitted > 0
            }
            GameFecMode::Off | GameFecMode::DualDuplicate => false,
        }
    }

    /// Flush all partial in-flight XOR/RS parity datagrams early.
    pub fn flush_parities_checked(&mut self, allow_singleton: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.flush_parity_into(allow_singleton, |frame| {
            out.push(frame.to_vec());
        });
        out
    }

    /// Flush a partial in-flight `XorParity` group early, controlling whether singleton
    /// parity (`group_count == 1`) is permitted.
    pub fn flush_parity_checked(&mut self, allow_singleton: bool) -> Option<Vec<u8>> {
        self.flush_parities_checked(allow_singleton)
            .into_iter()
            .next()
    }

    /// Flush a partial in-flight `XorParity` group early (e.g. on a 10 ms tail timer)
    /// in normal XOR mode (`allow_singleton == false`), suppressing wasteful singleton parity.
    pub fn flush_parity(&mut self) -> Option<Vec<u8>> {
        self.flush_parity_checked(false)
    }

    fn reset_current_group(&mut self) {
        self.current_group_id = self.current_group_id.wrapping_add(1);
        self.group_count = 0;
        self.xor_len = 0;
        self.xor_buf.clear();
        self.rs_max_len = 0;
    }

    fn build_xor_parity_into_scratch_and_reset(&mut self) -> bool {
        if self.group_count == 0 {
            return false;
        }
        let actual_k = self.group_count;
        let parity_payload_len = 2 + self.xor_buf.len();
        self.parity_scratch.clear();
        self.parity_scratch
            .reserve(GAME_FEC_HEADER_LEN + parity_payload_len);
        GameFecHeader {
            mode: WIRE_MODE_XOR_PARITY,
            seq: self.group_base_seq,
            group_id: self.current_group_id,
            idx: actual_k,
            k: actual_k,
            payload_len: parity_payload_len as u16,
        }
        .encode(&mut self.parity_scratch);
        self.parity_scratch
            .extend_from_slice(&self.xor_len.to_be_bytes());
        self.parity_scratch.extend_from_slice(&self.xor_buf);

        self.reset_current_group();
        true
    }

    fn emit_rs_parities_and_reset(&mut self, r: u8, emit: &mut impl FnMut(&[u8])) -> u64 {
        if self.group_count == 0 {
            return 0;
        }
        let actual_k = self.group_count;
        let shard_len = GAME_RS_SHARD_HEADER_LEN + self.rs_max_len;
        let total_frame_len = GAME_FEC_HEADER_LEN + shard_len;
        let base_seq = self.group_base_seq;
        let group_id = self.current_group_id;

        for p in 0..r {
            self.parity_scratch.clear();
            self.parity_scratch.reserve(total_frame_len);
            GameFecHeader {
                mode: WIRE_MODE_RS_PARITY,
                seq: base_seq,
                group_id,
                idx: actual_k + p,
                k: actual_k,
                payload_len: shard_len as u16,
            }
            .encode(&mut self.parity_scratch);
            self.parity_scratch.resize(total_frame_len, 0);
            let out_shard = &mut self.parity_scratch[GAME_FEC_HEADER_LEN..];

            for (j, &coeff) in RS_CAUCHY[p as usize]
                .iter()
                .enumerate()
                .take(actual_k as usize)
            {
                let shard = &self.rs_data_bufs[j];
                gf_mul_add_slice(&mut out_shard[..shard.len()], shard, coeff);
            }
            emit(&self.parity_scratch);
        }

        self.reset_current_group();
        r as u64
    }
}

fn pack_frame_into(buf: &mut Vec<u8>, hdr: GameFecHeader, payload: &[u8]) {
    buf.clear();
    buf.reserve(GAME_FEC_HEADER_LEN + payload.len());
    hdr.encode(buf);
    buf.extend_from_slice(payload);
}

/// One original or FEC-recovered game UDP payload ready to hand to the socket/TUN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedGamePacket {
    pub seq: u32,
    pub payload: Vec<u8>,
    pub recovered_by_fec: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InsertOrigin {
    PrimaryData,
    DualBackup,
    FecRecovered,
}

/// Wrap-safe 128-packet `u32` sequence deduplication sliding window.
#[derive(Debug, Clone, Default)]
struct SeqDedupWindow {
    highest_seq: Option<u32>,
    /// Earliest observed sequence while `expected_span < DEDUP_WINDOW_SIZE`, allowing
    /// initial out-of-order arrivals to extend `expected_span` backward cleanly.
    earliest_seq: Option<u32>,
    /// Bit `0` corresponds to `highest_seq`; bit `d` corresponds to `highest_seq - d`.
    bitmap: u128,
    /// Bit `d` is set if `highest_seq - d` was initially delivered via `DualDuplicate`
    /// backup path (`idx == 1`) before primary (`idx == 0`) arrived (reordering correction).
    dual_backup_only: u128,
    /// Bit `d` is set if `highest_seq - d` was initially delivered via XOR parity recovery
    /// before its late original `XorData` packet arrived (reordering correction).
    xor_recovered_only: u128,
    /// Total monotonic span observed (`highest - earliest + 1`, wrap-safe).
    expected_span: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DedupOutcome {
    AcceptedNew,
    Duplicate {
        was_dual_backup_only: bool,
        was_xor_recovered_only: bool,
    },
    TooOld,
}

impl SeqDedupWindow {
    fn highest_seq(&self) -> Option<u32> {
        self.highest_seq
    }

    fn check_and_insert(&mut self, seq: u32, origin: InsertOrigin) -> DedupOutcome {
        let is_dual_backup = origin == InsertOrigin::DualBackup;
        let is_xor_recovered = origin == InsertOrigin::FecRecovered;
        let is_primary = origin == InsertOrigin::PrimaryData;

        let Some(highest) = self.highest_seq else {
            self.highest_seq = Some(seq);
            self.earliest_seq = Some(seq);
            self.bitmap = 1;
            self.dual_backup_only = if is_dual_backup { 1 } else { 0 };
            self.xor_recovered_only = if is_xor_recovered { 1 } else { 0 };
            self.expected_span = 1;
            return DedupOutcome::AcceptedNew;
        };

        let diff = seq.wrapping_sub(highest) as i32;
        if diff == 0 {
            let was_backup = (self.dual_backup_only & 1) != 0;
            let was_xor = (self.xor_recovered_only & 1) != 0;
            if is_primary {
                self.dual_backup_only &= !1;
                self.xor_recovered_only &= !1;
            }
            return DedupOutcome::Duplicate {
                was_dual_backup_only: was_backup,
                was_xor_recovered_only: was_xor,
            };
        }

        if diff > 0 {
            let shift = diff as u32;
            self.expected_span = self.expected_span.saturating_add(shift as u64);
            if shift >= DEDUP_WINDOW_SIZE as u32 {
                self.bitmap = 1;
                self.dual_backup_only = if is_dual_backup { 1 } else { 0 };
                self.xor_recovered_only = if is_xor_recovered { 1 } else { 0 };
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
                self.dual_backup_only =
                    (self.dual_backup_only << shift) | if is_dual_backup { 1 } else { 0 };
                self.xor_recovered_only =
                    (self.xor_recovered_only << shift) | if is_xor_recovered { 1 } else { 0 };
            }
            self.highest_seq = Some(seq);
            return DedupOutcome::AcceptedNew;
        }

        // diff < 0 -> older than highest_seq
        let age = diff.unsigned_abs();
        if age >= DEDUP_WINDOW_SIZE as u32 {
            return DedupOutcome::TooOld;
        }
        let mask = 1u128 << age;
        if (self.bitmap & mask) != 0 {
            let was_backup = (self.dual_backup_only & mask) != 0;
            let was_xor = (self.xor_recovered_only & mask) != 0;
            if is_primary {
                self.dual_backup_only &= !mask;
                self.xor_recovered_only &= !mask;
            }
            return DedupOutcome::Duplicate {
                was_dual_backup_only: was_backup,
                was_xor_recovered_only: was_xor,
            };
        }

        self.bitmap |= mask;
        if is_dual_backup {
            self.dual_backup_only |= mask;
        } else if is_xor_recovered {
            self.xor_recovered_only |= mask;
        }

        // Extend observed span backward if an earlier reordered sequence arrives within
        // the active reorder window before the previously earliest observed sequence.
        if self.expected_span < DEDUP_WINDOW_SIZE as u64
            && let Some(earliest) = self.earliest_seq
        {
            let before_earliest = earliest.wrapping_sub(seq) as i32;
            if before_earliest > 0 {
                self.earliest_seq = Some(seq);
                self.expected_span = self.expected_span.saturating_add(before_earliest as u64);
            }
        }
        DedupOutcome::AcceptedNew
    }
}

type RecoveryOutcome = Option<(Vec<(u32, Vec<u8>)>, usize)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FecGroupKind {
    Xor,
    Rs,
}

#[derive(Debug, Clone)]
struct FecGroupSlot {
    kind: FecGroupKind,
    group_id: u32,
    base_seq: u32,
    expected_k: u8,
    k_authoritative: bool,
    created_at_ms: u64,
    buffered_bytes: usize,
    data: [Option<Vec<u8>>; GAME_FEC_MAX_GROUP_SIZE as usize],
    xor_parity: Option<(u16, Vec<u8>)>,
    rs_parity: [Option<Vec<u8>>; GAME_FEC_MAX_RS_PARITY as usize],
    recovered: bool,
}

impl FecGroupSlot {
    fn new(
        kind: FecGroupKind,
        group_id: u32,
        base_seq: u32,
        expected_k: u8,
        created_at_ms: u64,
    ) -> Self {
        Self {
            kind,
            group_id,
            base_seq,
            expected_k,
            k_authoritative: false,
            created_at_ms,
            buffered_bytes: 0,
            data: Default::default(),
            xor_parity: None,
            rs_parity: Default::default(),
            recovered: false,
        }
    }

    fn matches(&self, kind: FecGroupKind, group_id: u32, base_seq: u32) -> bool {
        self.kind == kind && self.group_id == group_id && self.base_seq == base_seq
    }

    fn data_insert_needed(&self, idx: usize, payload_len: usize) -> usize {
        if self.recovered || self.data[idx].is_some() {
            0
        } else {
            payload_len
        }
    }

    fn insert_data(&mut self, idx: usize, payload: &[u8]) -> usize {
        if self.recovered || self.data[idx].is_some() {
            return 0;
        }
        let added = payload.len();
        self.data[idx] = Some(payload.to_vec());
        self.buffered_bytes = self.buffered_bytes.saturating_add(added);
        added
    }

    fn xor_parity_delta(&self, new_len: usize) -> isize {
        if self.recovered {
            return 0;
        }
        let old_len = self.xor_parity.as_ref().map_or(0, |(_, b)| b.len());
        (new_len as isize) - (old_len as isize)
    }

    fn set_xor_parity(&mut self, xor_len: u16, xor_bytes: Vec<u8>) -> isize {
        if self.recovered {
            return 0;
        }
        let old_len = self.xor_parity.as_ref().map_or(0, |(_, b)| b.len());
        let new_len = xor_bytes.len();
        self.xor_parity = Some((xor_len, xor_bytes));
        self.buffered_bytes = self
            .buffered_bytes
            .saturating_sub(old_len)
            .saturating_add(new_len);
        (new_len as isize) - (old_len as isize)
    }

    fn rs_parity_delta(&self, p: usize, new_len: usize) -> isize {
        if self.recovered || self.rs_parity[p].is_some() {
            return 0;
        }
        new_len as isize
    }

    fn set_rs_parity(&mut self, p: usize, parity_bytes: Vec<u8>) -> usize {
        if self.recovered || self.rs_parity[p].is_some() {
            return 0;
        }
        let added = parity_bytes.len();
        self.rs_parity[p] = Some(parity_bytes);
        self.buffered_bytes = self.buffered_bytes.saturating_add(added);
        added
    }

    fn clear_buffers(&mut self) -> usize {
        let freed = self.buffered_bytes;
        for slot in &mut self.data {
            *slot = None;
        }
        self.xor_parity = None;
        for slot in &mut self.rs_parity {
            *slot = None;
        }
        self.buffered_bytes = 0;
        freed
    }

    /// Attempt to recover missing packets in `0..self.expected_k`.
    /// When the group completes or recovers, clears all retained buffers immediately and returns
    /// `(recovered_packets, freed_bytes)`.
    fn try_recover(&mut self) -> RecoveryOutcome {
        if self.recovered {
            return None;
        }
        match self.kind {
            FecGroupKind::Xor => self.try_recover_xor(),
            FecGroupKind::Rs => self.try_recover_rs(),
        }
    }

    fn try_recover_xor(&mut self) -> RecoveryOutcome {
        let k = self.expected_k as usize;
        if k == 0 || k > GAME_FEC_MAX_GROUP_SIZE as usize {
            return None;
        }

        let mut missing_idx: Option<usize> = None;
        for i in 0..k {
            if self.data[i].is_none() {
                if missing_idx.is_some() {
                    // 2+ packets missing -> single-parity XOR cannot recover yet.
                    return None;
                }
                missing_idx = Some(i);
            }
        }

        let Some(missing) = missing_idx else {
            // All `k` data packets arrived directly — release buffered payloads immediately.
            self.recovered = true;
            let freed = self.clear_buffers();
            return Some((Vec::new(), freed));
        };

        let (xor_len, xor_bytes) = self.xor_parity.as_ref()?;
        let base_seq = self.base_seq;

        let mut rec_len = *xor_len;
        for (i, slot) in self.data[..k].iter().enumerate() {
            if i == missing {
                continue;
            }
            if let Some(pkt) = slot {
                rec_len ^= pkt.len() as u16;
            }
        }

        let rec_len_usize = rec_len as usize;
        if rec_len_usize > MAX_GAME_FEC_PAYLOAD || rec_len_usize > xor_bytes.len() {
            // Corrupted parity / length mismatch -> reject cleanly and free buffers.
            self.recovered = true;
            let freed = self.clear_buffers();
            return Some((Vec::new(), freed));
        }

        let mut recovered = xor_bytes[..rec_len_usize].to_vec();
        for (i, slot) in self.data[..k].iter().enumerate() {
            if i == missing {
                continue;
            }
            if let Some(pkt) = slot {
                let n = pkt.len().min(rec_len_usize);
                for (dst, &src) in recovered[..n].iter_mut().zip(pkt[..n].iter()) {
                    *dst ^= src;
                }
            }
        }

        self.recovered = true;
        let freed = self.clear_buffers();
        Some((vec![(base_seq.wrapping_add(missing as u32), recovered)], freed))
    }

    fn try_recover_rs_subset(
        &self,
        k: usize,
        missing: &[usize],
        chosen_p: &[usize],
    ) -> Option<Vec<(u32, Vec<u8>)>> {
        let e = missing.len();
        debug_assert_eq!(e, chosen_p.len());
        let shard_len = self.rs_parity[chosen_p[0]].as_ref()?.len();
        if !(GAME_RS_SHARD_HEADER_LEN..=MAX_GAME_FEC_PAYLOAD + GAME_RS_SHARD_HEADER_LEN)
            .contains(&shard_len)
        {
            return None;
        }
        for &p in &chosen_p[1..] {
            if self.rs_parity[p].as_ref().is_none_or(|b| b.len() != shard_len) {
                return None;
            }
        }
        for slot in &self.data[..k] {
            if let Some(shard) = slot
                && shard.len() > shard_len
            {
                return None;
            }
        }

        // Subtract known verified systematic data shards from chosen parity shards:
        // RHS[a] = P_{p_a} ^ sum_{j present} C[p_a][j] * D_j
        let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(e);
        for &p in chosen_p {
            let mut row = self.rs_parity[p].as_ref()?.clone();
            for (j, slot) in self.data[..k].iter().enumerate() {
                if let Some(shard) = slot {
                    let coeff = RS_CAUCHY[p][j];
                    gf_mul_add_slice(&mut row[..shard.len()], shard, coeff);
                }
            }
            rhs.push(row);
        }

        // Invert the e x e Cauchy submatrix A[a][b] = C[chosen_p[a]][missing[b]].
        let mut mat = [[0u8; GAME_FEC_MAX_RS_PARITY as usize]; GAME_FEC_MAX_RS_PARITY as usize];
        let mut inv = [[0u8; GAME_FEC_MAX_RS_PARITY as usize]; GAME_FEC_MAX_RS_PARITY as usize];
        for a in 0..e {
            for b in 0..e {
                mat[a][b] = RS_CAUCHY[chosen_p[a]][missing[b]];
            }
        }
        if !gf_invert_small_matrix(&mut mat, &mut inv, e) {
            return None;
        }

        let base_seq = self.base_seq;
        let mut recovered_pkts = Vec::with_capacity(e);
        let mut shard_scratch = vec![0u8; shard_len];
        for (b, &m_idx) in missing.iter().enumerate() {
            shard_scratch.fill(0);
            for (a, rhs_row) in rhs.iter().enumerate() {
                gf_mul_add_slice(&mut shard_scratch, rhs_row, inv[b][a]);
            }
            let orig_len = u16::from_be_bytes([shard_scratch[0], shard_scratch[1]]) as usize;
            let rec_crc = u32::from_be_bytes([
                shard_scratch[2],
                shard_scratch[3],
                shard_scratch[4],
                shard_scratch[5],
            ]);
            if orig_len > MAX_GAME_FEC_PAYLOAD || GAME_RS_SHARD_HEADER_LEN + orig_len > shard_len {
                return None;
            }
            let payload_end = GAME_RS_SHARD_HEADER_LEN + orig_len;
            // Verify zero-padding bytes and embedded IEEE CRC-32 fail-closed before delivery!
            if shard_scratch[payload_end..].iter().any(|&byte| byte != 0) {
                return None;
            }
            let payload_slice = &shard_scratch[GAME_RS_SHARD_HEADER_LEN..payload_end];
            if rs_shard_crc32(orig_len as u16, payload_slice) != rec_crc {
                return None;
            }
            recovered_pkts.push((
                base_seq.wrapping_add(m_idx as u32),
                payload_slice.to_vec(),
            ));
        }
        Some(recovered_pkts)
    }

    fn try_recover_rs(&mut self) -> RecoveryOutcome {
        let k = self.expected_k as usize;
        if k == 0 || k > GAME_FEC_MAX_GROUP_SIZE as usize {
            return None;
        }

        let mut missing = [0usize; GAME_FEC_MAX_GROUP_SIZE as usize];
        let mut missing_count = 0usize;
        for i in 0..k {
            if self.data[i].is_none() {
                missing[missing_count] = i;
                missing_count += 1;
            }
        }

        if missing_count == 0 {
            self.recovered = true;
            let freed = self.clear_buffers();
            return Some((Vec::new(), freed));
        }

        let mut avail_p = [0usize; GAME_FEC_MAX_RS_PARITY as usize];
        let mut avail_p_count = 0usize;
        for p in 0..GAME_FEC_MAX_RS_PARITY as usize {
            if self.rs_parity[p].is_some() {
                avail_p[avail_p_count] = p;
                avail_p_count += 1;
            }
        }

        if avail_p_count < missing_count {
            return None;
        }

        let e = missing_count;
        let miss_slice = &missing[..e];
        let avail_slice = &avail_p[..avail_p_count];

        // Enumerate all size-e subsets of available parity shards (at most C(4, 2) = 6).
        // Any corrupted parity fails embedded IEEE CRC-32 verification and is cleanly skipped!
        let mut verified: Option<Vec<(u32, Vec<u8>)>> = None;
        match e {
            1 => {
                for &p0 in avail_slice {
                    if let Some(pkts) = self.try_recover_rs_subset(k, miss_slice, &[p0]) {
                        verified = Some(pkts);
                        break;
                    }
                }
            }
            2 => {
                'outer2: for i in 0..avail_slice.len() {
                    for j in (i + 1)..avail_slice.len() {
                        if let Some(pkts) = self.try_recover_rs_subset(
                            k,
                            miss_slice,
                            &[avail_slice[i], avail_slice[j]],
                        ) {
                            verified = Some(pkts);
                            break 'outer2;
                        }
                    }
                }
            }
            3 => {
                'outer3: for i in 0..avail_slice.len() {
                    for j in (i + 1)..avail_slice.len() {
                        for m in (j + 1)..avail_slice.len() {
                            if let Some(pkts) = self.try_recover_rs_subset(
                                k,
                                miss_slice,
                                &[avail_slice[i], avail_slice[j], avail_slice[m]],
                            ) {
                                verified = Some(pkts);
                                break 'outer3;
                            }
                        }
                    }
                }
            }
            4 => {
                verified = self.try_recover_rs_subset(k, miss_slice, avail_slice);
            }
            _ => return None,
        }

        let recovered_pkts = verified?;
        self.recovered = true;
        let freed = self.clear_buffers();
        Some((recovered_pkts, freed))
    }
}

/// Bounded, wrap-safe receiver-side decoder & telemetry tracker for `MHG1` packets.
#[derive(Debug, Clone)]
pub struct GameFecDecoder {
    dedup: SeqDedupWindow,
    groups: VecDeque<FecGroupSlot>,
    buffered_bytes: usize,
    max_buffered_bytes: usize,
    max_group_age_ms: Option<u64>,
    wire_received: u64,
    raw_unique_received: u64,
    unique_delivered: u64,
    fec_recovered: u64,
    duplicate_dropped: u64,
    too_old_dropped: u64,
    last_rtt_ms: Option<f64>,
    rtt_ms: f64,
    jitter_ms: f64,
}

impl Default for GameFecDecoder {
    fn default() -> Self {
        Self {
            dedup: SeqDedupWindow::default(),
            groups: VecDeque::new(),
            buffered_bytes: 0,
            max_buffered_bytes: MAX_DECODER_BUFFERED_BYTES,
            max_group_age_ms: None,
            wire_received: 0,
            raw_unique_received: 0,
            unique_delivered: 0,
            fec_recovered: 0,
            duplicate_dropped: 0,
            too_old_dropped: 0,
            last_rtt_ms: None,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
        }
    }
}

impl GameFecDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a decoder with a custom payload byte budget (clamped `<= MAX_DECODER_BUFFERED_BYTES`).
    pub fn with_max_buffered_bytes(max_buffered_bytes: usize) -> Self {
        Self {
            max_buffered_bytes: max_buffered_bytes.min(MAX_DECODER_BUFFERED_BYTES),
            ..Self::default()
        }
    }

    /// Construct a decoder enforcing BOTH a strict payload byte ceiling AND inline
    /// per-packet group expiry (`max_group_age_ms`).
    pub fn with_limits(max_buffered_bytes: usize, max_group_age_ms: u64) -> Self {
        Self {
            max_buffered_bytes: max_buffered_bytes.min(MAX_DECODER_BUFFERED_BYTES),
            max_group_age_ms: Some(max_group_age_ms),
            ..Self::default()
        }
    }

    /// Configure inline per-packet stale group expiry (`None` disables inline auto-expiry).
    pub fn set_max_group_age_ms(&mut self, max_group_age_ms: Option<u64>) {
        self.max_group_age_ms = max_group_age_ms;
    }

    /// Configured hard per-decoder payload byte ceiling.
    pub fn max_buffered_bytes(&self) -> usize {
        self.max_buffered_bytes
    }

    /// Highest accepted sequence number in the wrap-safe deduplication window.
    pub fn highest_seen_seq(&self) -> Option<u32> {
        self.dedup.highest_seq()
    }

    /// Number of currently buffered FEC groups (always `<= MAX_IN_FLIGHT_FEC_GROUPS`).
    pub fn in_flight_groups(&self) -> usize {
        self.groups.len()
    }

    /// Total buffered payload/parity bytes currently retained across all in-flight FEC groups
    /// (strictly `<= self.max_buffered_bytes()`).
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Evict the oldest buffered group (if any) and return the number of bytes freed.
    pub fn evict_oldest_group(&mut self) -> usize {
        if let Some(removed) = self.groups.pop_front() {
            let freed = removed.buffered_bytes;
            self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
            freed
        } else {
            0
        }
    }

    /// Expire and evict any in-flight FEC groups whose age (`now_ms - created_at_ms`)
    /// is at least `max_age_ms`. Returns the number of evicted groups.
    pub fn expire_stale_groups(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        if self.groups.is_empty() {
            return 0;
        }
        let mut expired = 0usize;
        let mut kept = VecDeque::with_capacity(self.groups.len());
        while let Some(slot) = self.groups.pop_front() {
            if now_ms.saturating_sub(slot.created_at_ms) >= max_age_ms {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(slot.buffered_bytes);
                expired += 1;
            } else {
                kept.push_back(slot);
            }
        }
        self.groups = kept;
        expired
    }

    /// Feed an RTT measurement (ms) to update smoothed RTT and RFC 3550 EWMA jitter.
    pub fn record_rtt_sample(&mut self, sample_ms: f64) {
        if !sample_ms.is_finite() || sample_ms < 0.0 {
            return;
        }
        if let Some(prev) = self.last_rtt_ms {
            let delta = (sample_ms - prev).abs();
            self.jitter_ms += (delta - self.jitter_ms) / 16.0;
            self.rtt_ms = self.rtt_ms * 0.875 + sample_ms * 0.125;
        } else {
            self.rtt_ms = sample_ms;
            self.jitter_ms = 0.0;
        }
        self.last_rtt_ms = Some(sample_ms);
    }

    /// Decode one received `MHG1` wire datagram using the monotonic internal clock.
    ///
    /// Returns `0`, `1`, or `2` [`DecodedGamePacket`]s (e.g., when a data packet both
    /// delivers itself immediately AND completes an out-of-order XOR recovery for a
    /// sibling lost packet in the same group).
    pub fn decode_packet(&mut self, wire: &[u8]) -> Result<Vec<DecodedGamePacket>> {
        self.decode_packet_at(wire, monotonic_ms())
    }

    /// Decode one received `MHG1` wire datagram recording explicit monotonic timestamp `now_ms`
    /// on newly created FEC groups, enforcing inline stale-group expiry (if configured) and
    /// strict `max_buffered_bytes` bounds.
    pub fn decode_packet_at(
        &mut self,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<Vec<DecodedGamePacket>> {
        self.decode_packet_at_with_budget(wire, now_ms, |_| true)
    }

    /// Decode one received `MHG1` wire datagram with an external atomic byte-budget hook
    /// (`delta > 0` requests reservation and returns `false` if global budget cannot be acquired;
    /// `delta < 0` releases bytes freed by eviction, expiry, or completed recovery).
    ///
    /// Systematic data packets are ALWAYS delivered even when local or global FEC buffer ceilings
    /// prevent retaining packets for future FEC recovery!
    pub fn decode_packet_at_with_budget<F>(
        &mut self,
        wire: &[u8],
        now_ms: u64,
        mut budget_hook: F,
    ) -> Result<Vec<DecodedGamePacket>>
    where
        F: FnMut(isize) -> bool,
    {
        // Inline group expiry BEFORE lookup, insertion, or recovery (P1 #4).
        if let Some(max_age) = self.max_group_age_ms
            && !self.groups.is_empty()
        {
            let before_bytes = self.buffered_bytes;
            let _ = self.expire_stale_groups(now_ms, max_age);
            let freed = before_bytes.saturating_sub(self.buffered_bytes);
            if freed > 0 {
                let _ = budget_hook(-(freed as isize));
            }
        }

        let (hdr, payload) = GameFecHeader::decode(wire)?;
        // For systematic `RsData` shards, authenticate the embedded 6-byte `[orig_len][crc32]`
        // header BEFORE updating counters, deduplication state, or FEC recovery buffers!
        // A corrupted `RsData` shard is cleanly rejected as an erasure so RS parity can still
        // recover the original payload without poisoning sibling group recovery.
        let deliver_payload: &[u8] = if hdr.mode == WIRE_MODE_RS_DATA {
            let orig_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            let wire_crc =
                u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
            let raw = &payload[GAME_RS_SHARD_HEADER_LEN..];
            if orig_len != raw.len() || rs_shard_crc32(orig_len as u16, raw) != wire_crc {
                bail!("corrupted MHG1 RsData shard rejected (len/CRC32 mismatch)");
            }
            raw
        } else {
            payload
        };

        self.wire_received = self.wire_received.saturating_add(1);
        let mut delivered = Vec::new();

        match hdr.mode {
            WIRE_MODE_OFF => match self.dedup.check_and_insert(hdr.seq, InsertOrigin::PrimaryData) {
                DedupOutcome::AcceptedNew => {
                    self.raw_unique_received = self.raw_unique_received.saturating_add(1);
                    self.unique_delivered = self.unique_delivered.saturating_add(1);
                    delivered.push(DecodedGamePacket {
                        seq: hdr.seq,
                        payload: payload.to_vec(),
                        recovered_by_fec: false,
                    });
                }
                DedupOutcome::Duplicate {
                    was_dual_backup_only,
                    was_xor_recovered_only,
                } => {
                    if was_dual_backup_only || was_xor_recovered_only {
                        self.fec_recovered = self.fec_recovered.saturating_sub(1);
                        self.raw_unique_received = self.raw_unique_received.saturating_add(1);
                    }
                    self.duplicate_dropped = self.duplicate_dropped.saturating_add(1);
                }
                DedupOutcome::TooOld => {
                    self.too_old_dropped = self.too_old_dropped.saturating_add(1);
                }
            },
            WIRE_MODE_DUAL_DUP => {
                let is_backup = hdr.idx != 0;
                let origin = if is_backup {
                    InsertOrigin::DualBackup
                } else {
                    InsertOrigin::PrimaryData
                };
                match self.dedup.check_and_insert(hdr.seq, origin) {
                    DedupOutcome::AcceptedNew => {
                        self.unique_delivered = self.unique_delivered.saturating_add(1);
                        if is_backup {
                            self.fec_recovered = self.fec_recovered.saturating_add(1);
                        } else {
                            self.raw_unique_received = self.raw_unique_received.saturating_add(1);
                        }
                        delivered.push(DecodedGamePacket {
                            seq: hdr.seq,
                            payload: payload.to_vec(),
                            recovered_by_fec: is_backup,
                        });
                    }
                    DedupOutcome::Duplicate {
                        was_dual_backup_only,
                        was_xor_recovered_only,
                    } => {
                        // Primary arrived slightly after backup or FEC recovery (reordered, not lost).
                        if !is_backup && (was_dual_backup_only || was_xor_recovered_only) {
                            self.fec_recovered = self.fec_recovered.saturating_sub(1);
                            self.raw_unique_received = self.raw_unique_received.saturating_add(1);
                        }
                        self.duplicate_dropped = self.duplicate_dropped.saturating_add(1);
                    }
                    DedupOutcome::TooOld => {
                        self.too_old_dropped = self.too_old_dropped.saturating_add(1);
                    }
                }
            }
            WIRE_MODE_XOR_DATA | WIRE_MODE_RS_DATA => {
                match self
                    .dedup
                    .check_and_insert(hdr.seq, InsertOrigin::PrimaryData)
                {
                    DedupOutcome::AcceptedNew => {
                        self.raw_unique_received = self.raw_unique_received.saturating_add(1);
                        self.unique_delivered = self.unique_delivered.saturating_add(1);
                        delivered.push(DecodedGamePacket {
                            seq: hdr.seq,
                            payload: deliver_payload.to_vec(),
                            recovered_by_fec: false,
                        });
                    }
                    DedupOutcome::Duplicate {
                        was_dual_backup_only,
                        was_xor_recovered_only,
                    } => {
                        // Late original data packet arrived after parity recovery:
                        // reconcile raw loss / FEC recovery counts just like DualDuplicate.
                        if was_xor_recovered_only || was_dual_backup_only {
                            self.fec_recovered = self.fec_recovered.saturating_sub(1);
                            self.raw_unique_received = self.raw_unique_received.saturating_add(1);
                        }
                        self.duplicate_dropped = self.duplicate_dropped.saturating_add(1);
                    }
                    DedupOutcome::TooOld => {
                        self.too_old_dropped = self.too_old_dropped.saturating_add(1);
                    }
                }

                let kind = if hdr.mode == WIRE_MODE_RS_DATA {
                    FecGroupKind::Rs
                } else {
                    FecGroupKind::Xor
                };
                let inferred_base = hdr.seq.wrapping_sub(hdr.idx as u32);
                let key = (kind, hdr.group_id, inferred_base);
                let existing_pos = self.find_group(kind, hdr.group_id, inferred_base);
                if let Some(pos) = existing_pos
                    && self.groups[pos].recovered
                {
                    return Ok(delivered);
                }
                let needed = existing_pos.map_or(payload.len(), |pos| {
                    self.groups[pos].data_insert_needed(hdr.idx as usize, payload.len())
                });

                // Strictly enforce BOTH local `max_buffered_bytes` AND global budget BEFORE
                // inserting into the group — even for the current group (P1 #1 & P1 #2)!
                if !self.reserve_budget_for_group(needed, key, &mut budget_hook) {
                    return Ok(delivered);
                }

                let (added_bytes, recovery_out) = {
                    let group = self.get_or_insert_group(
                        kind,
                        hdr.group_id,
                        inferred_base,
                        hdr.k,
                        now_ms,
                        &mut budget_hook,
                    );
                    if group.k_authoritative && hdr.idx >= group.expected_k {
                        (0, None)
                    } else {
                        let added = group.insert_data(hdr.idx as usize, payload);
                        let rec = group.try_recover();
                        (added, rec)
                    }
                };
                self.buffered_bytes = self.buffered_bytes.saturating_add(added_bytes);
                if added_bytes < needed {
                    let _ = budget_hook(-((needed - added_bytes) as isize));
                }
                if let Some((rec_pkts, freed)) = recovery_out {
                    if freed > 0 {
                        self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
                        let _ = budget_hook(-(freed as isize));
                    }
                    for (rec_seq, rec_payload) in rec_pkts {
                        self.accept_recovered(rec_seq, rec_payload, &mut delivered);
                    }
                }
            }
            WIRE_MODE_XOR_PARITY => {
                let xor_len = u16::from_be_bytes([payload[0], payload[1]]);
                let xor_bytes = &payload[2..];
                let key = (FecGroupKind::Xor, hdr.group_id, hdr.seq);
                let existing_pos = self.find_group(FecGroupKind::Xor, hdr.group_id, hdr.seq);
                if let Some(pos) = existing_pos
                    && self.groups[pos].recovered
                {
                    return Ok(delivered);
                }
                let delta = existing_pos.map_or(xor_bytes.len() as isize, |pos| {
                    self.groups[pos].xor_parity_delta(xor_bytes.len())
                });
                let needed = if delta > 0 { delta as usize } else { 0 };
                if !self.reserve_budget_for_group(needed, key, &mut budget_hook) {
                    return Ok(delivered);
                }

                let (actual_delta, recovery_out) = {
                    let group = self.get_or_insert_group(
                        FecGroupKind::Xor,
                        hdr.group_id,
                        hdr.seq,
                        hdr.k,
                        now_ms,
                        &mut budget_hook,
                    );
                    // A flushed tail parity packet carries the authoritative actual_k <= configured k.
                    if group.k_authoritative && group.expected_k != hdr.k {
                        (0, None)
                    } else {
                        group.expected_k = hdr.k;
                        group.k_authoritative = true;
                        let d = group.set_xor_parity(xor_len, xor_bytes.to_vec());
                        let rec = group.try_recover();
                        (d, rec)
                    }
                };
                if actual_delta >= 0 {
                    let added = actual_delta as usize;
                    self.buffered_bytes = self.buffered_bytes.saturating_add(added);
                    if added < needed {
                        let _ = budget_hook(-((needed - added) as isize));
                    }
                } else {
                    let shrunk = actual_delta.unsigned_abs();
                    self.buffered_bytes = self.buffered_bytes.saturating_sub(shrunk);
                    let total_release = needed.saturating_add(shrunk);
                    if total_release > 0 {
                        let _ = budget_hook(-(total_release as isize));
                    }
                }
                if let Some((rec_pkts, freed)) = recovery_out {
                    if freed > 0 {
                        self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
                        let _ = budget_hook(-(freed as isize));
                    }
                    for (rec_seq, rec_payload) in rec_pkts {
                        self.accept_recovered(rec_seq, rec_payload, &mut delivered);
                    }
                }
            }
            WIRE_MODE_RS_PARITY => {
                let p = (hdr.idx - hdr.k) as usize;
                let key = (FecGroupKind::Rs, hdr.group_id, hdr.seq);
                let existing_pos = self.find_group(FecGroupKind::Rs, hdr.group_id, hdr.seq);
                if let Some(pos) = existing_pos
                    && self.groups[pos].recovered
                {
                    return Ok(delivered);
                }
                let delta = existing_pos.map_or(payload.len() as isize, |pos| {
                    self.groups[pos].rs_parity_delta(p, payload.len())
                });
                let needed = if delta > 0 { delta as usize } else { 0 };
                if !self.reserve_budget_for_group(needed, key, &mut budget_hook) {
                    return Ok(delivered);
                }

                let (added_bytes, recovery_out) = {
                    let group = self.get_or_insert_group(
                        FecGroupKind::Rs,
                        hdr.group_id,
                        hdr.seq,
                        hdr.k,
                        now_ms,
                        &mut budget_hook,
                    );
                    if group.k_authoritative && group.expected_k != hdr.k {
                        (0, None)
                    } else {
                        group.expected_k = hdr.k;
                        group.k_authoritative = true;
                        let added = group.set_rs_parity(p, payload.to_vec());
                        let rec = group.try_recover();
                        (added, rec)
                    }
                };
                self.buffered_bytes = self.buffered_bytes.saturating_add(added_bytes);
                if added_bytes < needed {
                    let _ = budget_hook(-((needed - added_bytes) as isize));
                }
                if let Some((rec_pkts, freed)) = recovery_out {
                    if freed > 0 {
                        self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
                        let _ = budget_hook(-(freed as isize));
                    }
                    for (rec_seq, rec_payload) in rec_pkts {
                        self.accept_recovered(rec_seq, rec_payload, &mut delivered);
                    }
                }
            }
            _ => unreachable!("validated in GameFecHeader::decode"),
        }

        Ok(delivered)
    }

    fn accept_recovered(
        &mut self,
        rec_seq: u32,
        rec_payload: Vec<u8>,
        delivered: &mut Vec<DecodedGamePacket>,
    ) {
        match self
            .dedup
            .check_and_insert(rec_seq, InsertOrigin::FecRecovered)
        {
            DedupOutcome::AcceptedNew => {
                self.unique_delivered = self.unique_delivered.saturating_add(1);
                self.fec_recovered = self.fec_recovered.saturating_add(1);
                delivered.push(DecodedGamePacket {
                    seq: rec_seq,
                    payload: rec_payload,
                    recovered_by_fec: true,
                });
            }
            DedupOutcome::Duplicate { .. } => {
                // Already delivered earlier via original or duplicate path.
            }
            DedupOutcome::TooOld => {
                // Reconstructed packet fell behind the 128-packet sliding window.
                self.too_old_dropped = self.too_old_dropped.saturating_add(1);
            }
        }
    }

    fn find_group(&self, kind: FecGroupKind, group_id: u32, base_seq: u32) -> Option<usize> {
        self.groups
            .iter()
            .position(|g| g.matches(kind, group_id, base_seq))
    }

    /// Evict older non-protected groups as needed so BOTH `self.buffered_bytes + needed <= self.max_buffered_bytes`
    /// AND `budget_hook(needed)` succeed. Returns `false` if even after evicting all other groups
    /// the current group itself would exceed the local or global ceiling!
    fn reserve_budget_for_group<F>(
        &mut self,
        needed: usize,
        protect: (FecGroupKind, u32, u32),
        budget_hook: &mut F,
    ) -> bool
    where
        F: FnMut(isize) -> bool,
    {
        if needed == 0 {
            return true;
        }
        if needed > self.max_buffered_bytes {
            return false;
        }
        // 1. Satisfy local per-decoder ceiling by evicting other groups first.
        while self.buffered_bytes.saturating_add(needed) > self.max_buffered_bytes {
            let Some(evict_pos) = self
                .groups
                .iter()
                .position(|g| !g.matches(protect.0, protect.1, protect.2))
            else {
                // Even with no other groups left, this single group would exceed max_buffered_bytes!
                return false;
            };
            if let Some(removed) = self.groups.remove(evict_pos) {
                let freed = removed.buffered_bytes;
                self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
                if freed > 0 {
                    let _ = budget_hook(-(freed as isize));
                }
            }
        }
        // 2. Satisfy external global atomic budget (evicting other local groups if under global pressure).
        loop {
            if budget_hook(needed as isize) {
                return true;
            }
            let Some(evict_pos) = self.groups.iter().position(|g| {
                g.buffered_bytes > 0 && !g.matches(protect.0, protect.1, protect.2)
            }) else {
                return false;
            };
            if let Some(removed) = self.groups.remove(evict_pos) {
                let freed = removed.buffered_bytes;
                self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
                if freed > 0 {
                    let _ = budget_hook(-(freed as isize));
                }
            }
        }
    }

    fn get_or_insert_group<F>(
        &mut self,
        kind: FecGroupKind,
        group_id: u32,
        base_seq: u32,
        expected_k: u8,
        now_ms: u64,
        budget_hook: &mut F,
    ) -> &mut FecGroupSlot
    where
        F: FnMut(isize) -> bool,
    {
        if let Some(pos) = self.find_group(kind, group_id, base_seq) {
            return &mut self.groups[pos];
        }
        while self.groups.len() >= MAX_IN_FLIGHT_FEC_GROUPS {
            if let Some(removed) = self.groups.pop_front() {
                let freed = removed.buffered_bytes;
                self.buffered_bytes = self.buffered_bytes.saturating_sub(freed);
                if freed > 0 {
                    let _ = budget_hook(-(freed as isize));
                }
            }
        }
        self.groups.push_back(FecGroupSlot::new(
            kind,
            group_id,
            base_seq,
            expected_k,
            now_ms,
        ));
        self.groups.back_mut().expect("just pushed")
    }

    /// Snapshot live anti-loss telemetry combining synchronized sender `raw_sent` with
    /// receiver stats.
    ///
    /// When `raw_sent > 0`, loss calculations reconcile against `raw_sent.max(observed_span)`
    /// so leading and trailing packet losses are captured accurately. When `raw_sent == 0`
    /// (receiver-only mode without synchronized sender count), loss is computed against
    /// the observed sequence span.
    pub fn telemetry(&self, raw_sent: u64) -> GameFecTelemetry {
        let observed_span = self.dedup.expected_span.max(self.unique_delivered);
        let expected = if raw_sent > 0 {
            raw_sent.max(observed_span)
        } else {
            observed_span
        };
        let raw_lost = expected.saturating_sub(self.raw_unique_received);
        let effective_lost = expected.saturating_sub(self.unique_delivered);

        let raw_loss_pct = if expected == 0 {
            0.0
        } else {
            ((raw_lost as f64) * 100.0 / (expected as f64)).clamp(0.0, 100.0)
        };
        let effective_loss_pct = if expected == 0 {
            0.0
        } else {
            ((effective_lost as f64) * 100.0 / (expected as f64)).clamp(0.0, 100.0)
        };

        GameFecTelemetry {
            raw_sent,
            wire_received: self.wire_received,
            original_received: self.raw_unique_received,
            unique_delivered: self.unique_delivered,
            raw_lost,
            fec_recovered: self.fec_recovered,
            duplicate_dropped: self.duplicate_dropped,
            too_old_dropped: self.too_old_dropped,
            raw_loss_pct,
            effective_loss_pct,
            rtt_ms: self.rtt_ms,
            jitter_ms: self.jitter_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_validation_rejects_out_of_range_group_size() {
        assert!(GameFecMode::xor_parity(1).is_err());
        assert!(GameFecMode::xor_parity(9).is_err());
        assert!(GameFecMode::xor_parity(2).is_ok());
        assert!(GameFecMode::xor_parity(4).is_ok());
        assert!(GameFecMode::xor_parity(8).is_ok());
    }

    #[test]
    fn header_roundtrip_and_corruption_rejection() {
        let mut enc = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let pkts = enc.encode_packet(b"hello-game").unwrap();
        assert_eq!(pkts.len(), 1);
        let (hdr, body) = GameFecHeader::decode(&pkts[0]).unwrap();
        assert_eq!(hdr.seq, 0);
        assert_eq!(hdr.k, 1);
        assert_eq!(body, b"hello-game");

        let mut bad_magic = pkts[0].clone();
        bad_magic[0] = b'X';
        assert!(GameFecHeader::decode(&bad_magic).is_err());

        let truncated = &pkts[0][..GAME_FEC_HEADER_LEN - 1];
        assert!(GameFecHeader::decode(truncated).is_err());
    }

    #[test]
    fn xor_parity_recovers_variable_length_lost_packet_and_partial_flush() {
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut dec = GameFecDecoder::new();

        let originals: Vec<Vec<u8>> = vec![
            b"short".to_vec(),
            b"medium-length-udp-tick-packet".to_vec(),
            vec![0xAB; 512], // will be dropped!
            b"end-of-group".to_vec(),
        ];

        let mut wire_group = Vec::new();
        for p in &originals {
            wire_group.extend(enc.encode_packet(p).unwrap());
        }
        assert_eq!(wire_group.len(), 5); // 4 data + 1 parity

        // Drop packet index 2 (512-byte payload).
        let mut received = Vec::new();
        for (i, w) in wire_group.into_iter().enumerate() {
            if i == 2 {
                continue;
            }
            received.extend(dec.decode_packet(&w).unwrap());
        }

        assert_eq!(received.len(), 4);
        let recovered = received.iter().find(|p| p.seq == 2).expect("recovered seq 2");
        assert!(recovered.recovered_by_fec);
        assert_eq!(recovered.payload, originals[2]);

        // Test bounded-latency partial group flush (only 2 packets sent before pause, drop 2nd).
        let mut tail_wire = Vec::new();
        tail_wire.extend(enc.encode_packet(b"tail-0").unwrap());
        tail_wire.extend(enc.encode_packet(b"tail-1-lost").unwrap());
        tail_wire.push(enc.flush_parity().expect("flushed partial parity"));
        assert_eq!(tail_wire.len(), 3);

        let mut tail_out = Vec::new();
        tail_out.extend(dec.decode_packet(&tail_wire[0]).unwrap());
        // Drop tail_wire[1]
        tail_out.extend(dec.decode_packet(&tail_wire[2]).unwrap());
        assert_eq!(tail_out.len(), 2);
        assert_eq!(tail_out[1].seq, 5);
        assert!(tail_out[1].recovered_by_fec);
        assert_eq!(tail_out[1].payload, b"tail-1-lost");
    }

    #[test]
    fn deterministic_5pct_loss_under_xor_parity_k4_drops_effective_loss_to_zero() {
        let total_packets = 400u32;
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut dec = GameFecDecoder::new();

        let mut wire_stream = Vec::new();
        for i in 0..total_packets {
            let len = 40 + ((i as usize * 17) % 180);
            let mut payload = vec![(i & 0xFF) as u8; len];
            payload[0..4].copy_from_slice(&i.to_be_bytes());
            wire_stream.extend(enc.encode_packet(&payload).unwrap());
        }
        assert_eq!(wire_stream.len(), 500); // 400 data + 100 parity

        // Deterministic 5% isolated loss (drop every 20th data packet -> 20 of 400 = 5.0% raw loss).
        let mut delivered_count = 0usize;
        let mut data_idx = 0u32;
        for wire in &wire_stream {
            let (hdr, _) = GameFecHeader::decode(wire).unwrap();
            let drop_this = if hdr.mode == WIRE_MODE_XOR_DATA {
                let d = data_idx % 20 == 7;
                data_idx += 1;
                d
            } else {
                false
            };
            if drop_this {
                continue;
            }
            delivered_count += dec.decode_packet(wire).unwrap().len();
        }

        assert_eq!(delivered_count, total_packets as usize);
        let t = dec.telemetry(enc.raw_sent());
        assert_eq!(t.raw_sent, 400);
        assert_eq!(t.raw_lost, 20);
        assert_eq!(t.fec_recovered, 20);
        assert!((t.raw_loss_pct - 5.0).abs() < 0.01, "got {}", t.raw_loss_pct);
        assert_eq!(t.effective_loss_pct, 0.0);
    }

    #[test]
    fn deterministic_5pct_loss_under_dual_duplicate_drops_effective_loss_to_zero() {
        let total_packets = 400u32;
        let mut enc = GameFecEncoder::new(GameFecMode::DualDuplicate).unwrap();
        let mut dec = GameFecDecoder::new();

        let mut delivered_count = 0usize;
        for i in 0..total_packets {
            let payload = format!("tick-{i:04}").into_bytes();
            let pair = enc.encode_packet(&payload).unwrap();
            assert_eq!(pair.len(), 2);

            // Drop 5% on primary path (`i % 20 == 3`) and 5% on different packets on backup path (`i % 20 == 11`).
            if i % 20 != 3 {
                delivered_count += dec.decode_packet(&pair[0]).unwrap().len();
            }
            if i % 20 != 11 {
                delivered_count += dec.decode_packet(&pair[1]).unwrap().len();
            }
        }

        assert_eq!(delivered_count, total_packets as usize);
        let t = dec.telemetry(enc.raw_sent());
        assert_eq!(t.raw_sent, 400);
        assert_eq!(t.raw_lost, 20);
        assert_eq!(t.fec_recovered, 20);
        assert_eq!(t.duplicate_dropped, 360);
        assert!((t.raw_loss_pct - 5.0).abs() < 0.01);
        assert_eq!(t.effective_loss_pct, 0.0);
    }

    #[test]
    fn u32_seq_wraparound_dedup_and_bounded_group_buffer_work_safely() {
        let start_seq = u32::MAX - 5;
        let mut enc =
            GameFecEncoder::with_initial_seq(GameFecMode::xor_parity(4).unwrap(), start_seq)
                .unwrap();
        let mut dec = GameFecDecoder::new();

        // Emit 200 packets (> MAX_IN_FLIGHT_FEC_GROUPS * 4) crossing u32::MAX -> 0.
        let mut delivered = Vec::new();
        for i in 0..200u32 {
            let payload = format!("wrap-{i}").into_bytes();
            let pkts = enc.encode_packet(&payload).unwrap();
            for p in pkts {
                let (hdr, _) = GameFecHeader::decode(&p).unwrap();
                // Drop seq == u32::MAX and seq == 0 (in different groups) to prove wrap recovery!
                if hdr.mode == WIRE_MODE_XOR_DATA && (hdr.seq == u32::MAX || hdr.seq == 4) {
                    continue;
                }
                delivered.extend(dec.decode_packet(&p).unwrap());
                // Replay every packet once to verify wrap-safe dedup drops duplicates.
                assert!(dec.decode_packet(&p).unwrap().is_empty());
            }
        }

        assert_eq!(delivered.len(), 200);
        assert!(dec.in_flight_groups() <= MAX_IN_FLIGHT_FEC_GROUPS);
        assert!(delivered.iter().any(|p| p.seq == u32::MAX && p.recovered_by_fec));
        assert!(delivered.iter().any(|p| p.seq == 4 && p.recovered_by_fec));

        dec.record_rtt_sample(20.0);
        dec.record_rtt_sample(24.0);
        dec.record_rtt_sample(18.0);
        let t = dec.telemetry(enc.raw_sent());
        assert!(t.rtt_ms > 18.0 && t.rtt_ms < 24.0);
        assert!(t.jitter_ms > 0.0);
    }

    #[test]
    fn synchronized_raw_sent_captures_leading_and_trailing_losses() {
        // Trailing loss: send 100, deliver only first 90 (seqs 0..90).
        let mut enc_trail = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut dec_trail = GameFecDecoder::new();
        for i in 0..100u32 {
            let pkt = enc_trail.encode_packet(&i.to_be_bytes()).unwrap();
            if i < 90 {
                dec_trail.decode_packet(&pkt[0]).unwrap();
            }
        }
        let t_trail = dec_trail.telemetry(enc_trail.raw_sent());
        assert_eq!(t_trail.raw_sent, 100);
        assert_eq!(t_trail.wire_received, 90);
        assert_eq!(t_trail.original_received, 90);
        assert_eq!(t_trail.raw_lost, 10);
        assert!((t_trail.raw_loss_pct - 10.0).abs() < 0.01);
        assert!((t_trail.effective_loss_pct - 10.0).abs() < 0.01);

        // Leading loss: send 100, drop first 10 (seqs 0..10), deliver seqs 10..100.
        let mut enc_lead = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut dec_lead = GameFecDecoder::new();
        for i in 0..100u32 {
            let pkt = enc_lead.encode_packet(&i.to_be_bytes()).unwrap();
            if i >= 10 {
                dec_lead.decode_packet(&pkt[0]).unwrap();
            }
        }
        let t_lead = dec_lead.telemetry(enc_lead.raw_sent());
        assert_eq!(t_lead.raw_sent, 100);
        assert_eq!(t_lead.original_received, 90);
        assert_eq!(t_lead.raw_lost, 10);
        assert!((t_lead.raw_loss_pct - 10.0).abs() < 0.01);
        assert!((t_lead.effective_loss_pct - 10.0).abs() < 0.01);
    }

    #[test]
    fn initial_reordering_extends_expected_span_backward_and_wrap_safely() {
        let mut enc = GameFecEncoder::with_initial_seq(GameFecMode::Off, 8).unwrap();
        let p8 = enc.encode_packet(b"p8").unwrap().pop().unwrap();
        let _p9 = enc.encode_packet(b"p9").unwrap().pop().unwrap(); // lost!
        let p10 = enc.encode_packet(b"p10").unwrap().pop().unwrap();

        let mut dec = GameFecDecoder::new();
        // Arrive seq 10 first, then earlier seq 8 -> observed span must extend backward to 3 (8..=10)!
        assert_eq!(dec.decode_packet(&p10).unwrap().len(), 1);
        assert_eq!(dec.decode_packet(&p8).unwrap().len(), 1);
        let t = dec.telemetry(0); // receiver-only observed span
        assert_eq!(t.original_received, 2);
        assert_eq!(t.raw_lost, 1);
        assert!((t.raw_loss_pct - (100.0 / 3.0)).abs() < 0.01);

        // Wrap-around initial reordering: seq 1 first, then seq u32::MAX (missing seq 0) -> span 3!
        let mut enc_w = GameFecEncoder::with_initial_seq(GameFecMode::Off, u32::MAX).unwrap();
        let pw_max = enc_w.encode_packet(b"max").unwrap().pop().unwrap();
        let _pw_0 = enc_w.encode_packet(b"zero").unwrap().pop().unwrap();
        let pw_1 = enc_w.encode_packet(b"one").unwrap().pop().unwrap();
        let mut dec_w = GameFecDecoder::new();
        dec_w.decode_packet(&pw_1).unwrap();
        dec_w.decode_packet(&pw_max).unwrap();
        let tw = dec_w.telemetry(0);
        assert_eq!(tw.original_received, 2);
        assert_eq!(tw.raw_lost, 1);
    }

    #[test]
    fn late_original_xor_packet_reconciles_raw_loss_and_separates_wire_vs_original_and_too_old() {
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut dec = GameFecDecoder::new();

        let mut group = Vec::new();
        for i in 0..4u8 {
            group.extend(enc.encode_packet(&[i; 16]).unwrap());
        }
        assert_eq!(group.len(), 5); // 4 data + 1 parity

        // Deliver seq 0, 1, 3 + parity (delay seq 2).
        dec.decode_packet(&group[0]).unwrap();
        dec.decode_packet(&group[1]).unwrap();
        dec.decode_packet(&group[3]).unwrap();
        let rec = dec.decode_packet(&group[4]).unwrap();
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].seq, 2);
        assert!(rec[0].recovered_by_fec);

        let before = dec.telemetry(enc.raw_sent());
        assert_eq!(before.wire_received, 4); // 3 data + 1 parity
        assert_eq!(before.original_received, 3);
        assert_eq!(before.unique_delivered, 4);
        assert_eq!(before.fec_recovered, 1);
        assert_eq!(before.raw_lost, 1);
        assert_eq!(before.duplicate_dropped, 0);

        // Now late original data packet seq 2 arrives!
        let dup_out = dec.decode_packet(&group[2]).unwrap();
        assert!(dup_out.is_empty());

        let after = dec.telemetry(enc.raw_sent());
        assert_eq!(after.wire_received, 5);
        assert_eq!(after.original_received, 4);
        assert_eq!(after.unique_delivered, 4);
        assert_eq!(after.fec_recovered, 0);
        assert_eq!(after.raw_lost, 0);
        assert_eq!(after.duplicate_dropped, 1);
        assert_eq!(after.too_old_dropped, 0);

        // Now test `too_old_dropped` separately from `duplicate_dropped`:
        let mut enc2 = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut dec2 = GameFecDecoder::new();
        let mut pkts = Vec::new();
        for i in 0..200u32 {
            pkts.push(enc2.encode_packet(&i.to_be_bytes()).unwrap().pop().unwrap());
        }
        // Deliver seqs 1..200, leaving seq 0 unseen and outside the 128-packet window.
        for p in &pkts[1..] {
            dec2.decode_packet(p).unwrap();
        }
        // Deliver unseen seq 0 -> must count as `too_old_dropped`, NOT `duplicate_dropped`!
        assert!(dec2.decode_packet(&pkts[0]).unwrap().is_empty());
        let t2 = dec2.telemetry(enc2.raw_sent());
        assert_eq!(t2.too_old_dropped, 1);
        assert_eq!(t2.duplicate_dropped, 0);
    }

    #[test]
    fn xor_recovered_packet_outside_sliding_window_increments_too_old_dropped() {
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(2).unwrap()).unwrap();
        let mut dec = GameFecDecoder::new();

        // Group 0: seq 0, seq 1 + parity(0, 1). Hold back parity until window advances past 128!
        let g0_d0 = enc.encode_packet(b"seq0").unwrap();
        let g0_d1_and_p = enc.encode_packet(b"seq1-lost").unwrap();
        assert_eq!(g0_d0.len(), 1);
        assert_eq!(g0_d1_and_p.len(), 2);
        let g0_parity = &g0_d1_and_p[1];

        // Feed only seq 0 (drop seq 1).
        assert_eq!(dec.decode_packet(&g0_d0[0]).unwrap().len(), 1);

        // Advance receive window > DEDUP_WINDOW_SIZE packets using Off-mode or subsequent packets.
        // Feed 140 later data packets (using a second Off encoder starting at seq 2 so group 0 stays
        // in the 32-group ring buffer while dedup window advances well beyond seq 1!).
        let mut off_enc = GameFecEncoder::with_initial_seq(GameFecMode::Off, 2).unwrap();
        for i in 0..140u32 {
            let wire = off_enc.encode_packet(&i.to_be_bytes()).unwrap().pop().unwrap();
            assert_eq!(dec.decode_packet(&wire).unwrap().len(), 1);
        }

        let before = dec.telemetry(0);
        assert_eq!(before.too_old_dropped, 0);

        // Now late parity arrives and reconstructs seq 1, which is now > 128 packets behind highest!
        let out = dec.decode_packet(g0_parity).unwrap();
        assert!(out.is_empty(), "expired XOR reconstruction must not be delivered");
        let after = dec.telemetry(0);
        assert_eq!(
            after.too_old_dropped, 1,
            "expired XOR reconstruction must be accounted in too_old_dropped"
        );
        assert_eq!(after.fec_recovered, 0);
    }

    #[test]
    fn xor_session_resumption_with_reused_group_id_never_mixes_stale_bytes() {
        // Old encoder sends only data[0] of group_id=0 (base_seq=0), leaving an incomplete slot.
        let mut old_enc = GameFecEncoder::new(GameFecMode::xor_parity(2).unwrap()).unwrap();
        let mut dec = GameFecDecoder::new();
        let old_d0 = old_enc.encode_packet(b"STALE_OLD_PAYLOAD_00").unwrap();
        assert_eq!(dec.decode_packet(&old_d0[0]).unwrap().len(), 1);

        // Resumed encoder starts at seq=10 with group_id=0 via `with_initial_seq`.
        let mut resumed =
            GameFecEncoder::with_initial_seq(GameFecMode::xor_parity(2).unwrap(), 10).unwrap();
        let new_d0 = resumed.encode_packet(b"NEW_LOST_PAYLOAD_10!").unwrap();
        let new_d1_and_p = resumed.encode_packet(b"NEW_KEEP_PAYLOAD_11!").unwrap();
        assert_eq!(new_d0.len(), 1);
        assert_eq!(new_d1_and_p.len(), 2);

        // Drop new_d0 (seq 10); deliver new_d1 (seq 11) and new parity (group_id=0, base_seq=10).
        let out_d1 = dec.decode_packet(&new_d1_and_p[0]).unwrap();
        assert_eq!(out_d1.len(), 1);
        assert_eq!(out_d1[0].seq, 11);

        let out_p = dec.decode_packet(&new_d1_and_p[1]).unwrap();
        assert_eq!(out_p.len(), 1, "resumed group must recover seq 10 cleanly");
        assert_eq!(out_p[0].seq, 10);
        assert!(out_p[0].recovered_by_fec);
        assert_eq!(
            out_p[0].payload, b"NEW_LOST_PAYLOAD_10!",
            "stale group_id=0 payload must never corrupt resumed group recovery"
        );
    }

    #[test]
    fn hot_path_encode_into_matches_encode_packet_and_suppresses_singleton_parity() {
        // 1. Healthy Off mode: 0% extra copies and zero duplicates.
        let mut enc_off = GameFecEncoder::new(GameFecMode::Off).unwrap();
        let mut dec_off = GameFecDecoder::new();
        let mut total_emitted = 0usize;
        for i in 0..200u32 {
            let payload = i.to_be_bytes();
            enc_off
                .encode_into(&payload, |frame| {
                    total_emitted += 1;
                    let delivered = dec_off.decode_packet(frame).unwrap();
                    assert_eq!(delivered.len(), 1);
                    assert_eq!(delivered[0].payload, payload);
                })
                .unwrap();
        }
        assert_eq!(total_emitted, 200);
        assert_eq!(enc_off.raw_sent(), 200);
        assert_eq!(enc_off.wire_sent(), 200);
        let t_off = dec_off.telemetry(enc_off.raw_sent());
        assert_eq!(t_off.duplicate_dropped, 0);
        assert_eq!(t_off.fec_recovered, 0);

        // 2. Singleton parity suppression in normal XorParity mode (`allow_singleton = false`).
        let mut enc_xor = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut single_frames = Vec::new();
        enc_xor
            .encode_into(b"60hz-lone-packet", |f| single_frames.push(f.to_vec()))
            .unwrap();
        assert_eq!(single_frames.len(), 1);
        assert!(enc_xor.has_pending_xor_group());
        assert_eq!(enc_xor.pending_xor_group_count(), 1);
        // Normal 10 ms tail timer flush MUST suppress singleton parity (no 100% overhead!).
        assert!(enc_xor.flush_parity_checked(false).is_none());
        assert!(!enc_xor.has_pending_xor_group());
        assert_eq!(enc_xor.wire_sent(), 1);

        // 3. Explicit delayed-dup singleton flush (`allow_singleton = true`) emits recoverable parity.
        let mut lone_data = Vec::new();
        enc_xor
            .encode_into(b"delayed-dup-payload", |f| lone_data.push(f.to_vec()))
            .unwrap();
        let singleton_parity = enc_xor
            .flush_parity_checked(true)
            .expect("allow_singleton=true emits singleton parity");
        let mut dec_dup = GameFecDecoder::new();
        // Drop original data packet, deliver only singleton parity -> 100% recovery!
        let rec = dec_dup.decode_packet(&singleton_parity).unwrap();
        assert_eq!(rec.len(), 1);
        assert!(rec[0].recovered_by_fec);
        assert_eq!(rec[0].payload, b"delayed-dup-payload");

        // 4. DualDuplicate encode_into emits idx=0 and idx=1 cleanly.
        let mut enc_dual = GameFecEncoder::new(GameFecMode::DualDuplicate).unwrap();
        let mut dual_out = Vec::new();
        enc_dual
            .encode_into(b"race-me", |f| dual_out.push(f.to_vec()))
            .unwrap();
        assert_eq!(dual_out.len(), 2);
        let (h0, b0) = GameFecHeader::decode(&dual_out[0]).unwrap();
        let (h1, b1) = GameFecHeader::decode(&dual_out[1]).unwrap();
        assert_eq!(h0.idx, 0);
        assert_eq!(h1.idx, 1);
        assert_eq!(b0, b"race-me");
        assert_eq!(b1, b"race-me");
    }

    #[test]
    fn decoder_enforces_stale_group_expiry_and_256kib_hard_byte_ceiling() {
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(8).unwrap()).unwrap();
        let mut dec = GameFecDecoder::new();

        // Feed 30 incomplete groups of 7 * 1450B = 10,150B each (~304 KiB total if unbounded!).
        let big = vec![0x5Au8; MAX_GAME_FEC_PAYLOAD];
        let mut now_ms = 1_000u64;
        for _group in 0..30 {
            for pkt_i in 0..8 {
                let wire = enc.encode_packet(&big).unwrap();
                // Drop 1 data packet + parity so every group stays incomplete & buffered.
                if pkt_i < 7 {
                    dec.decode_packet_at(&wire[0], now_ms).unwrap();
                }
            }
            assert!(
                dec.buffered_bytes() <= MAX_DECODER_BUFFERED_BYTES,
                "decoder exceeded 256 KiB hard ceiling: {} > {}",
                dec.buffered_bytes(),
                MAX_DECODER_BUFFERED_BYTES
            );
            now_ms += 10;
        }
        assert!(dec.buffered_bytes() > 0);
        assert!(dec.buffered_bytes() <= MAX_DECODER_BUFFERED_BYTES);

        // Expire groups older than 100 ms relative to `now_ms`.
        let before_groups = dec.in_flight_groups();
        let expired = dec.expire_stale_groups(now_ms, 100);
        assert!(expired > 0, "expected stale groups to expire");
        assert_eq!(dec.in_flight_groups(), before_groups - expired);

        // Expire everything with max_age_ms = 0 -> byte counter must drop to exact 0!
        let _ = dec.expire_stale_groups(now_ms + 1_000, 0);
        assert_eq!(dec.in_flight_groups(), 0);
        assert_eq!(dec.buffered_bytes(), 0);
    }

    #[test]
    fn gf256_field_axioms_and_every_cauchy_submatrix_invertible() {
        // Verify GF(2^8) primitive polynomial 0x11D multiplicative inverse for all 255 nonzero elements.
        for a in 1u8..=255 {
            let inv = gf_inv(a);
            assert_eq!(gf_mul(a, inv), 1, "a={a} inv={inv}");
            assert_eq!(gf_mul(inv, a), 1);
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(0, a), 0);
        }
        // Verify EVERY 2x2 submatrix of RS_CAUCHY is invertible over GF(2^8).
        for (r1, row1) in RS_CAUCHY.iter().enumerate() {
            for row2 in RS_CAUCHY.iter().skip(r1 + 1) {
                for c1 in 0..row1.len() {
                    for c2 in (c1 + 1)..row1.len() {
                        let mut m = [[0u8; 4]; 4];
                        let mut inv = [[0u8; 4]; 4];
                        m[0][0] = row1[c1];
                        m[0][1] = row1[c2];
                        m[1][0] = row2[c1];
                        m[1][1] = row2[c2];
                        assert!(gf_invert_small_matrix(&mut m, &mut inv, 2));
                    }
                }
            }
        }
        // Check a full 4x4 submatrix inverse multiplies back to I_4.
        let orig = [
            [RS_CAUCHY[0][0], RS_CAUCHY[0][2], RS_CAUCHY[0][5], RS_CAUCHY[0][7]],
            [RS_CAUCHY[1][0], RS_CAUCHY[1][2], RS_CAUCHY[1][5], RS_CAUCHY[1][7]],
            [RS_CAUCHY[2][0], RS_CAUCHY[2][2], RS_CAUCHY[2][5], RS_CAUCHY[2][7]],
            [RS_CAUCHY[3][0], RS_CAUCHY[3][2], RS_CAUCHY[3][5], RS_CAUCHY[3][7]],
        ];
        let mut m = orig;
        let mut inv = [[0u8; 4]; 4];
        assert!(gf_invert_small_matrix(&mut m, &mut inv, 4));
        for (i, orig_row) in orig.iter().enumerate() {
            for j in 0..orig_row.len() {
                let acc = orig_row
                    .iter()
                    .zip(inv.iter())
                    .fold(0u8, |a, (&o_it, inv_row)| a ^ gf_mul(o_it, inv_row[j]));
                assert_eq!(acc, u8::from(i == j));
            }
        }
    }

    #[test]
    fn rs_parity_4_2_recovers_any_2_burst_lost_variable_length_packets() {
        assert!(GameFecMode::rs_parity(1, 2).is_err());
        assert!(GameFecMode::rs_parity(9, 2).is_err());
        assert!(GameFecMode::rs_parity(4, 0).is_err());
        assert!(GameFecMode::rs_parity(4, 5).is_err());

        let originals: Vec<Vec<u8>> = vec![
            b"x".to_vec(),
            (0..513usize).map(|i| ((i * 37) & 0xFF) as u8).collect(),
            vec![], // 0-byte UDP payload edge case!
            (0..1450usize).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect(),
        ];

        // Test EVERY pair of 2 dropped packets out of the 6 wire shards (4 data + 2 RS parity),
        // including every consecutive burst-loss pair (0,1), (1,2), (2,3)!
        for drop_a in 0..6usize {
            for drop_b in (drop_a + 1)..6usize {
                let mut enc = GameFecEncoder::new(GameFecMode::rs_parity(4, 2).unwrap()).unwrap();
                let mut wire_group = Vec::new();
                for p in &originals {
                    wire_group.extend(enc.encode_packet(p).unwrap());
                }
                assert_eq!(wire_group.len(), 6); // 4 data + 2 RS parity

                let mut dec = GameFecDecoder::new();
                let mut delivered = Vec::new();
                for (i, w) in wire_group.into_iter().enumerate() {
                    if i == drop_a || i == drop_b {
                        continue;
                    }
                    delivered.extend(dec.decode_packet(&w).unwrap());
                }
                assert_eq!(
                    delivered.len(),
                    4,
                    "RS(4,2) failed to recover all 4 packets when dropping ({drop_a}, {drop_b})"
                );
                for (seq, expected) in originals.iter().enumerate() {
                    let pkt = delivered
                        .iter()
                        .find(|p| p.seq == seq as u32)
                        .expect("missing seq");
                    assert_eq!(&pkt.payload, expected, "payload mismatch seq={seq}");
                    let was_dropped = seq == drop_a || seq == drop_b;
                    assert_eq!(pkt.recovered_by_fec, was_dropped);
                }
                // Completed/recovered group immediately frees its buffered bytes.
                assert_eq!(dec.buffered_bytes(), 0);
            }
        }
    }

    #[test]
    fn rs_parity_4_3_recovers_3_consecutive_burst_lost_packets_and_partial_flush() {
        let originals: Vec<Vec<u8>> = vec![
            b"tick-0-alpha".to_vec(),
            vec![0xDE; 300],
            vec![0xAD; 911],
            b"tick-3-omega-payload".to_vec(),
        ];
        let mut enc = GameFecEncoder::new(GameFecMode::rs_parity(4, 3).unwrap()).unwrap();
        let mut wire = Vec::new();
        for p in &originals {
            wire.extend(enc.encode_packet(p).unwrap());
        }
        assert_eq!(wire.len(), 7); // 4 data + 3 RS parity

        // Drop 3 CONSECUTIVE data packets: seq 0, 1, 2! Keep only data[3] + 3 RS parity shards.
        let mut dec = GameFecDecoder::new();
        let mut out = Vec::new();
        for (i, w) in wire.into_iter().enumerate() {
            if i < 3 {
                continue;
            }
            out.extend(dec.decode_packet(&w).unwrap());
        }
        assert_eq!(out.len(), 4);
        for (seq, expected) in originals.iter().enumerate() {
            let pkt = out.iter().find(|p| p.seq == seq as u32).unwrap();
            assert_eq!(&pkt.payload, expected);
            assert_eq!(pkt.recovered_by_fec, seq < 3);
        }

        // Partial tail flush on RS(4, 3) after 2 packets -> drops BOTH data packets, recovers from 2 of 3 parities!
        let mut tail = Vec::new();
        tail.extend(enc.encode_packet(b"partial-rs-0").unwrap());
        tail.extend(enc.encode_packet(b"partial-rs-1-variable-len").unwrap());
        let flushed = enc.flush_parities_checked(false);
        assert_eq!(flushed.len(), 3);
        // Drop BOTH data packets, feed parity[0] and parity[2] -> recovers BOTH!
        let mut tail_out = Vec::new();
        tail_out.extend(dec.decode_packet(&flushed[0]).unwrap());
        tail_out.extend(dec.decode_packet(&flushed[2]).unwrap());
        assert_eq!(tail_out.len(), 2);
        assert_eq!(tail_out[0].payload, b"partial-rs-0");
        assert_eq!(tail_out[1].payload, b"partial-rs-1-variable-len");
        assert!(tail_out[0].recovered_by_fec && tail_out[1].recovered_by_fec);

        // Singleton RS flush is suppressed when allow_singleton == false.
        let _ = enc.encode_packet(b"lone-rs").unwrap();
        assert!(enc.flush_parities_checked(false).is_empty());
        assert!(!enc.has_pending_fec_group());
    }

    #[test]
    fn codex_p1_1_custom_max_buffered_bytes_strictly_enforced_even_for_current_group() {
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(4).unwrap()).unwrap();
        let mut dec = GameFecDecoder::with_max_buffered_bytes(100);

        // Two 80-byte packets in the SAME group against a 100-byte ceiling:
        // packet 0 buffers (80 <= 100), packet 1 MUST NOT buffer (80+80 > 100) yet still delivers!
        let p0 = vec![0x11u8; 80];
        let p1 = vec![0x22u8; 80];
        let w0 = enc.encode_packet(&p0).unwrap();
        let w1 = enc.encode_packet(&p1).unwrap();

        let d0 = dec.decode_packet_at(&w0[0], 10).unwrap();
        assert_eq!(d0.len(), 1);
        assert_eq!(d0[0].payload, p0);
        assert_eq!(dec.buffered_bytes(), 80);
        assert!(dec.buffered_bytes() <= 100);

        let d1 = dec.decode_packet_at(&w1[0], 12).unwrap();
        assert_eq!(d1.len(), 1, "systematic data packet must still be delivered");
        assert_eq!(d1[0].payload, p1);
        assert_eq!(
            dec.buffered_bytes(),
            80,
            "single group must NEVER exceed configured max_buffered_bytes"
        );
        assert!(dec.buffered_bytes() <= 100);

        // Single 120-byte packet against 100-byte ceiling delivers directly with 0 buffered bytes.
        let mut enc2 = GameFecEncoder::new(GameFecMode::rs_parity(4, 2).unwrap()).unwrap();
        let mut dec2 = GameFecDecoder::with_max_buffered_bytes(100);
        let big = vec![0x33u8; 120];
        let w_big = enc2.encode_packet(&big).unwrap();
        let d_big = dec2.decode_packet_at(&w_big[0], 20).unwrap();
        assert_eq!(d_big.len(), 1);
        assert_eq!(d_big[0].payload, big);
        assert_eq!(dec2.buffered_bytes(), 0);
    }

    #[test]
    fn codex_p1_4_inline_group_expiry_prevents_late_parity_at_400ms_from_recovering_expired_group() {
        let mut enc = GameFecEncoder::new(GameFecMode::xor_parity(2).unwrap()).unwrap();
        let mut dec = GameFecDecoder::with_limits(MAX_DECODER_BUFFERED_BYTES, 250);

        let w0 = enc.encode_packet(b"expired-pkt-0").unwrap();
        let w1_and_p = enc.encode_packet(b"expired-pkt-1-lost").unwrap();
        assert_eq!(w1_and_p.len(), 2);

        // Receive data[0] at t = 0 ms; drop data[1].
        let d0 = dec.decode_packet_at(&w0[0], 0).unwrap();
        assert_eq!(d0.len(), 1);
        assert_eq!(dec.in_flight_groups(), 1);

        // Parity arrives late at t = 400 ms (> 250 ms max_group_age_ms):
        // inline expiry MUST evict the stale group BEFORE attempting recovery!
        let late = dec.decode_packet_at(&w1_and_p[1], 400).unwrap();
        assert!(
            late.is_empty(),
            "parity arriving at 400 ms must NEVER recover a group expired at 250 ms"
        );

        // Contrast: within 250 ms (e.g. t = 200 ms), recovery still succeeds cleanly!
        let w2 = enc.encode_packet(b"fresh-pkt-0").unwrap();
        let w3_and_p = enc.encode_packet(b"fresh-pkt-1-lost").unwrap();
        assert_eq!(dec.decode_packet_at(&w2[0], 500).unwrap().len(), 1);
        let rec = dec.decode_packet_at(&w3_and_p[1], 700).unwrap();
        assert_eq!(rec.len(), 1);
        assert!(rec[0].recovered_by_fec);
        assert_eq!(rec[0].payload, b"fresh-pkt-1-lost");
    }

    #[test]
    fn codex_r3_p1_5_crc32_ieee_vector_494_cauchy_minors_and_rs_corruption_rejection() {
        // 1. Standard IEEE 802.3 CRC-32 check value ("123456789" -> 0xCBF43926).
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);

        // 2. Exhaustive verification of ALL 494 square minors (1x1..4x4) of 4x8 RS_CAUCHY!
        let mut minors_checked = 0usize;
        for n in 1..=4usize {
            let mut row_masks = Vec::new();
            for rmask in 1u8..(1u8 << 4) {
                if rmask.count_ones() as usize == n {
                    row_masks.push(rmask);
                }
            }
            let mut col_masks = Vec::new();
            for cmask in 1u16..(1u16 << 8) {
                if cmask.count_ones() as usize == n {
                    col_masks.push(cmask);
                }
            }
            for &rm in &row_masks {
                let rows: Vec<usize> = (0..4).filter(|&r| (rm & (1 << r)) != 0).collect();
                for &cm in &col_masks {
                    let cols: Vec<usize> = (0..8).filter(|&c| (cm & (1 << c)) != 0).collect();
                    let mut m = [[0u8; 4]; 4];
                    let mut inv = [[0u8; 4]; 4];
                    for (ri, &r) in rows.iter().enumerate() {
                        for (ci, &c) in cols.iter().enumerate() {
                            m[ri][ci] = RS_CAUCHY[r][c];
                        }
                    }
                    assert!(
                        gf_invert_small_matrix(&mut m, &mut inv, n),
                        "singular {n}x{n} Cauchy minor rows={rows:?} cols={cols:?}"
                    );
                    minors_checked += 1;
                }
            }
        }
        assert_eq!(minors_checked, 494);

        // 3. Corrupted systematic RsData shard (bit flip in orig_len, crc32, or payload):
        //    MUST be 100% rejected AND still recoverable via clean RS parity!
        let originals: Vec<Vec<u8>> = vec![
            b"rs-alpha-00".to_vec(),
            b"rs-bravo-01-longer-payload".to_vec(),
            b"rs-charlie-02".to_vec(),
            b"rs-delta-03-end".to_vec(),
        ];
        let mut enc = GameFecEncoder::new(GameFecMode::rs_parity(4, 2).unwrap()).unwrap();
        let mut wire = Vec::new();
        for p in &originals {
            wire.extend(enc.encode_packet(p).unwrap());
        }
        assert_eq!(wire.len(), 6); // 4 RsData + 2 RsParity

        for flip_offset in [
            GAME_FEC_HEADER_LEN,                      // orig_len MSB
            GAME_FEC_HEADER_LEN + 1,                  // orig_len LSB
            GAME_FEC_HEADER_LEN + 2,                  // crc32 byte 0
            GAME_FEC_HEADER_LEN + 5,                  // crc32 byte 3
            GAME_FEC_HEADER_LEN + GAME_RS_SHARD_HEADER_LEN, // payload byte 0
            wire[1].len() - 1,                        // last payload byte
        ] {
            let mut corrupted_data = wire[1].clone();
            corrupted_data[flip_offset] ^= 0x01;
            let mut dec = GameFecDecoder::new();
            assert!(
                dec.decode_packet(&corrupted_data).is_err(),
                "corrupted RsData at offset {flip_offset} MUST be rejected!"
            );
            // Feed the remaining 3 clean data shards + 1 clean parity -> recovers clean original[1]!
            let mut out = Vec::new();
            out.extend(dec.decode_packet(&wire[0]).unwrap());
            out.extend(dec.decode_packet(&wire[2]).unwrap());
            out.extend(dec.decode_packet(&wire[3]).unwrap());
            out.extend(dec.decode_packet(&wire[4]).unwrap());
            let rec = out.iter().find(|p| p.seq == 1).expect("RS recovers erased corrupted slot");
            assert!(rec.recovered_by_fec);
            assert_eq!(rec.payload, originals[1]);
        }

        // 4. Corrupted RsParity shard (bit flips in payload, crc32, orig_len, or zero-pad):
        //    MUST be 100% rejected — NEVER deliver corrupted reconstructed bytes!
        for flip_offset in [
            GAME_FEC_HEADER_LEN + 1,                  // len byte (may remain plausible!)
            GAME_FEC_HEADER_LEN + 3,                  // crc32 byte
            GAME_FEC_HEADER_LEN + GAME_RS_SHARD_HEADER_LEN + 2, // payload byte (len stays 100% valid!)
            wire[4].len() - 1,                        // padding tail byte
        ] {
            let mut bad_parity = wire[4].clone();
            bad_parity[flip_offset] ^= 0x80;
            let mut dec = GameFecDecoder::new();
            let mut delivered = Vec::new();
            // Drop data[2] (13 bytes, so zero-pad tail exists in parity shard!)
            delivered.extend(dec.decode_packet(&wire[0]).unwrap());
            delivered.extend(dec.decode_packet(&wire[1]).unwrap());
            delivered.extend(dec.decode_packet(&wire[3]).unwrap());
            let from_bad = dec.decode_packet(&bad_parity).unwrap();
            assert!(
                from_bad.is_empty(),
                "corrupted RsParity at offset {flip_offset} MUST NOT deliver corrupted payload!"
            );
            // When clean parity[1] arrives afterwards, the group STILL recovers exact original[2]!
            let from_good = dec.decode_packet(&wire[5]).unwrap();
            assert_eq!(from_good.len(), 1);
            assert!(from_good[0].recovered_by_fec);
            assert_eq!(from_good[0].seq, 2);
            assert_eq!(from_good[0].payload, originals[2]);
            assert_eq!(delivered.len(), 3);
        }

        // 5. 2-erasure RS(4,2) with one corrupted parity + one clean parity -> ZERO corrupted delivery!
        let mut bad_p1 = wire[5].clone();
        bad_p1[GAME_FEC_HEADER_LEN + GAME_RS_SHARD_HEADER_LEN] ^= 0x55;
        let mut dec2 = GameFecDecoder::new();
        assert_eq!(dec2.decode_packet(&wire[0]).unwrap().len(), 1);
        assert_eq!(dec2.decode_packet(&wire[3]).unwrap().len(), 1);
        assert!(dec2.decode_packet(&wire[4]).unwrap().is_empty());
        assert!(
            dec2.decode_packet(&bad_p1).unwrap().is_empty(),
            "2-erasure recovery with a corrupted parity MUST reject both reconstructed packets"
        );
    }
}
