// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Application-layer XOR parity FEC and micro-burst chunk pacing for unordered
//! `video-bytes` DataChannel transport (`maxRetransmits: 0, ordered: false`).
//!
//! ## Wire contract (`dc-fec`)
//!
//! Normal FR-17 chunk prefix is 8 bytes:
//! `[frame_seq: u32 LE, chunk_idx: u16 LE, chunk_count: u16 LE]`.
//!
//! When `"dc-fec"` is negotiated on an unordered `video-bytes` channel AND a
//! frame splits into `data_chunks >= 2` chunks:
//!   * `wire_chunk_count = 0x8000 | (data_chunks as u16)` (`FEC_FLAG_BIT`).
//!   * Each data chunk (`0 <= chunk_idx < data_chunks`) wraps
//!     `[actual_len: u16 LE | chunk_bytes]`.
//!   * Parity chunk (`chunk_idx == data_chunks`) carries the byte-wise XOR of
//!     all `data_chunks` zero-padded `[actual_len: u16 LE | chunk_bytes]`
//!     blocks.
//!
//! Any single dropped chunk per frame (first, middle, short tail, or parity) is
//! recovered bit-for-bit at the receiver with zero IDR stall. Single-chunk
//! frames (`data_chunks == 1`) cannot benefit from parity and emit the standard
//! FR-17 unflagged prefix (`chunk_count = 1`).

use std::time::Duration;

/// Bit 15 of `chunk_count` marking XOR-parity FEC chunk framing.
pub const FEC_FLAG_BIT: u16 = 0x8000;
/// Bit 14 of `chunk_count` marking adaptive interleaved multi-parity FEC
/// framing (multiple parity groups scaling with measured packet loss).
pub const FEC_MULTI_FLAG_BIT: u16 = 0x4000;
/// Mask extracting `data_chunks` from `chunk_count` when multi-parity FEC is set.
pub const FEC_MULTI_COUNT_MASK: u16 = 0x3FFF;
/// FR-17 chunk header size in bytes.
pub const CHUNK_HEADER_BYTES: usize = 8;
/// Inner per-chunk length prefix size (`actual_len: u16 LE`).
pub const FEC_BLOCK_LEN_BYTES: usize = 2;
/// Multi-parity header size inside parity chunks: `[group_count: u8, group_idx: u8]`.
pub const FEC_MULTI_META_BYTES: usize = 2;

/// Target wire message ceiling (~1100 B) for unordered `video-bytes` chunks so
/// each SCTP DATA chunk fits cleanly inside a single 1200 B UDP/DTLS datagram,
/// eliminating 16 KiB multi-fragment UDP loss amplification under 10–20% loss.
pub const UNORDERED_PMTU_CHUNK_BYTES: usize = 1_100;
/// Maximum payload bytes per unordered PMTU-safe FEC chunk (leaves room for
/// 8 B FR-17 header + 2 B inner length + 6 B framing headroom <= 1100 B).
pub const FEC_PMTU_MAX_CHUNK_DATA: usize = 1_084;

/// Adaptive FEC plan chosen for a frame of `data_chunks` at a given measured
/// loss ratio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecPlan {
    /// Number of interleaved XOR parity chunks to emit (`0` = plain FR-17).
    pub parity_chunks: usize,
    /// Number of extra duplicate parity chunks for v1-compat single-parity
    /// receivers when packet loss is heavy (`>= 8%`), protecting the parity
    /// packet itself from loss while remaining wire-compatible with v1 clients.
    pub v1_parity_copies: usize,
}

/// Adaptive FEC controller scaling parity overhead smoothly with measured
/// unordered DataChannel packet loss.
#[derive(Debug, Clone)]
pub struct AdaptiveFecController {
    smoothed_loss: f32,
}

impl Default for AdaptiveFecController {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveFecController {
    pub fn new() -> Self {
        Self { smoothed_loss: 0.0 }
    }

    /// Update the smoothed packet loss ratio (`0.0..=1.0`). Uses fast attack
    /// (α = 0.5) so sudden loss spikes raise protection immediately and slower
    /// decay (α = 0.2) so protection does not flap off prematurely.
    pub fn update_loss(&mut self, loss_ratio: f32) {
        let clamped = if loss_ratio.is_finite() {
            loss_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let alpha = if clamped > self.smoothed_loss { 0.5 } else { 0.2 };
        self.smoothed_loss += alpha * (clamped - self.smoothed_loss);
    }

    pub fn smoothed_loss(&self) -> f32 {
        self.smoothed_loss
    }

    /// Compute the adaptive parity plan for `data_chunks` at the current
    /// smoothed loss ratio.
    pub fn plan_for(&self, data_chunks: usize) -> FecPlan {
        Self::plan_for_loss(data_chunks, self.smoothed_loss)
    }

    /// Pure loss -> parity-count policy:
    /// * `< 1%` loss: 0 multi-parity groups (v1 keeps 1 single parity copy)
    /// * `1%..5%` loss: ~12.5% parity overhead (`ceil(N / 8)`, min 1)
    /// * `5%..12%` loss: ~25% parity overhead (`ceil(N / 4)`, min 1)
    /// * `12%..20%` loss: ~33% parity overhead (`ceil(N / 3)`, min 2 when N>=4)
    /// * `>= 20%` loss: up to 50% parity overhead (`ceil(N / 2)`, capped at `N`)
    pub fn plan_for_loss(data_chunks: usize, loss_ratio: f32) -> FecPlan {
        if data_chunks < 2 {
            return FecPlan {
                parity_chunks: 0,
                v1_parity_copies: 0,
            };
        }
        let loss = if loss_ratio.is_finite() {
            loss_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let (parity_chunks, v1_parity_copies) = if loss < 0.01 {
            (0, 1)
        } else if loss < 0.05 {
            (data_chunks.div_ceil(8).max(1), 1)
        } else if loss < 0.12 {
            (data_chunks.div_ceil(4).max(1), 2)
        } else if loss < 0.20 {
            let g = data_chunks.div_ceil(3).max(if data_chunks >= 4 { 2 } else { 1 });
            (g.min(data_chunks), 2)
        } else {
            let g = data_chunks.div_ceil(2).max(1);
            (g.min(data_chunks), 3)
        };
        FecPlan {
            parity_chunks: parity_chunks.min(u8::MAX as usize),
            v1_parity_copies,
        }
    }
}

/// Wire-compatible v1 adaptive encoder for current browsers (`rc-chunk-framing.ts`):
/// always emits standard v1 `FEC_FLAG_BIT` single-parity chunks, and duplicates
/// the parity chunk under elevated loss (`>= 5%` -> 2 copies, `>= 20%` -> 3
/// copies) so parity itself survives bursty UDP loss (v1 browsers harmlessly
/// deduplicate duplicate parity packets).
pub fn encode_fec_chunks_v1_adaptive(
    frame_seq: u32,
    payload: &[u8],
    max_chunk_data: usize,
    loss_ratio: f32,
) -> Vec<Vec<u8>> {
    let mut chunks = encode_fec_chunks(frame_seq, payload, max_chunk_data);
    if chunks.len() < 3 {
        return chunks;
    }
    let data_chunks = chunks.len() - 1;
    let plan = AdaptiveFecController::plan_for_loss(data_chunks, loss_ratio);
    if plan.v1_parity_copies > 1
        && let Some(parity) = chunks.last().cloned()
    {
        for _ in 1..plan.v1_parity_copies {
            chunks.push(parity.clone());
        }
    }
    chunks
}

/// Encode `payload` with adaptive interleaved multi-parity FEC scaling with
/// `loss_ratio`.
///
/// * When `plan.parity_chunks == 0` (clean link `< 1%` loss or single chunk):
///   emits plain FR-17 chunks (zero FEC overhead!).
/// * When `plan.parity_chunks == 1`: emits standard v1 single-parity FEC
///   (`FEC_FLAG_BIT`).
/// * When `plan.parity_chunks >= 2`: sets `FEC_FLAG_BIT | FEC_MULTI_FLAG_BIT`
///   and interleaves data chunks across `G = plan.parity_chunks` parity groups
///   (`chunk i` belongs to group `i % G`), tolerating up to `G` consecutive
///   packet drops in a single burst!
pub fn encode_adaptive_fec_chunks(
    frame_seq: u32,
    payload: &[u8],
    max_chunk_data: usize,
    loss_ratio: f32,
) -> Vec<Vec<u8>> {
    let max_data = max_chunk_data.max(1);
    if payload.is_empty() {
        return vec![fr17_raw_chunk(frame_seq, 0, 1, payload)];
    }
    let data_chunks = payload.len().div_ceil(max_data);
    let plan = AdaptiveFecController::plan_for_loss(data_chunks, loss_ratio);
    if plan.parity_chunks == 0 || data_chunks > (FEC_MULTI_COUNT_MASK as usize) {
        let count_u16 = data_chunks as u16;
        return payload
            .chunks(max_data)
            .enumerate()
            .map(|(i, s)| fr17_raw_chunk(frame_seq, i as u16, count_u16, s))
            .collect();
    }
    if plan.parity_chunks == 1 {
        return encode_fec_chunks(frame_seq, payload, max_data);
    }

    let groups = plan.parity_chunks.min(data_chunks).min(u8::MAX as usize);
    let wire_chunk_count = FEC_FLAG_BIT | FEC_MULTI_FLAG_BIT | (data_chunks as u16);
    let max_slice_len = payload.chunks(max_data).map(|c| c.len()).max().unwrap_or(0);
    let parity_block_len = FEC_BLOCK_LEN_BYTES + max_slice_len;
    let mut parity_blocks = vec![vec![0u8; parity_block_len]; groups];

    let mut out = Vec::with_capacity(data_chunks + groups);
    for (idx, slice) in payload.chunks(max_data).enumerate() {
        let len_le = (slice.len() as u16).to_le_bytes();
        let mut msg = Vec::with_capacity(CHUNK_HEADER_BYTES + FEC_BLOCK_LEN_BYTES + slice.len());
        msg.extend_from_slice(&frame_seq.to_le_bytes());
        msg.extend_from_slice(&(idx as u16).to_le_bytes());
        msg.extend_from_slice(&wire_chunk_count.to_le_bytes());
        msg.extend_from_slice(&len_le);
        msg.extend_from_slice(slice);

        let g = idx % groups;
        let pb = &mut parity_blocks[g];
        pb[0] ^= len_le[0];
        pb[1] ^= len_le[1];
        for (p, &b) in pb[2..2 + slice.len()].iter_mut().zip(slice.iter()) {
            *p ^= b;
        }
        out.push(msg);
    }

    for (g, pb) in parity_blocks.into_iter().enumerate() {
        let mut parity_msg =
            Vec::with_capacity(CHUNK_HEADER_BYTES + FEC_MULTI_META_BYTES + pb.len());
        parity_msg.extend_from_slice(&frame_seq.to_le_bytes());
        parity_msg.extend_from_slice(&((data_chunks + g) as u16).to_le_bytes());
        parity_msg.extend_from_slice(&wire_chunk_count.to_le_bytes());
        parity_msg.push(groups as u8);
        parity_msg.push(g as u8);
        parity_msg.extend_from_slice(&pb);
        out.push(parity_msg);
    }
    out
}

/// Reassemble a frame encoded by [`encode_adaptive_fec_chunks`] (supports plain
/// FR-17, v1 single-parity FEC, AND interleaved multi-parity FEC).
pub fn decode_adaptive_fec_chunks(chunks: &[&[u8]]) -> Result<Vec<u8>, String> {
    if chunks.is_empty() {
        return Err("no chunks supplied".to_string());
    }
    if chunks[0].len() < CHUNK_HEADER_BYTES {
        return Err("truncated chunk header".to_string());
    }
    let wire_count = u16::from_le_bytes(chunks[0][6..8].try_into().unwrap());
    if (wire_count & FEC_MULTI_FLAG_BIT) == 0 {
        return decode_fec_chunks(chunks);
    }

    let expected_seq = u32::from_le_bytes(chunks[0][0..4].try_into().unwrap());
    let data_chunks = (wire_count & FEC_MULTI_COUNT_MASK) as usize;
    if data_chunks == 0 {
        return Err("chunk_count cannot be 0".to_string());
    }
    let mut data_slots: Vec<Option<&[u8]>> = vec![None; data_chunks];
    let mut group_count: Option<usize> = None;
    let mut parity_slots: Vec<(usize, &[u8])> = Vec::new();

    for raw in chunks {
        if raw.len() < CHUNK_HEADER_BYTES {
            return Err("truncated chunk header".to_string());
        }
        let seq = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let idx = u16::from_le_bytes(raw[4..6].try_into().unwrap()) as usize;
        let wc = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        if seq != expected_seq || wc != wire_count {
            return Err("mismatched multi-FEC frame metadata".to_string());
        }
        let body = &raw[CHUNK_HEADER_BYTES..];
        if idx < data_chunks {
            data_slots[idx] = Some(body);
        } else {
            if body.len() < FEC_MULTI_META_BYTES {
                return Err("truncated multi-FEC parity metadata".to_string());
            }
            let gc = body[0] as usize;
            let gi = body[1] as usize;
            if gc == 0 || gi >= gc || idx != data_chunks + gi {
                return Err("invalid multi-FEC group metadata".to_string());
            }
            if let Some(prev_gc) = group_count
                && prev_gc != gc
            {
                return Err("inconsistent multi-FEC group_count".to_string());
            }
            group_count = Some(gc);
            parity_slots.push((gi, &body[FEC_MULTI_META_BYTES..]));
        }
    }

    let mut recovered: Vec<Option<Vec<u8>>> = vec![None; data_chunks];
    if data_slots.iter().any(Option::is_none) {
        let gc = group_count
            .ok_or_else(|| "missing data chunks with no multi-FEC parity received".to_string())?;
        let mut parity_by_group: Vec<Option<&[u8]>> = vec![None; gc];
        for (gi, pb) in parity_slots {
            parity_by_group[gi] = Some(pb);
        }
        for g in 0..gc {
            let missing_in_group: Vec<usize> = (g..data_chunks)
                .step_by(gc)
                .filter(|&i| data_slots[i].is_none())
                .collect();
            match missing_in_group.len() {
                0 => {}
                1 => {
                    let miss_idx = missing_in_group[0];
                    let parity = parity_by_group[g].ok_or_else(|| {
                        format!("missing data chunk {miss_idx} and parity for group {g}")
                    })?;
                    let mut rec = parity.to_vec();
                    for i in (g..data_chunks).step_by(gc) {
                        if let Some(block) = data_slots[i] {
                            if rec.len() < block.len() {
                                rec.resize(block.len(), 0);
                            }
                            for (r, &b) in rec.iter_mut().zip(block.iter()) {
                                *r ^= b;
                            }
                        }
                    }
                    recovered[miss_idx] = Some(rec);
                }
                n => {
                    return Err(format!(
                        "lost {n} data chunks in interleaved group {g}; unrecoverable"
                    ));
                }
            }
        }
    }

    let mut out = Vec::new();
    for i in 0..data_chunks {
        let block: &[u8] = data_slots[i]
            .or(recovered[i].as_deref())
            .ok_or_else(|| format!("missing chunk {i}"))?;
        if block.len() < FEC_BLOCK_LEN_BYTES {
            return Err(format!("FEC block {i} truncated"));
        }
        let actual_len = u16::from_le_bytes(block[0..2].try_into().unwrap()) as usize;
        if block.len() < FEC_BLOCK_LEN_BYTES + actual_len {
            return Err(format!("FEC block {i} shorter than declared actual_len"));
        }
        out.extend_from_slice(&block[2..2 + actual_len]);
    }
    Ok(out)
}

/// Minimum chunk count per frame before gentle micro-burst pacing triggers so
/// multi-chunk IDR keyframes do not overflow Wi-Fi / LTE UDP socket buffers.
pub const PACE_THRESHOLD_CHUNKS: usize = 8;
/// Pacing interval yielded every [`PACE_BURST_GROUP`] chunks on large bursts.
pub const PACE_BURST_GROUP: usize = 4;
pub const PACE_BURST_DELAY: Duration = Duration::from_micros(350);

/// Compute the gentle pacing delay before sending `chunk_idx` of a burst of
/// `total_chunks`. Returns `None` for small frames (`< 8` chunks).
#[inline]
pub fn pace_chunk_delay(chunk_idx: usize, total_chunks: usize) -> Option<Duration> {
    if total_chunks >= PACE_THRESHOLD_CHUNKS
        && chunk_idx > 0
        && (chunk_idx % PACE_BURST_GROUP == 0)
    {
        Some(PACE_BURST_DELAY)
    } else {
        None
    }
}

/// Asynchronous burst helper: yields gently between chunk groups when
/// `chunks.len() >= PACE_THRESHOLD_CHUNKS`.
pub async fn pace_chunks<F, Fut>(chunks: Vec<Vec<u8>>, mut send_fn: F) -> Result<(), String>
where
    F: FnMut(Vec<u8>) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let total = chunks.len();
    for (idx, chunk) in chunks.into_iter().enumerate() {
        if let Some(delay) = pace_chunk_delay(idx, total) {
            tokio::time::sleep(delay).await;
        }
        send_fn(chunk).await?;
    }
    Ok(())
}

/// Split `payload` into FR-17 + `dc-fec` wire chunks.
///
/// For `data_chunks >= 2` (and fitting within 15-bit `chunk_count`), returns
/// `data_chunks + 1` messages: `data_chunks` FEC-wrapped data chunks followed
/// by 1 XOR parity chunk. For `data_chunks == 1` (or empty payload), emits
/// one standard FR-17 chunk without `FEC_FLAG_BIT`.
pub fn encode_fec_chunks(frame_seq: u32, payload: &[u8], max_chunk_data: usize) -> Vec<Vec<u8>> {
    let max_data = max_chunk_data.max(1);
    if payload.is_empty() {
        return vec![fr17_raw_chunk(frame_seq, 0, 1, payload)];
    }

    let data_chunks = payload.len().div_ceil(max_data);
    if data_chunks < 2 || data_chunks > (FEC_FLAG_BIT as usize - 1) {
        // Fallback to plain FR-17 chunks when single-chunk or >32k chunks.
        let count_u16 = data_chunks as u16;
        return payload
            .chunks(max_data)
            .enumerate()
            .map(|(i, s)| fr17_raw_chunk(frame_seq, i as u16, count_u16, s))
            .collect();
    }

    // Clamp each slice length into u16 (`max_data <= 65533` in SCTP practice).
    debug_assert!(max_data <= u16::MAX as usize);
    let wire_chunk_count = FEC_FLAG_BIT | (data_chunks as u16);

    let max_slice_len = payload
        .chunks(max_data)
        .map(|c| c.len())
        .max()
        .unwrap_or(0);
    let parity_block_len = FEC_BLOCK_LEN_BYTES + max_slice_len;
    let mut parity_block = vec![0u8; parity_block_len];

    let mut out = Vec::with_capacity(data_chunks + 1);
    for (idx, slice) in payload.chunks(max_data).enumerate() {
        let len_le = (slice.len() as u16).to_le_bytes();
        let mut msg = Vec::with_capacity(CHUNK_HEADER_BYTES + FEC_BLOCK_LEN_BYTES + slice.len());
        msg.extend_from_slice(&frame_seq.to_le_bytes());
        msg.extend_from_slice(&(idx as u16).to_le_bytes());
        msg.extend_from_slice(&wire_chunk_count.to_le_bytes());
        msg.extend_from_slice(&len_le);
        msg.extend_from_slice(slice);

        // XOR [actual_len: u16 LE | slice] into zero-padded parity block.
        parity_block[0] ^= len_le[0];
        parity_block[1] ^= len_le[1];
        for (p, &b) in parity_block[2..2 + slice.len()].iter_mut().zip(slice.iter()) {
            *p ^= b;
        }
        out.push(msg);
    }

    let mut parity_msg = Vec::with_capacity(CHUNK_HEADER_BYTES + parity_block.len());
    parity_msg.extend_from_slice(&frame_seq.to_le_bytes());
    parity_msg.extend_from_slice(&(data_chunks as u16).to_le_bytes());
    parity_msg.extend_from_slice(&wire_chunk_count.to_le_bytes());
    parity_msg.extend_from_slice(&parity_block);
    out.push(parity_msg);

    out
}

fn fr17_raw_chunk(frame_seq: u32, chunk_idx: u16, chunk_count: u16, data: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CHUNK_HEADER_BYTES + data.len());
    msg.extend_from_slice(&frame_seq.to_le_bytes());
    msg.extend_from_slice(&chunk_idx.to_le_bytes());
    msg.extend_from_slice(&chunk_count.to_le_bytes());
    msg.extend_from_slice(data);
    msg
}

/// Reassemble a frame from wire chunks (tolerating out-of-order delivery and
/// recovering any single missing chunk when [`FEC_FLAG_BIT`] is active).
pub fn decode_fec_chunks(chunks: &[&[u8]]) -> Result<Vec<u8>, String> {
    if chunks.is_empty() {
        return Err("no chunks supplied".to_string());
    }

    let mut expected_seq: Option<u32> = None;
    let mut expected_wire_count: Option<u16> = None;

    struct Parsed<'a> {
        idx: usize,
        body: &'a [u8],
    }
    let mut parsed = Vec::with_capacity(chunks.len());

    for raw in chunks {
        if raw.len() < CHUNK_HEADER_BYTES {
            return Err("truncated chunk header".to_string());
        }
        let seq = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let idx = u16::from_le_bytes(raw[4..6].try_into().unwrap()) as usize;
        let wire_count = u16::from_le_bytes(raw[6..8].try_into().unwrap());

        if let Some(prev_seq) = expected_seq {
            if seq != prev_seq {
                return Err(format!("mismatched frame_seq {seq} != {prev_seq}"));
            }
        } else {
            expected_seq = Some(seq);
        }

        if let Some(prev_wc) = expected_wire_count {
            if wire_count != prev_wc {
                return Err(format!(
                    "mismatched chunk_count 0x{wire_count:04x} != 0x{prev_wc:04x}"
                ));
            }
        } else {
            expected_wire_count = Some(wire_count);
        }

        parsed.push(Parsed {
            idx,
            body: &raw[CHUNK_HEADER_BYTES..],
        });
    }

    let wire_count = expected_wire_count.unwrap();
    let fec_enabled = (wire_count & FEC_FLAG_BIT) != 0;
    let data_chunks = (wire_count & !FEC_FLAG_BIT) as usize;
    if data_chunks == 0 {
        return Err("chunk_count cannot be 0".to_string());
    }

    if !fec_enabled {
        let mut slots: Vec<Option<&[u8]>> = vec![None; data_chunks];
        for p in parsed {
            if p.idx >= data_chunks {
                return Err(format!("chunk_idx {} out of range {data_chunks}", p.idx));
            }
            slots[p.idx] = Some(p.body);
        }
        let total_len: usize = slots
            .iter()
            .enumerate()
            .map(|(i, s)| {
                s.map(|b| b.len())
                    .ok_or_else(|| format!("missing chunk {i} of {data_chunks}"))
            })
            .collect::<Result<Vec<usize>, _>>()?
            .into_iter()
            .sum();
        let mut frame = Vec::with_capacity(total_len);
        for s in slots.into_iter().flatten() {
            frame.extend_from_slice(s);
        }
        return Ok(frame);
    }

    let mut data_slots: Vec<Option<&[u8]>> = vec![None; data_chunks];
    let mut parity_slot: Option<&[u8]> = None;

    for p in parsed {
        if p.idx < data_chunks {
            data_slots[p.idx] = Some(p.body);
        } else if p.idx == data_chunks {
            parity_slot = Some(p.body);
        } else {
            return Err(format!("invalid FEC chunk_idx {}", p.idx));
        }
    }

    let missing_data: Vec<usize> = data_slots
        .iter()
        .enumerate()
        .filter_map(|(i, slot)| if slot.is_none() { Some(i) } else { None })
        .collect();

    let recovered_block: Option<Vec<u8>> = match missing_data.len() {
        0 => None,
        1 => {
            let parity = parity_slot.ok_or_else(|| {
                format!(
                    "missing data chunk {} AND parity chunk; unrecoverable",
                    missing_data[0]
                )
            })?;
            let mut rec = parity.to_vec();
            for (i, slot) in data_slots.iter().enumerate() {
                if let Some(block) = slot {
                    if rec.len() < block.len() {
                        rec.resize(block.len(), 0);
                    }
                    for (r, &b) in rec.iter_mut().zip(block.iter()) {
                        *r ^= b;
                    }
                } else {
                    debug_assert_eq!(i, missing_data[0]);
                }
            }
            Some(rec)
        }
        n => {
            return Err(format!("lost {n} data chunks; single-parity FEC needs <= 1 loss"));
        }
    };

    let mut out = Vec::new();
    for (i, slot) in data_slots.into_iter().enumerate() {
        let block: &[u8] = match slot {
            Some(b) => b,
            None => recovered_block
                .as_deref()
                .ok_or_else(|| format!("missing chunk {i}"))?,
        };
        if block.len() < FEC_BLOCK_LEN_BYTES {
            return Err(format!("FEC block {i} truncated ({} bytes)", block.len()));
        }
        let actual_len = u16::from_le_bytes(block[0..2].try_into().unwrap()) as usize;
        if block.len() < FEC_BLOCK_LEN_BYTES + actual_len {
            return Err(format!(
                "FEC block {i} shorter than declared actual_len {actual_len} (len={})",
                block.len()
            ));
        }
        out.extend_from_slice(&block[2..2 + actual_len]);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_payload(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 3)) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn single_chunk_uses_plain_fr17_and_roundtrips() {
        let payload = test_payload(900);
        let chunks = encode_fec_chunks(42, &payload, 1024);
        assert_eq!(chunks.len(), 1);
        let wc = u16::from_le_bytes(chunks[0][6..8].try_into().unwrap());
        assert_eq!(wc, 1, "single chunk must NOT set FEC_FLAG_BIT");
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        assert_eq!(decode_fec_chunks(&refs).unwrap(), payload);
    }

    #[test]
    fn fec_recovers_every_possible_single_chunk_drop_bit_for_bit() {
        // Non-multiple length so final data chunk is shorter than max_chunk_data.
        let payload = test_payload(5 * 1024 + 317);
        let chunks = encode_fec_chunks(77, &payload, 1024);
        // 6 data chunks + 1 parity chunk = 7 total wire messages.
        assert_eq!(chunks.len(), 7);
        let wire_count = u16::from_le_bytes(chunks[0][6..8].try_into().unwrap());
        assert_eq!(wire_count, FEC_FLAG_BIT | 6);

        // Drop each individual index 0..=6 (first, middle, short last, parity)
        // AND reverse order to verify unordered reassembly at the same time.
        for drop_idx in 0..chunks.len() {
            let mut subset: Vec<&[u8]> = chunks
                .iter()
                .enumerate()
                .filter_map(|(i, c)| if i == drop_idx { None } else { Some(c.as_slice()) })
                .collect();
            subset.reverse();
            let decoded = decode_fec_chunks(&subset)
                .unwrap_or_else(|e| panic!("failed recovery when dropping chunk {drop_idx}: {e}"));
            assert_eq!(
                decoded, payload,
                "recovered payload mismatch for drop_idx={drop_idx}"
            );
        }
    }

    #[test]
    fn two_losses_fail_cleanly_without_panicking() {
        let payload = test_payload(4 * 1024);
        let chunks = encode_fec_chunks(9, &payload, 1024);
        let subset = [chunks[1].as_slice(), chunks[2].as_slice(), chunks[4].as_slice()];
        assert!(decode_fec_chunks(&subset).is_err());
    }

    #[test]
    fn burst_pacing_triggers_only_for_large_frames() {
        assert_eq!(pace_chunk_delay(0, 8), None);
        assert_eq!(pace_chunk_delay(4, 7), None);
        assert_eq!(pace_chunk_delay(3, 12), None);
        assert_eq!(pace_chunk_delay(4, 8), Some(PACE_BURST_DELAY));
        assert_eq!(pace_chunk_delay(8, 12), Some(PACE_BURST_DELAY));
    }

    #[test]
    fn pmtu_chunk_size_fits_single_udp_datagram_and_adaptive_fec_scales_with_loss() {
        assert!(
            FEC_PMTU_MAX_CHUNK_DATA + CHUNK_HEADER_BYTES + FEC_BLOCK_LEN_BYTES
                <= UNORDERED_PMTU_CHUNK_BYTES
        );
        let payload = test_payload(12 * FEC_PMTU_MAX_CHUNK_DATA + 211); // 13 data chunks

        // Clean link (0% loss): 0 parity chunks (plain FR-17).
        let clean = encode_adaptive_fec_chunks(1, &payload, FEC_PMTU_MAX_CHUNK_DATA, 0.0);
        assert_eq!(clean.len(), 13);
        let clean_refs: Vec<&[u8]> = clean.iter().map(Vec::as_slice).collect();
        assert_eq!(decode_adaptive_fec_chunks(&clean_refs).unwrap(), payload);

        // Moderate loss (8%): scales parity upward (~25% -> 4 groups).
        let med = encode_adaptive_fec_chunks(2, &payload, FEC_PMTU_MAX_CHUNK_DATA, 0.08);
        assert_eq!(med.len(), 13 + 4);

        // Severe 20% loss: scales to 50% interleaved parity (7 groups for 13 chunks)
        // and recovers a 4-packet consecutive burst loss bit-for-bit!
        let heavy = encode_adaptive_fec_chunks(3, &payload, FEC_PMTU_MAX_CHUNK_DATA, 0.22);
        assert_eq!(heavy.len(), 13 + 7);
        assert!(
            heavy.iter().all(|c| c.len() <= UNORDERED_PMTU_CHUNK_BYTES),
            "every PMTU-safe chunk must fit within {UNORDERED_PMTU_CHUNK_BYTES} B"
        );
        // Drop 4 consecutive chunks (indices 3, 4, 5, 6) -> ~30% burst loss!
        let surviving: Vec<&[u8]> = heavy
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!(3..=6).contains(&i)).then_some(c.as_slice()))
            .collect();
        assert_eq!(
            decode_adaptive_fec_chunks(&surviving).unwrap(),
            payload,
            "interleaved adaptive FEC must recover multi-packet burst drops under 20%+ loss"
        );

        // v1-compat adaptive encoder duplicates parity under heavy loss while
        // keeping standard v1 framing decodable by existing browsers.
        let v1_heavy = encode_fec_chunks_v1_adaptive(4, &payload, FEC_PMTU_MAX_CHUNK_DATA, 0.22);
        assert_eq!(v1_heavy.len(), 13 + 3);
        let mut ctrl = AdaptiveFecController::new();
        ctrl.update_loss(0.25);
        assert!(ctrl.plan_for(12).parity_chunks >= 4);
    }
}
