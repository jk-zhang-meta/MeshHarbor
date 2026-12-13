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
/// FR-17 chunk header size in bytes.
pub const CHUNK_HEADER_BYTES: usize = 8;
/// Inner per-chunk length prefix size (`actual_len: u16 LE`).
pub const FEC_BLOCK_LEN_BYTES: usize = 2;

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
}
