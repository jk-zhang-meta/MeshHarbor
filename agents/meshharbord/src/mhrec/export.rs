// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Recording exporters:
//! - `.mhrec`: byte-exact over all retained ranges preserving `CompactionGap` markers & offsets
//! - `.cast`: Asciicast JSONL UTF-8 export reporting exact `replaced_non_utf8_bytes` count

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use super::format::{
    FrameHeader, FrameKind, MHREC_HEADER_LEN, MHREC_TRAILER_LEN, SealedFrame,
};
use super::recorder::{
    CompactionGapRecord, MANIFEST_FILE_NAME, MhRecError, MhRecManifest, RetainedRange,
};

/// Read and CRC32C-verify the next framed `MHRec` record incrementally from a reader
/// without ever reading an entire multi-megabyte segment file into memory at once.
fn read_next_sealed_frame<R: Read>(
    reader: &mut R,
) -> Result<Option<(SealedFrame, Vec<u8>)>, MhRecError> {
    let mut hdr_buf = [0u8; MHREC_HEADER_LEN];
    let mut read_so_far = 0usize;
    while read_so_far < MHREC_HEADER_LEN {
        match reader.read(&mut hdr_buf[read_so_far..])? {
            0 => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(MhRecError::Format(
                    super::format::MhRecFormatError::TruncatedFrame,
                ));
            }
            n => read_so_far += n,
        }
    }
    let header = FrameHeader::decode(&hdr_buf)?;
    let rest_len = (header.payload_len as usize).saturating_add(MHREC_TRAILER_LEN);
    let mut raw = Vec::with_capacity(MHREC_HEADER_LEN.saturating_add(rest_len));
    raw.extend_from_slice(&hdr_buf);
    raw.resize(MHREC_HEADER_LEN + rest_len, 0);
    reader.read_exact(&mut raw[MHREC_HEADER_LEN..]).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            MhRecError::Format(super::format::MhRecFormatError::TruncatedFrame)
        } else {
            MhRecError::Io(e)
        }
    })?;
    let (frame, consumed) = SealedFrame::decode_from_slice(&raw)?;
    debug_assert_eq!(consumed, raw.len());
    Ok(Some((frame, raw)))
}

/// Result of a byte-exact `.mhrec` export across retained Head + CompactionGap + Tail segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MhRecExportReport {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub frame_count: u64,
    pub retained_ranges: Vec<RetainedRange>,
    pub gap_markers: Vec<CompactionGapRecord>,
}

/// Result of an Asciicast UTF-8 `.cast` export with exact lossy-replacement telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsciicastExportReport {
    pub output_bytes: Vec<u8>,
    pub event_count: u64,
    /// Exact count of invalid UTF-8 bytes replaced with `U+FFFD` during export.
    pub replaced_non_utf8_bytes: u64,
    pub compaction_gaps_encountered: u64,
}

/// Export all retained ranges of an `MHRec` recording directory byte-for-byte, verifying
/// every frame's CRC32C and preserving `CompactionGap` markers and original offsets.
pub fn export_mhrec(dir: &Path) -> Result<MhRecExportReport, MhRecError> {
    export_mhrec_bounded(dir, usize::MAX)
}

/// Export all retained ranges of an `MHRec` recording directory byte-for-byte while
/// enforcing `max_bytes` incrementally BEFORE buffering each frame (never materializing
/// an unbounded allocation first — `Board A F4`).
pub fn export_mhrec_bounded(dir: &Path, max_bytes: usize) -> Result<MhRecExportReport, MhRecError> {
    let _worker_guard = crate::ssh_persist::resource_broker()
        .try_acquire_worker_guard()
        .map_err(|e| MhRecError::Unavailable(format!("export worker cap reached: {e}")))?;
    let manifest_raw = fs::read(dir.join(MANIFEST_FILE_NAME))?;
    let manifest: MhRecManifest = serde_json::from_slice(&manifest_raw)?;

    let declared_total = manifest.total_compressed_bytes as usize;
    if declared_total > max_bytes {
        return Err(MhRecError::Unavailable(format!(
            "mhrec export {} bytes exceeds cap {}",
            manifest.total_compressed_bytes, max_bytes
        )));
    }

    let mut out = Vec::with_capacity(declared_total.min(max_bytes).min(2 * 1024 * 1024));
    let mut frame_count = 0u64;

    for seg in &manifest.segments {
        let mut reader = BufReader::new(File::open(dir.join(&seg.file_name))?);
        while let Some((_frame, raw_frame)) = read_next_sealed_frame(&mut reader)? {
            let projected = out.len().saturating_add(raw_frame.len());
            if projected > max_bytes {
                return Err(MhRecError::Unavailable(format!(
                    "mhrec export exceeds cap {} bytes",
                    max_bytes
                )));
            }
            out.extend_from_slice(&raw_frame);
            frame_count += 1;
        }
    }

    let sha256 = hex::encode(Sha256::digest(&out));
    Ok(MhRecExportReport {
        bytes: out,
        sha256,
        frame_count,
        retained_ranges: manifest.retained_ranges,
        gap_markers: manifest.gap_markers,
    })
}

/// Decode arbitrary bytes to valid UTF-8, replacing invalid sequences with `U+FFFD`
/// and returning `(decoded_string, exact_replaced_invalid_byte_count)`.
pub fn decode_utf8_counting_replaced_bytes(mut input: &[u8]) -> (String, u64) {
    let mut out = String::with_capacity(input.len());
    let mut replaced_bytes = 0u64;
    while !input.is_empty() {
        match std::str::from_utf8(input) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    out.push_str(std::str::from_utf8(&input[..valid_up_to]).unwrap());
                }
                let bad_len = err.error_len().unwrap_or(input.len() - valid_up_to);
                replaced_bytes = replaced_bytes.saturating_add(bad_len as u64);
                out.push('\u{FFFD}');
                input = &input[valid_up_to + bad_len..];
            }
        }
    }
    (out, replaced_bytes)
}

/// Incrementally decode UTF-8 bytes, holding back any incomplete trailing multi-byte
/// UTF-8 sequence (1..=3 bytes) in the returned carry buffer so characters split across
/// contiguous output frames are never corrupted (`P2 #4`).
pub fn decode_utf8_streaming(mut input: &[u8]) -> (String, u64, Vec<u8>) {
    let mut out = String::with_capacity(input.len());
    let mut replaced_bytes = 0u64;
    let mut carry = Vec::new();
    while !input.is_empty() {
        match std::str::from_utf8(input) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0 {
                    out.push_str(std::str::from_utf8(&input[..valid_up_to]).unwrap());
                }
                match err.error_len() {
                    Some(bad_len) => {
                        replaced_bytes = replaced_bytes.saturating_add(bad_len as u64);
                        out.push('\u{FFFD}');
                        input = &input[valid_up_to + bad_len..];
                    }
                    None => {
                        // Incomplete multi-byte UTF-8 sequence at frame boundary: carry over!
                        carry.extend_from_slice(&input[valid_up_to..]);
                        break;
                    }
                }
            }
        }
    }
    (out, replaced_bytes, carry)
}

fn parse_resize_payload(plain: &[u8]) -> Option<(u16, u16)> {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(plain)
        && let (Some(c), Some(r)) = (val.get("cols").and_then(|v| v.as_u64()), val.get("rows").and_then(|v| v.as_u64()))
    {
        return Some((c.clamp(1, u16::MAX as u64) as u16, r.clamp(1, u16::MAX as u64) as u16));
    }
    let text = std::str::from_utf8(plain).ok()?.trim();
    let (c, r) = text.split_once('x').or_else(|| text.split_once('X'))?;
    let cols = c.trim().parse::<u16>().ok()?;
    let rows = r.trim().parse::<u16>().ok()?;
    Some((cols.max(1), rows.max(1)))
}

/// Export an `MHRec` recording directory to Asciicast JSONL (UTF-8), explicitly reporting
/// exact `replaced_non_utf8_bytes` and `compaction_gaps_encountered`, exporting `Keyframe`
/// restoration payloads and `Resize` events in exact relative order (`P1 #17`), and carrying
/// split UTF-8 characters across contiguous `Output` and `Resize` frames (`P2 #4`, `P2-A`).
pub fn export_asciicast(
    dir: &Path,
    override_cols: Option<u16>,
    override_rows: Option<u16>,
) -> Result<AsciicastExportReport, MhRecError> {
    export_asciicast_bounded(dir, override_cols, override_rows, usize::MAX)
}

/// Export an `MHRec` recording directory to Asciicast JSONL (UTF-8) while enforcing
/// `max_bytes` incrementally BEFORE appending each line (`Board A F4`, `P2-A`).
pub fn export_asciicast_bounded(
    dir: &Path,
    override_cols: Option<u16>,
    override_rows: Option<u16>,
    max_bytes: usize,
) -> Result<AsciicastExportReport, MhRecError> {
    let _worker_guard = crate::ssh_persist::resource_broker()
        .try_acquire_worker_guard()
        .map_err(|e| MhRecError::Unavailable(format!("export worker cap reached: {e}")))?;
    let manifest_raw = fs::read(dir.join(MANIFEST_FILE_NAME))?;
    let manifest: MhRecManifest = serde_json::from_slice(&manifest_raw)?;

    let width = override_cols.unwrap_or(manifest.cols.max(1));
    let height = override_rows.unwrap_or(manifest.rows.max(1));
    let base_ts_ms = manifest.started_at_unix_ms;
    let header_line = serde_json::json!({
        "version": 2,
        "width": width,
        "height": height,
        "timestamp": base_ts_ms / 1_000,
    })
    .to_string();

    let mut lines = String::new();
    let push_line_bounded = |buf: &mut String, line: &str| -> Result<(), MhRecError> {
        let needed = buf.len().saturating_add(line.len()).saturating_add(1);
        if needed > max_bytes {
            return Err(MhRecError::Unavailable(format!(
                "cast export exceeds cap {} bytes",
                max_bytes
            )));
        }
        buf.push_str(line);
        buf.push('\n');
        Ok(())
    };
    push_line_bounded(&mut lines, &header_line)?;

    let mut event_count = 0u64;
    let mut replaced_non_utf8_bytes = 0u64;
    let mut compaction_gaps_encountered = 0u64;
    let mut utf8_carry: Vec<u8> = Vec::new();
    let mut last_output_end_offset: Option<u64> = None;
    let mut last_output_rel_secs: f64 = 0.0;

    let flush_utf8_carry = |carry: &mut Vec<u8>,
                            rel_secs: f64,
                            lines: &mut String,
                            event_count: &mut u64,
                            replaced_total: &mut u64|
     -> Result<(), MhRecError> {
        if carry.is_empty() {
            return Ok(());
        }
        let leftover = std::mem::take(carry);
        let (flushed, replaced) = decode_utf8_counting_replaced_bytes(&leftover);
        *replaced_total = replaced_total.saturating_add(replaced);
        if !flushed.is_empty() {
            let row = serde_json::json!([rel_secs, "o", flushed]).to_string();
            push_line_bounded(lines, &row)?;
            *event_count += 1;
        }
        Ok(())
    };

    for seg in &manifest.segments {
        let mut reader = BufReader::new(File::open(dir.join(&seg.file_name))?);
        while let Some((frame, _raw_frame)) = read_next_sealed_frame(&mut reader)? {
            let rel_secs = frame.header.ts_start_ms.saturating_sub(base_ts_ms) as f64 / 1_000.0;
            match frame.header.frame_kind {
                FrameKind::Output => {
                    if let Some(prev_end) = last_output_end_offset
                        && frame.header.raw_offset_start != prev_end
                    {
                        flush_utf8_carry(
                            &mut utf8_carry,
                            last_output_rel_secs,
                            &mut lines,
                            &mut event_count,
                            &mut replaced_non_utf8_bytes,
                        )?;
                    }
                    let plain = frame.decompress()?;
                    let combined: Vec<u8> = if utf8_carry.is_empty() {
                        plain
                    } else {
                        let mut buf = std::mem::take(&mut utf8_carry);
                        buf.extend_from_slice(&plain);
                        buf
                    };
                    let (utf8_text, replaced, next_carry) = decode_utf8_streaming(&combined);
                    replaced_non_utf8_bytes = replaced_non_utf8_bytes.saturating_add(replaced);
                    utf8_carry = next_carry;
                    last_output_end_offset = Some(frame.header.raw_offset_end);
                    last_output_rel_secs = rel_secs;
                    if !utf8_text.is_empty() {
                        let row = serde_json::json!([rel_secs, "o", utf8_text]).to_string();
                        push_line_bounded(&mut lines, &row)?;
                        event_count += 1;
                    }
                }
                FrameKind::Keyframe => {
                    flush_utf8_carry(
                        &mut utf8_carry,
                        last_output_rel_secs,
                        &mut lines,
                        &mut event_count,
                        &mut replaced_non_utf8_bytes,
                    )?;
                    last_output_end_offset = None;
                    let plain = frame.decompress()?;
                    let (utf8_text, replaced) = decode_utf8_counting_replaced_bytes(&plain);
                    replaced_non_utf8_bytes = replaced_non_utf8_bytes.saturating_add(replaced);
                    if !utf8_text.is_empty() {
                        let row = serde_json::json!([rel_secs, "o", utf8_text]).to_string();
                        push_line_bounded(&mut lines, &row)?;
                        event_count += 1;
                    }
                }
                FrameKind::Resize => {
                    // Preserve `utf8_carry` and `last_output_end_offset` across `Resize`
                    // metadata frames because raw PTY output remains byte-contiguous (`P2-A`).
                    let plain = frame.decompress()?;
                    if let Some((cols, rows)) = parse_resize_payload(&plain) {
                        let row =
                            serde_json::json!([rel_secs, "r", format!("{cols}x{rows}")]).to_string();
                        push_line_bounded(&mut lines, &row)?;
                        event_count += 1;
                    }
                }
                FrameKind::CompactionGap => {
                    flush_utf8_carry(
                        &mut utf8_carry,
                        last_output_rel_secs,
                        &mut lines,
                        &mut event_count,
                        &mut replaced_non_utf8_bytes,
                    )?;
                    last_output_end_offset = None;
                    compaction_gaps_encountered += 1;
                    let marker = serde_json::json!([
                        rel_secs,
                        "m",
                        format!(
                            "compaction_gap:{}..{}",
                            frame.header.raw_offset_start, frame.header.raw_offset_end
                        )
                    ])
                    .to_string();
                    push_line_bounded(&mut lines, &marker)?;
                    event_count += 1;
                }
                FrameKind::KeyframeOmitted => {
                    flush_utf8_carry(
                        &mut utf8_carry,
                        last_output_rel_secs,
                        &mut lines,
                        &mut event_count,
                        &mut replaced_non_utf8_bytes,
                    )?;
                    last_output_end_offset = None;
                }
                FrameKind::CommandMarker => {}
            }
        }
    }

    flush_utf8_carry(
        &mut utf8_carry,
        last_output_rel_secs,
        &mut lines,
        &mut event_count,
        &mut replaced_non_utf8_bytes,
    )?;

    Ok(AsciicastExportReport {
        output_bytes: lines.into_bytes(),
        event_count,
        replaced_non_utf8_bytes,
        compaction_gaps_encountered,
    })
}

/// One decoded timeline event emitted by [`export_replay_events`] for Desktop/Web
/// timestamp-driven playback, frame reconstruction, and chapter/search seeking.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplayEventItem {
    pub offset_ms: u64,
    pub raw_offset: u64,
    pub kind: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
}

/// Bounded zero-disk timeline replay report decoded directly from an `MHRec` directory.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReplayEventsReport {
    pub cols: u16,
    pub rows: u16,
    pub duration_ms: u64,
    pub events: Vec<ReplayEventItem>,
    pub replaced_non_utf8_bytes: u64,
    pub compaction_gaps: u64,
    pub truncated: bool,
}

/// Decode real `MHRec` frames into timestamp-ordered replay events (`output`,
/// `keyframe`, `resize`, `compaction_gap`, `keyframe_omitted`, `command_marker`)
/// strictly bounded by `max_events` and `max_bytes` with incremental UTF-8 carry.
pub fn export_replay_events(
    dir: &Path,
    max_events: usize,
    max_bytes: usize,
) -> Result<ReplayEventsReport, MhRecError> {
    let _worker_guard = crate::ssh_persist::resource_broker()
        .try_acquire_worker_guard()
        .map_err(|e| MhRecError::Unavailable(format!("export worker cap reached: {e}")))?;
    let manifest_raw = fs::read(dir.join(MANIFEST_FILE_NAME))?;
    let manifest: MhRecManifest = serde_json::from_slice(&manifest_raw)?;

    let cols = manifest.cols.max(1);
    let rows = manifest.rows.max(1);
    let base_ts_ms = manifest.started_at_unix_ms;
    let event_cap = max_events.clamp(1, 20_000);
    let byte_cap = max_bytes.clamp(1024, 2 * 1024 * 1024);

    let mut events = Vec::new();
    let mut emitted_bytes = 0usize;
    let mut replaced_non_utf8_bytes = 0u64;
    let mut compaction_gaps = 0u64;
    let mut duration_ms = 0u64;
    let mut truncated = false;
    let mut utf8_carry: Vec<u8> = Vec::new();
    let mut last_output_end_offset: Option<u64> = None;
    let mut last_output_offset_ms = 0u64;
    let mut last_output_raw_offset = 0u64;

    let flush_carry = |carry: &mut Vec<u8>,
                       offset_ms: u64,
                       raw_offset: u64,
                       events: &mut Vec<ReplayEventItem>,
                       emitted_bytes: &mut usize,
                       replaced_total: &mut u64| {
        if carry.is_empty() {
            return;
        }
        let leftover = std::mem::take(carry);
        let (flushed, replaced) = decode_utf8_counting_replaced_bytes(&leftover);
        *replaced_total = replaced_total.saturating_add(replaced);
        if !flushed.is_empty() {
            *emitted_bytes = emitted_bytes.saturating_add(flushed.len());
            events.push(ReplayEventItem {
                offset_ms,
                raw_offset,
                kind: "output".to_string(),
                data: flushed,
                cols: None,
                rows: None,
            });
        }
    };

    'outer: for seg in &manifest.segments {
        let mut reader = BufReader::new(File::open(dir.join(&seg.file_name))?);
        while let Some((frame, _raw_frame)) = read_next_sealed_frame(&mut reader)? {
            if events.len() >= event_cap || emitted_bytes >= byte_cap {
                truncated = true;
                break 'outer;
            }

            let offset_ms = frame.header.ts_start_ms.saturating_sub(base_ts_ms);
            duration_ms = duration_ms.max(frame.header.ts_end_ms.saturating_sub(base_ts_ms));
            let raw_offset = frame.header.raw_offset_start;

            match frame.header.frame_kind {
                FrameKind::Output => {
                    if let Some(prev_end) = last_output_end_offset
                        && raw_offset != prev_end
                    {
                        flush_carry(
                            &mut utf8_carry,
                            last_output_offset_ms,
                            last_output_raw_offset,
                            &mut events,
                            &mut emitted_bytes,
                            &mut replaced_non_utf8_bytes,
                        );
                        if events.len() >= event_cap || emitted_bytes >= byte_cap {
                            truncated = true;
                            break 'outer;
                        }
                    }
                    let plain = frame.decompress()?;
                    let combined: Vec<u8> = if utf8_carry.is_empty() {
                        plain
                    } else {
                        let mut buf = std::mem::take(&mut utf8_carry);
                        buf.extend_from_slice(&plain);
                        buf
                    };
                    let (utf8_text, replaced, next_carry) = decode_utf8_streaming(&combined);
                    replaced_non_utf8_bytes = replaced_non_utf8_bytes.saturating_add(replaced);
                    utf8_carry = next_carry;
                    last_output_end_offset = Some(frame.header.raw_offset_end);
                    last_output_offset_ms = offset_ms;
                    last_output_raw_offset = raw_offset;
                    if !utf8_text.is_empty() {
                        if emitted_bytes.saturating_add(utf8_text.len()) > byte_cap {
                            truncated = true;
                            break 'outer;
                        }
                        emitted_bytes = emitted_bytes.saturating_add(utf8_text.len());
                        events.push(ReplayEventItem {
                            offset_ms,
                            raw_offset,
                            kind: "output".to_string(),
                            data: utf8_text,
                            cols: None,
                            rows: None,
                        });
                    }
                }
                FrameKind::Keyframe => {
                    flush_carry(
                        &mut utf8_carry,
                        last_output_offset_ms,
                        last_output_raw_offset,
                        &mut events,
                        &mut emitted_bytes,
                        &mut replaced_non_utf8_bytes,
                    );
                    last_output_end_offset = None;
                    let plain = frame.decompress()?;
                    let (utf8_text, replaced) = decode_utf8_counting_replaced_bytes(&plain);
                    replaced_non_utf8_bytes = replaced_non_utf8_bytes.saturating_add(replaced);
                    if !utf8_text.is_empty() {
                        if emitted_bytes.saturating_add(utf8_text.len()) > byte_cap {
                            truncated = true;
                            break 'outer;
                        }
                        emitted_bytes = emitted_bytes.saturating_add(utf8_text.len());
                        events.push(ReplayEventItem {
                            offset_ms,
                            raw_offset,
                            kind: "keyframe".to_string(),
                            data: utf8_text,
                            cols: None,
                            rows: None,
                        });
                    }
                }
                FrameKind::Resize => {
                    // Preserve UTF-8 carry across Resize frames (`P2-A`).
                    let plain = frame.decompress()?;
                    if let Some((c, r)) = parse_resize_payload(&plain) {
                        events.push(ReplayEventItem {
                            offset_ms,
                            raw_offset,
                            kind: "resize".to_string(),
                            data: String::new(),
                            cols: Some(c),
                            rows: Some(r),
                        });
                    }
                }
                FrameKind::CompactionGap => {
                    flush_carry(
                        &mut utf8_carry,
                        last_output_offset_ms,
                        last_output_raw_offset,
                        &mut events,
                        &mut emitted_bytes,
                        &mut replaced_non_utf8_bytes,
                    );
                    last_output_end_offset = None;
                    compaction_gaps += 1;
                    let msg = format!(
                        "\r\n[compaction_gap: {}..{}]\r\n",
                        frame.header.raw_offset_start, frame.header.raw_offset_end
                    );
                    if emitted_bytes.saturating_add(msg.len()) > byte_cap {
                        truncated = true;
                        break 'outer;
                    }
                    emitted_bytes = emitted_bytes.saturating_add(msg.len());
                    events.push(ReplayEventItem {
                        offset_ms,
                        raw_offset,
                        kind: "compaction_gap".to_string(),
                        data: msg,
                        cols: None,
                        rows: None,
                    });
                }
                FrameKind::KeyframeOmitted => {
                    flush_carry(
                        &mut utf8_carry,
                        last_output_offset_ms,
                        last_output_raw_offset,
                        &mut events,
                        &mut emitted_bytes,
                        &mut replaced_non_utf8_bytes,
                    );
                    last_output_end_offset = None;
                    events.push(ReplayEventItem {
                        offset_ms,
                        raw_offset,
                        kind: "keyframe_omitted".to_string(),
                        data: String::new(),
                        cols: None,
                        rows: None,
                    });
                }
                FrameKind::CommandMarker => {
                    let plain = frame.decompress().unwrap_or_default();
                    let text = String::from_utf8_lossy(&plain).into_owned();
                    if emitted_bytes.saturating_add(text.len()) > byte_cap {
                        truncated = true;
                        break 'outer;
                    }
                    emitted_bytes = emitted_bytes.saturating_add(text.len());
                    events.push(ReplayEventItem {
                        offset_ms,
                        raw_offset,
                        kind: "command_marker".to_string(),
                        data: text,
                        cols: None,
                        rows: None,
                    });
                }
            }
        }
    }

    if !truncated {
        flush_carry(
            &mut utf8_carry,
            last_output_offset_ms,
            last_output_raw_offset,
            &mut events,
            &mut emitted_bytes,
            &mut replaced_non_utf8_bytes,
        );
    }

    Ok(ReplayEventsReport {
        cols,
        rows,
        duration_ms,
        events,
        replaced_non_utf8_bytes,
        compaction_gaps,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mhrec::recorder::{MhRecConfig, MhRecRecorder};
    use tempfile::TempDir;
    use uuid::Uuid;

    #[test]
    fn mhrec_and_asciicast_exporters_preserve_bytes_and_report_exact_non_utf8_replacements() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("exp");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            100,
            30,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();

        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_001_000,
            1_700_000_001_100,
            0,
            b"valid utf8\r\n",
            None,
        )
        .unwrap();
        // Inject 3 invalid UTF-8 bytes: 0xFF, 0xFE, 0x80
        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_002_000,
            1_700_000_002_100,
            12,
            b"bin:\xFF\xFEend\x80",
            None,
        )
        .unwrap();

        let mhrec_exp = export_mhrec(&rec_dir).unwrap();
        assert_eq!(mhrec_exp.frame_count, 2);
        assert_eq!(&mhrec_exp.bytes[0..4], b"MHRC");
        // Verify byte-exact stream decodes cleanly back to the exact 2 frames.
        let (f1, n1) = SealedFrame::decode_from_slice(&mhrec_exp.bytes).unwrap();
        let (f2, n2) = SealedFrame::decode_from_slice(&mhrec_exp.bytes[n1..]).unwrap();
        assert_eq!(n1 + n2, mhrec_exp.bytes.len());
        assert_eq!(f1.decompress().unwrap(), b"valid utf8\r\n");
        assert_eq!(f2.decompress().unwrap(), b"bin:\xFF\xFEend\x80");

        let cast_exp = export_asciicast(&rec_dir, None, None).unwrap();
        assert_eq!(cast_exp.event_count, 2);
        assert_eq!(
            cast_exp.replaced_non_utf8_bytes, 3,
            "must report exact count of invalid UTF-8 bytes replaced"
        );
        let text = String::from_utf8(cast_exp.output_bytes).expect("asciicast output is valid UTF-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let hdr: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(hdr["version"], 2);
        assert_eq!(hdr["width"], 100);
        assert_eq!(hdr["height"], 30);
        assert!(lines[2].contains("\\ufffd") || lines[2].contains('\u{FFFD}'));
    }

    #[test]
    fn asciicast_export_preserves_keyframes_resizes_and_split_multibyte_utf8() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("exp-rich");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            80,
            24,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();

        // Split 4-byte emoji 🚀 (`F0 9F 9A 80`) across two contiguous output frames!
        let rocket = "🚀".as_bytes();
        let mut part1 = b"hi ".to_vec();
        part1.extend_from_slice(&rocket[..2]);
        let mut part2 = rocket[2..].to_vec();
        part2.extend_from_slice(b"!");

        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_001_000,
            1_700_000_001_010,
            0,
            &part1,
            None,
        )
        .unwrap();
        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_001_020,
            1_700_000_001_030,
            part1.len() as u64,
            &part2,
            None,
        )
        .unwrap();
        let off = (part1.len() + part2.len()) as u64;

        // Resize frame (`"r"`, `"132x40"`).
        rec.append_frame_raw(
            FrameKind::Resize,
            1_700_000_002_000,
            1_700_000_002_000,
            off,
            off,
            br#"{"cols":132,"rows":40}"#,
        )
        .unwrap();

        // Keyframe restoration payload (`"o"`, escape restoration sequence).
        rec.append_frame_raw(
            FrameKind::Keyframe,
            1_700_000_003_000,
            1_700_000_003_000,
            off,
            off,
            b"\x1b[2J\x1b[Hrestored",
        )
        .unwrap();

        // Incomplete UTF-8 followed by a CompactionGap MUST flush as U+FFFD (2 replaced bytes).
        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_004_000,
            1_700_000_004_010,
            off,
            &rocket[..2],
            None,
        )
        .unwrap();
        rec.append_frame_raw(
            FrameKind::CompactionGap,
            1_700_000_005_000,
            1_700_000_005_000,
            off + 2,
            off + 100,
            b"{}",
        )
        .unwrap();

        let cast = export_asciicast(&rec_dir, None, None).unwrap();
        assert_eq!(
            cast.replaced_non_utf8_bytes, 2,
            "contiguous split emoji must have 0 replacements; only the truncated pre-gap prefix counts"
        );
        assert_eq!(cast.compaction_gaps_encountered, 1);

        let text = String::from_utf8(cast.output_bytes).unwrap();
        let rows: Vec<serde_json::Value> = text
            .lines()
            .skip(1)
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0][1], "o");
        assert_eq!(rows[0][2], "hi ");
        assert_eq!(rows[1][1], "o");
        assert_eq!(rows[1][2], "🚀!");
        assert_eq!(rows[2][1], "r");
        assert_eq!(rows[2][2], "132x40");
        assert_eq!(rows[3][1], "o");
        assert_eq!(rows[3][2], "\x1b[2J\x1b[Hrestored");
        assert_eq!(rows[4][1], "o");
        assert_eq!(rows[4][2], "\u{FFFD}");
        assert_eq!(rows[5][1], "m");
    }

    #[test]
    fn resize_frame_preserves_utf8_carry_and_bounded_exporters_enforce_cap_incrementally() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("exp-resize-carry");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            80,
            24,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();

        let rocket = "🚀".as_bytes();
        let mut first = b"pre ".to_vec();
        first.extend_from_slice(&rocket[..2]);
        let mut second = rocket[2..].to_vec();
        second.extend_from_slice(b" post");

        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_001_000,
            1_700_000_001_010,
            0,
            &first,
            None,
        )
        .unwrap();
        // Intervening Resize frame MUST NOT corrupt the split 4-byte UTF-8 sequence!
        rec.append_frame_raw(
            FrameKind::Resize,
            1_700_000_001_015,
            1_700_000_001_015,
            first.len() as u64,
            first.len() as u64,
            br#"{"cols":100,"rows":30}"#,
        )
        .unwrap();
        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_001_020,
            1_700_000_001_030,
            first.len() as u64,
            &second,
            None,
        )
        .unwrap();

        let cast = export_asciicast(&rec_dir, None, None).unwrap();
        assert_eq!(cast.replaced_non_utf8_bytes, 0);
        let cast_str = String::from_utf8(cast.output_bytes).unwrap();
        assert!(cast_str.contains("🚀 post"), "got: {cast_str}");

        let replay = export_replay_events(&rec_dir, 100, 64 * 1024).unwrap();
        assert_eq!(replay.replaced_non_utf8_bytes, 0);
        assert!(replay.events.iter().any(|e| e.kind == "output" && e.data.contains("🚀 post")));

        // Incremental cap enforcement rejects oversized exports cleanly before materializing all output.
        assert!(export_asciicast_bounded(&rec_dir, None, None, 40).is_err());
        assert!(export_mhrec_bounded(&rec_dir, 16).is_err());
    }
}
