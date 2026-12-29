// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Recording exporters:
//! - `.mhrec`: byte-exact over all retained ranges preserving `CompactionGap` markers & offsets
//! - `.cast`: Asciicast JSONL UTF-8 export reporting exact `replaced_non_utf8_bytes` count

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::format::{FrameKind, SealedFrame};
use super::recorder::{
    CompactionGapRecord, MANIFEST_FILE_NAME, MhRecError, MhRecManifest, RetainedRange,
};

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
    let manifest_raw = fs::read(dir.join(MANIFEST_FILE_NAME))?;
    let manifest: MhRecManifest = serde_json::from_slice(&manifest_raw)?;

    let mut out = Vec::with_capacity(manifest.total_compressed_bytes as usize);
    let mut frame_count = 0u64;

    for seg in &manifest.segments {
        let raw = fs::read(dir.join(&seg.file_name))?;
        let mut offset = 0usize;
        while offset < raw.len() {
            let (_frame, consumed) = SealedFrame::decode_from_slice(&raw[offset..])?;
            out.extend_from_slice(&raw[offset..offset + consumed]);
            frame_count += 1;
            offset += consumed;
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

/// Export an `MHRec` recording directory to Asciicast JSONL (UTF-8), explicitly reporting
/// exact `replaced_non_utf8_bytes` and `compaction_gaps_encountered`.
pub fn export_asciicast(
    dir: &Path,
    override_cols: Option<u16>,
    override_rows: Option<u16>,
) -> Result<AsciicastExportReport, MhRecError> {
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
    lines.push_str(&header_line);
    lines.push('\n');

    let mut event_count = 0u64;
    let mut replaced_non_utf8_bytes = 0u64;
    let mut compaction_gaps_encountered = 0u64;

    for seg in &manifest.segments {
        let raw = fs::read(dir.join(&seg.file_name))?;
        let mut offset = 0usize;
        while offset < raw.len() {
            let (frame, consumed) = SealedFrame::decode_from_slice(&raw[offset..])?;
            offset += consumed;

            let rel_secs = frame.header.ts_start_ms.saturating_sub(base_ts_ms) as f64 / 1_000.0;
            match frame.header.frame_kind {
                FrameKind::Output => {
                    let plain = frame.decompress()?;
                    let (utf8_text, replaced) = decode_utf8_counting_replaced_bytes(&plain);
                    replaced_non_utf8_bytes = replaced_non_utf8_bytes.saturating_add(replaced);
                    let row = serde_json::json!([rel_secs, "o", utf8_text]).to_string();
                    lines.push_str(&row);
                    lines.push('\n');
                    event_count += 1;
                }
                FrameKind::CompactionGap => {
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
                    lines.push_str(&marker);
                    lines.push('\n');
                    event_count += 1;
                }
                _ => {}
            }
        }
    }

    Ok(AsciicastExportReport {
        output_bytes: lines.into_bytes(),
        event_count,
        replaced_non_utf8_bytes,
        compaction_gaps_encountered,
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
}
