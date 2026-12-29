// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Bounded local compressed-frame scanner for `MHRec` recordings.
//!
//! Enforces:
//! - `max_decompressed_scan_bytes = 64 MiB`
//! - `max_cpu_wall_ms = 1,500 ms`
//! - `max_hits = 50`
//! Decompresses strictly frame-by-frame and reports exact truncation reason and elapsed ms.

use std::fs;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::format::{FrameKind, SealedFrame};
use super::recorder::{MANIFEST_FILE_NAME, MhRecError, MhRecManifest};

pub const DEFAULT_MAX_DECOMPRESSED_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_CPU_WALL_MS: u64 = 1_500;
pub const DEFAULT_MAX_LOCAL_HITS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSearchBounds {
    pub max_decompressed_scan_bytes: u64,
    pub max_cpu_wall_ms: u64,
    pub max_hits: usize,
}

impl Default for LocalSearchBounds {
    fn default() -> Self {
        Self {
            max_decompressed_scan_bytes: DEFAULT_MAX_DECOMPRESSED_SCAN_BYTES,
            max_cpu_wall_ms: DEFAULT_MAX_CPU_WALL_MS,
            max_hits: DEFAULT_MAX_LOCAL_HITS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchTruncationReason {
    MaxDecompressedBytes,
    MaxCpuWallTime,
    MaxHits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRecordingHit {
    pub session_id: Uuid,
    pub frame_seq: u64,
    pub raw_offset: u64,
    pub ts_ms: u64,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSearchReport {
    pub hits: Vec<LocalRecordingHit>,
    pub scanned_decompressed_bytes: u64,
    pub scanned_frames: u64,
    pub elapsed_ms: u64,
    pub truncated: bool,
    pub truncation_reason: Option<SearchTruncationReason>,
}

/// Scan retained frames inside `dir` for `query` under strict byte, wall-time, and hit caps.
pub fn search_recording_dir(
    dir: &Path,
    query: &str,
    case_sensitive: bool,
    bounds: LocalSearchBounds,
) -> Result<LocalSearchReport, MhRecError> {
    let started = Instant::now();
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(LocalSearchReport {
            hits: Vec::new(),
            scanned_decompressed_bytes: 0,
            scanned_frames: 0,
            elapsed_ms: 0,
            truncated: false,
            truncation_reason: None,
        });
    }

    let manifest_raw = fs::read(dir.join(MANIFEST_FILE_NAME))?;
    let manifest: MhRecManifest = serde_json::from_slice(&manifest_raw)?;
    let needle = if case_sensitive {
        trimmed.to_string()
    } else {
        trimmed.to_ascii_lowercase()
    };

    let mut hits = Vec::new();
    let mut scanned_decompressed_bytes = 0u64;
    let mut scanned_frames = 0u64;
    let mut truncated = false;
    let mut truncation_reason = None;

    'outer: for seg in &manifest.segments {
        let raw = fs::read(dir.join(&seg.file_name))?;
        let mut offset = 0usize;
        while offset < raw.len() {
            if started.elapsed().as_millis() as u64 >= bounds.max_cpu_wall_ms {
                truncated = true;
                truncation_reason = Some(SearchTruncationReason::MaxCpuWallTime);
                break 'outer;
            }
            if scanned_decompressed_bytes >= bounds.max_decompressed_scan_bytes {
                truncated = true;
                truncation_reason = Some(SearchTruncationReason::MaxDecompressedBytes);
                break 'outer;
            }
            if hits.len() >= bounds.max_hits {
                truncated = true;
                truncation_reason = Some(SearchTruncationReason::MaxHits);
                break 'outer;
            }

            let (frame, consumed) = SealedFrame::decode_from_slice(&raw[offset..])?;
            offset += consumed;
            scanned_frames += 1;

            if frame.header.frame_kind != FrameKind::Output {
                continue;
            }

            let plain = frame.decompress()?;
            scanned_decompressed_bytes =
                scanned_decompressed_bytes.saturating_add(plain.len() as u64);

            let text = String::from_utf8_lossy(&plain);
            let haystack = if case_sensitive {
                text.to_string()
            } else {
                text.to_ascii_lowercase()
            };

            let mut search_from = 0usize;
            while let Some(rel_idx) = haystack[search_from..].find(&needle) {
                let match_idx = search_from + rel_idx;
                let snippet = extract_snippet(&text, match_idx, needle.len());
                hits.push(LocalRecordingHit {
                    session_id: manifest.session_id,
                    frame_seq: frame.header.frame_seq,
                    raw_offset: frame.header.raw_offset_start.saturating_add(match_idx as u64),
                    ts_ms: frame.header.ts_start_ms,
                    snippet,
                });
                if hits.len() >= bounds.max_hits {
                    truncated = true;
                    truncation_reason = Some(SearchTruncationReason::MaxHits);
                    break 'outer;
                }
                search_from = match_idx.saturating_add(needle.len().max(1));
                if search_from >= haystack.len() {
                    break;
                }
            }

            if scanned_decompressed_bytes >= bounds.max_decompressed_scan_bytes {
                truncated = true;
                truncation_reason = Some(SearchTruncationReason::MaxDecompressedBytes);
                break 'outer;
            }
        }
    }

    Ok(LocalSearchReport {
        hits,
        scanned_decompressed_bytes,
        scanned_frames,
        elapsed_ms: started.elapsed().as_millis() as u64,
        truncated,
        truncation_reason,
    })
}

fn extract_snippet(text: &str, match_byte: usize, needle_len: usize) -> String {
    let mut start = match_byte.saturating_sub(48);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (match_byte + needle_len + 48).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    text[start..end].replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mhrec::recorder::{MhRecConfig, MhRecRecorder};
    use tempfile::TempDir;

    #[test]
    fn bounded_local_scanner_enforces_hit_cap_and_decompressed_byte_cap() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("search-rec");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            120,
            40,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();

        let mut offset = 0u64;
        for i in 0..10u64 {
            let line = format!("step {i}: ERROR_TOKEN_XYZ encountered in build\r\n").repeat(8);
            rec.append_output::<fn(u64) -> Vec<u8>>(
                1_700_000_000_000 + i * 100,
                1_700_000_000_050 + i * 100,
                offset,
                line.as_bytes(),
                None,
            )
            .unwrap();
            offset += line.len() as u64;
        }

        // Hit cap (max_hits = 5)
        let by_hits = search_recording_dir(
            &rec_dir,
            "error_token_xyz",
            false,
            LocalSearchBounds {
                max_decompressed_scan_bytes: DEFAULT_MAX_DECOMPRESSED_SCAN_BYTES,
                max_cpu_wall_ms: DEFAULT_MAX_CPU_WALL_MS,
                max_hits: 5,
            },
        )
        .unwrap();
        assert_eq!(by_hits.hits.len(), 5);
        assert!(by_hits.truncated);
        assert_eq!(by_hits.truncation_reason, Some(SearchTruncationReason::MaxHits));

        // Decompressed scan byte cap (stop after ~500 bytes)
        let by_bytes = search_recording_dir(
            &rec_dir,
            "NON_EXISTENT_NEEDLE",
            true,
            LocalSearchBounds {
                max_decompressed_scan_bytes: 500,
                max_cpu_wall_ms: DEFAULT_MAX_CPU_WALL_MS,
                max_hits: 50,
            },
        )
        .unwrap();
        assert!(by_bytes.hits.is_empty());
        assert!(by_bytes.truncated);
        assert_eq!(
            by_bytes.truncation_reason,
            Some(SearchTruncationReason::MaxDecompressedBytes)
        );
        assert!(by_bytes.scanned_frames < 10);
    }
}
