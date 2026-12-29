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
    let needle_bytes: Vec<u8> = if case_sensitive {
        trimmed.as_bytes().to_vec()
    } else {
        trimmed
            .as_bytes()
            .iter()
            .map(u8::to_ascii_lowercase)
            .collect()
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

            // Search raw bytes directly so lossy UTF-8 replacement (`U+FFFD` expanding 1B -> 3B)
            // NEVER shifts reported `raw_offset` (`P2 #5`).
            let mut search_from = 0usize;
            while let Some(match_raw_idx) =
                find_raw_bytes(&plain, &needle_bytes, case_sensitive, search_from)
            {
                let snippet = extract_raw_snippet(&plain, match_raw_idx, needle_bytes.len());
                hits.push(LocalRecordingHit {
                    session_id: manifest.session_id,
                    frame_seq: frame.header.frame_seq,
                    raw_offset: frame
                        .header
                        .raw_offset_start
                        .saturating_add(match_raw_idx as u64),
                    ts_ms: frame.header.ts_start_ms,
                    snippet,
                });
                if hits.len() >= bounds.max_hits {
                    truncated = true;
                    truncation_reason = Some(SearchTruncationReason::MaxHits);
                    break 'outer;
                }
                search_from = match_raw_idx.saturating_add(needle_bytes.len().max(1));
                if search_from >= plain.len() {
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

fn find_raw_bytes(
    haystack: &[u8],
    needle_lower_or_exact: &[u8],
    case_sensitive: bool,
    from: usize,
) -> Option<usize> {
    let nlen = needle_lower_or_exact.len();
    if nlen == 0 || from >= haystack.len() || haystack.len() - from < nlen {
        return None;
    }
    let slice = &haystack[from..];
    if case_sensitive {
        slice
            .windows(nlen)
            .position(|w| w == needle_lower_or_exact)
            .map(|p| from + p)
    } else {
        slice
            .windows(nlen)
            .position(|w| {
                w.iter()
                    .zip(needle_lower_or_exact.iter())
                    .all(|(a, b)| a.to_ascii_lowercase() == *b)
            })
            .map(|p| from + p)
    }
}

fn extract_raw_snippet(raw: &[u8], match_raw_idx: usize, needle_len: usize) -> String {
    let start = match_raw_idx.saturating_sub(48);
    let end = match_raw_idx.saturating_add(needle_len + 48).min(raw.len());
    String::from_utf8_lossy(&raw[start..end]).replace(['\r', '\n'], " ")
}

/// Broker-guarded local recording search enforcing `max_concurrent_compression_search_workers`.
pub fn search_recording_dir_guarded(
    broker: &crate::ssh_persist::resource_broker::NodeResourceBroker,
    dir: &Path,
    query: &str,
    case_sensitive: bool,
    bounds: LocalSearchBounds,
) -> Result<LocalSearchReport, MhRecError> {
    broker
        .acquire_search_compression_worker()
        .map_err(|e| MhRecError::Unavailable(e.to_string()))?;
    struct WorkerRelease<'a>(&'a crate::ssh_persist::resource_broker::NodeResourceBroker);
    impl Drop for WorkerRelease<'_> {
        fn drop(&mut self) {
            self.0.release_search_compression_worker();
        }
    }
    let _guard = WorkerRelease(broker);
    search_recording_dir(dir, query, case_sensitive, bounds)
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

    #[test]
    fn raw_search_offsets_remain_exact_after_invalid_utf8_bytes() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("search-invalid-utf8");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            80,
            24,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();

        // 3 invalid UTF-8 bytes (0xFF, 0xFE, 0x80) precede `TARGET_TOKEN` at relative raw offset 3!
        rec.append_output::<fn(u64) -> Vec<u8>>(
            1_700_000_000_000,
            1_700_000_000_050,
            100,
            b"\xFF\xFE\x80TARGET_TOKEN_END",
            None,
        )
        .unwrap();

        let ci = search_recording_dir(&rec_dir, "target_token", false, LocalSearchBounds::default())
            .unwrap();
        assert_eq!(ci.hits.len(), 1);
        assert_eq!(
            ci.hits[0].raw_offset, 103,
            "raw_offset MUST be 100 + 3 = 103, not shifted by lossy U+FFFD expansion"
        );

        let cs = search_recording_dir(&rec_dir, "TARGET_TOKEN", true, LocalSearchBounds::default())
            .unwrap();
        assert_eq!(cs.hits.len(), 1);
        assert_eq!(cs.hits[0].raw_offset, 103);
    }
}
