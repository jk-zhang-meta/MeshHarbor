// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe framed `MHRec` recorder with:
//! - Strict `local_recording_blob_budget_bytes = 0` enforcement (zero bytes/files written on disk!)
//! - Reserved `576 KiB` publication headroom (`2 × 256 KiB + 64 KiB`)
//! - Strict publication order: `write frame -> fsync -> temp manifest -> fsync -> atomic rename -> unlink superseded tail`
//! - Startup crash recovery truncating trailing partial/corrupt frames and rebuilding the index
//! - Quota-safe Head (`<= 4 MiB`) + Rotating Tail compaction with non-renumbering `CompactionGap`,
//!   `<= 1` mandatory keyframe per rotation, and `KeyframeOmitted` + `completeness = interrupted`
//!   fallback when mandatory keyframe cannot fit!

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use meshharbor_node_core::session::RecordingState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use super::format::{
    DEFAULT_HEAD_SEGMENT_CAP_BYTES, DEFAULT_SESSION_RECORDING_CAP_BYTES, FrameHeader, FrameKind,
    MAX_COMPRESSED_FRAME_BYTES, MAX_DECOMPRESSED_FRAME_BYTES, MhRecFormatError,
    RESERVED_PUBLICATION_HEADROOM_BYTES, SealedFrame,
};

pub const MANIFEST_FILE_NAME: &str = "manifest.json";
pub const HEAD_SEGMENT_NAME: &str = "head.mhrec";
pub const MAX_TAIL_EXCERPT_BYTES: usize = 2048;
pub const MAX_MANIFEST_RETAINED_RANGES: usize = 16;
pub const MAX_MANIFEST_GAP_MARKERS: usize = 32;
pub const MAX_MANIFEST_STORAGE_LOCATIONS: usize = 4;

/// Recording completeness matching Control Plane `ssh_recording_manifests.completeness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingCompleteness {
    Complete,
    Compacted,
    Interrupted,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedRange {
    pub start_offset: u64,
    pub end_offset: u64,
    pub ts_start_ms: u64,
    pub ts_end_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionGapRecord {
    pub gap_start_offset: u64,
    pub gap_end_offset: u64,
    pub dropped_frames: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLocation {
    pub kind: String,
    pub uri: String,
    pub sha256: String,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentMeta {
    pub file_name: String,
    pub is_head: bool,
    pub byte_len: u64,
    pub frame_count: u64,
    pub first_frame_seq: u64,
    pub last_frame_seq: u64,
    pub raw_offset_start: u64,
    pub raw_offset_end: u64,
    pub ts_start_ms: u64,
    pub ts_end_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameIndexEntry {
    pub segment: String,
    pub file_offset: u64,
    pub wire_len: u32,
    pub frame_seq: u64,
    pub ts_start_ms: u64,
    pub ts_end_ms: u64,
    pub raw_offset_start: u64,
    pub raw_offset_end: u64,
    pub kind: u8,
}

/// On-disk & Control-Plane-compatible recording manifest (ZERO blob bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MhRecManifest {
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub cols: u16,
    pub rows: u16,
    pub started_at_unix_ms: u64,
    pub recording_state: RecordingState,
    pub completeness: RecordingCompleteness,
    pub next_frame_seq: u64,
    pub next_tail_segment_id: u32,
    pub head_sealed: bool,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    pub total_compressed_bytes: u64,
    pub frame_count: u64,
    pub keyframe_count: u64,
    pub sha256: String,
    pub pinned: bool,
    pub tail_excerpt: String,
    pub segments: Vec<SegmentMeta>,
    pub retained_ranges: Vec<RetainedRange>,
    pub gap_markers: Vec<CompactionGapRecord>,
    pub storage_locations: Vec<StorageLocation>,
}

/// Recorder configuration (defaults match §4.3; overridable for fast compaction tests).
#[derive(Debug, Clone)]
pub struct MhRecConfig {
    pub session_id: Uuid,
    pub host_incarnation: Uuid,
    pub cols: u16,
    pub rows: u16,
    pub started_at_unix_ms: u64,
    pub session_cap_bytes: u64,
    pub head_cap_bytes: u64,
    pub reserved_publication_headroom_bytes: u64,
    pub tail_segment_target_bytes: u64,
    /// Node-wide local blob budget (`0` on `isvoro-hk` -> ZERO bytes written to disk!).
    pub node_local_blob_budget_bytes: u64,
    pub zstd_level: i32,
}

impl MhRecConfig {
    pub fn standard(
        session_id: Uuid,
        host_incarnation: Uuid,
        cols: u16,
        rows: u16,
        started_at_unix_ms: u64,
        node_local_blob_budget_bytes: u64,
    ) -> Self {
        Self {
            session_id,
            host_incarnation,
            cols,
            rows,
            started_at_unix_ms,
            session_cap_bytes: DEFAULT_SESSION_RECORDING_CAP_BYTES,
            head_cap_bytes: DEFAULT_HEAD_SEGMENT_CAP_BYTES,
            reserved_publication_headroom_bytes: RESERVED_PUBLICATION_HEADROOM_BYTES,
            tail_segment_target_bytes: 2 * 1024 * 1024,
            node_local_blob_budget_bytes,
            zstd_level: 3,
        }
    }

    pub fn effective_active_cap_bytes(&self) -> u64 {
        let effective_total = self.session_cap_bytes.min(self.node_local_blob_budget_bytes);
        effective_total.saturating_sub(self.reserved_publication_headroom_bytes)
    }
}

/// Outcome of startup crash recovery scanning segments and truncating partial trailing frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrashRecoveryReport {
    pub recovered_frames: u64,
    pub truncated_corrupt_bytes: u64,
    pub removed_temp_files: usize,
    pub removed_uncommitted_or_superseded_segments: usize,
    pub rebuilt_index_entries: usize,
}

/// Result of appending one output frame (indicating whether rotation or keyframe omission occurred).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendOutcome {
    Appended {
        frame_seq: u64,
        wire_bytes: usize,
        rotated_segments: usize,
        keyframe_written: bool,
    },
    PausedKeyframeOmitted {
        reason: String,
    },
    SkippedUnavailable,
    SkippedPaused,
}

#[derive(Debug, Error)]
pub enum MhRecError {
    #[error("format error: {0}")]
    Format(#[from] MhRecFormatError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("recording unavailable: {0}")]
    Unavailable(String),
}

fn clamp_tail_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut start = raw.len() - max_bytes;
    while start < raw.len() && !raw.is_char_boundary(start) {
        start += 1;
    }
    raw[start..].to_string()
}

fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Crash-safe framed `MHRec` recording engine for one session.
pub struct MhRecRecorder {
    dir: PathBuf,
    config: MhRecConfig,
    manifest: MhRecManifest,
    index: Vec<FrameIndexEntry>,
    tail_excerpt_buf: String,
}

impl MhRecRecorder {
    /// Open or recover a session recording under `dir`.
    ///
    /// When `config.node_local_blob_budget_bytes == 0`:
    /// - Creates **ZERO** directories and **ZERO** files on disk!
    /// - Marks `recording_state = Unavailable`, `completeness = Unavailable`,
    ///   `unavailable_reason = Some("zero_local_blob_budget")`.
    pub fn recover_or_open(
        dir: PathBuf,
        config: MhRecConfig,
    ) -> Result<(Self, CrashRecoveryReport), MhRecError> {
        if config.node_local_blob_budget_bytes == 0 {
            let manifest = MhRecManifest {
                session_id: config.session_id,
                host_incarnation: config.host_incarnation,
                cols: config.cols,
                rows: config.rows,
                started_at_unix_ms: config.started_at_unix_ms,
                recording_state: RecordingState::Unavailable,
                completeness: RecordingCompleteness::Unavailable,
                next_frame_seq: 1,
                next_tail_segment_id: 1,
                head_sealed: false,
                paused: true,
                unavailable_reason: Some("zero_local_blob_budget".into()),
                total_compressed_bytes: 0,
                frame_count: 0,
                keyframe_count: 0,
                sha256: String::new(),
                pinned: false,
                tail_excerpt: String::new(),
                segments: Vec::new(),
                retained_ranges: Vec::new(),
                gap_markers: Vec::new(),
                storage_locations: Vec::new(),
            };
            return Ok((
                Self {
                    dir,
                    config,
                    manifest,
                    index: Vec::new(),
                    tail_excerpt_buf: String::new(),
                },
                CrashRecoveryReport::default(),
            ));
        }

        fs::create_dir_all(&dir)?;

        let mut report = CrashRecoveryReport::default();

        // Remove any leftover temp manifests from an interrupted crash.
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.contains(".tmp.") && fs::remove_file(ent.path()).is_ok() {
                    report.removed_temp_files += 1;
                }
            }
        }

        let manifest_path = dir.join(MANIFEST_FILE_NAME);
        let prior_manifest: Option<MhRecManifest> = fs::read(&manifest_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());

        // Manifest-authoritative segment recovery (`P1 #12`):
        // - When a valid committed `manifest.json` exists, recover ONLY the committed
        //   segment list in manifest order and finish unlinking any leftover superseded
        //   `tail-*.mhrec` segments or uncommitted aborted rotation segments on disk!
        // - When no manifest has been published yet (crash on very first append), fall
        //   back to discovering `head.mhrec` + sorted `tail-*.mhrec`.
        let mut segment_names: Vec<String> = Vec::new();
        if let Some(ref prior) = prior_manifest {
            let committed_set: std::collections::HashSet<&str> = prior
                .segments
                .iter()
                .map(|s| s.file_name.as_str())
                .collect();
            for seg in &prior.segments {
                if dir.join(&seg.file_name).exists() {
                    segment_names.push(seg.file_name.clone());
                }
            }
            if let Ok(entries) = fs::read_dir(&dir) {
                let mut cleaned = false;
                for ent in entries.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if name.starts_with("tail-")
                        && name.ends_with(".mhrec")
                        && !committed_set.contains(name.as_str())
                        && fs::remove_file(ent.path()).is_ok()
                    {
                        report.removed_uncommitted_or_superseded_segments += 1;
                        cleaned = true;
                    }
                }
                if cleaned {
                    sync_dir_best_effort(&dir);
                }
            }
        } else {
            if dir.join(HEAD_SEGMENT_NAME).exists() {
                segment_names.push(HEAD_SEGMENT_NAME.to_string());
            }
            let mut tail_names: Vec<String> = Vec::new();
            if let Ok(entries) = fs::read_dir(&dir) {
                for ent in entries.flatten() {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if name.starts_with("tail-") && name.ends_with(".mhrec") {
                        tail_names.push(name);
                    }
                }
            }
            tail_names.sort();
            segment_names.extend(tail_names);
        }

        let mut index = Vec::new();
        let mut segments = Vec::new();
        let mut hasher = Sha256::new();
        let mut total_bytes = 0u64;
        let mut frame_count = 0u64;
        let mut keyframe_count = 0u64;
        let mut max_frame_seq = 0u64;
        let mut max_tail_id = 0u32;
        let mut saw_gap = false;
        let mut saw_keyframe_omitted = false;
        let mut tail_excerpt_buf = String::new();

        for seg_name in segment_names {
            let seg_path = dir.join(&seg_name);
            let raw = fs::read(&seg_path)?;
            let mut offset = 0usize;
            let mut seg_frames = 0u64;
            let mut first_seq = u64::MAX;
            let mut last_seq = 0u64;
            let mut raw_start = u64::MAX;
            let mut raw_end = 0u64;
            let mut ts_start = u64::MAX;
            let mut ts_end = 0u64;

            while offset < raw.len() {
                match SealedFrame::decode_from_slice(&raw[offset..]) {
                    Ok((frame, consumed)) => {
                        let hdr: FrameHeader = frame.header;
                        index.push(FrameIndexEntry {
                            segment: seg_name.clone(),
                            file_offset: offset as u64,
                            wire_len: consumed as u32,
                            frame_seq: hdr.frame_seq,
                            ts_start_ms: hdr.ts_start_ms,
                            ts_end_ms: hdr.ts_end_ms,
                            raw_offset_start: hdr.raw_offset_start,
                            raw_offset_end: hdr.raw_offset_end,
                            kind: hdr.frame_kind as u8,
                        });
                        hasher.update(&raw[offset..offset + consumed]);
                        seg_frames += 1;
                        frame_count += 1;
                        if hdr.frame_kind == FrameKind::Keyframe {
                            keyframe_count += 1;
                        } else if hdr.frame_kind == FrameKind::CompactionGap {
                            saw_gap = true;
                        } else if hdr.frame_kind == FrameKind::KeyframeOmitted {
                            saw_keyframe_omitted = true;
                        } else if hdr.frame_kind == FrameKind::Output
                            && let Ok(plain) = frame.decompress()
                        {
                            let s = String::from_utf8_lossy(&plain);
                            tail_excerpt_buf.push_str(&s);
                            if tail_excerpt_buf.len() > MAX_TAIL_EXCERPT_BYTES * 2 {
                                tail_excerpt_buf =
                                    clamp_tail_utf8(&tail_excerpt_buf, MAX_TAIL_EXCERPT_BYTES);
                            }
                        }

                        first_seq = first_seq.min(hdr.frame_seq);
                        last_seq = last_seq.max(hdr.frame_seq);
                        max_frame_seq = max_frame_seq.max(hdr.frame_seq);
                        if hdr.raw_offset_end >= hdr.raw_offset_start
                            && matches!(hdr.frame_kind, FrameKind::Output | FrameKind::Keyframe)
                        {
                            raw_start = raw_start.min(hdr.raw_offset_start);
                            raw_end = raw_end.max(hdr.raw_offset_end);
                        }
                        ts_start = ts_start.min(hdr.ts_start_ms);
                        ts_end = ts_end.max(hdr.ts_end_ms);
                        offset += consumed;
                    }
                    Err(_) => {
                        // Crash recovery: truncate trailing partial/CRC-corrupted frame cleanly!
                        let corrupt_bytes = (raw.len() - offset) as u64;
                        report.truncated_corrupt_bytes += corrupt_bytes;
                        let f = OpenOptions::new().write(true).open(&seg_path)?;
                        f.set_len(offset as u64)?;
                        f.sync_all()?;
                        break;
                    }
                }
            }

            if seg_frames == 0 {
                // Empty segment left after truncating partial first frame: unlink cleanly.
                let _ = fs::remove_file(&seg_path);
                continue;
            }

            let is_head = seg_name == HEAD_SEGMENT_NAME;
            if !is_head
                && let Some(num) = seg_name
                    .strip_prefix("tail-")
                    .and_then(|s| s.strip_suffix(".mhrec"))
                    .and_then(|s| s.parse::<u32>().ok())
            {
                max_tail_id = max_tail_id.max(num);
            }

            total_bytes += offset as u64;
            segments.push(SegmentMeta {
                file_name: seg_name,
                is_head,
                byte_len: offset as u64,
                frame_count: seg_frames,
                first_frame_seq: first_seq,
                last_frame_seq: last_seq,
                raw_offset_start: if raw_start == u64::MAX { 0 } else { raw_start },
                raw_offset_end: raw_end,
                ts_start_ms: if ts_start == u64::MAX { 0 } else { ts_start },
                ts_end_ms: ts_end,
            });
        }

        tail_excerpt_buf = clamp_tail_utf8(&tail_excerpt_buf, MAX_TAIL_EXCERPT_BYTES);
        let retained_ranges = compute_retained_ranges(&segments);
        let prior_gaps = prior_manifest
            .as_ref()
            .map(|m| m.gap_markers.clone())
            .unwrap_or_default();
        let prior_locs = prior_manifest
            .as_ref()
            .map(|m| m.storage_locations.clone())
            .unwrap_or_default();
        let prior_pinned = prior_manifest.as_ref().map(|m| m.pinned).unwrap_or(false);
        let prior_head_sealed = prior_manifest
            .as_ref()
            .map(|m| m.head_sealed)
            .unwrap_or(false);

        let paused = saw_keyframe_omitted
            || prior_manifest.as_ref().is_some_and(|m| m.paused);
        let (recording_state, completeness) = if paused {
            (RecordingState::Interrupted, RecordingCompleteness::Interrupted)
        } else if saw_gap || !prior_gaps.is_empty() {
            (RecordingState::Compacted, RecordingCompleteness::Compacted)
        } else {
            (RecordingState::Active, RecordingCompleteness::Complete)
        };

        let prior_next_tail_id = prior_manifest
            .as_ref()
            .map(|m| m.next_tail_segment_id)
            .unwrap_or(1);

        let sha256 = hex::encode(hasher.finalize());
        let manifest = MhRecManifest {
            session_id: config.session_id,
            host_incarnation: config.host_incarnation,
            cols: config.cols,
            rows: config.rows,
            started_at_unix_ms: config.started_at_unix_ms,
            recording_state,
            completeness,
            next_frame_seq: max_frame_seq + 1,
            next_tail_segment_id: (max_tail_id + 1).max(prior_next_tail_id),
            head_sealed: prior_head_sealed
                || segments.iter().any(|s| !s.is_head)
                || segments
                    .iter()
                    .find(|s| s.is_head)
                    .is_some_and(|s| s.byte_len >= config.head_cap_bytes),
            paused,
            unavailable_reason: None,
            total_compressed_bytes: total_bytes,
            frame_count,
            keyframe_count,
            sha256,
            pinned: prior_pinned,
            tail_excerpt: tail_excerpt_buf.clone(),
            segments,
            retained_ranges,
            gap_markers: prior_gaps,
            storage_locations: prior_locs,
        };

        report.recovered_frames = frame_count;
        report.rebuilt_index_entries = index.len();

        let recorder = Self {
            dir,
            config,
            manifest,
            index,
            tail_excerpt_buf,
        };
        recorder.publish_manifest_atomic(&[])?;
        Ok((recorder, report))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn manifest(&self) -> &MhRecManifest {
        &self.manifest
    }

    /// Dynamically tighten or adjust this recorder's allocated node-wide blob budget slice
    /// (`Board A F4`), enforcing fail-closed pause if current bytes already exceed the new cap.
    pub fn update_node_blob_budget(&mut self, new_budget_bytes: u64) {
        self.config.node_local_blob_budget_bytes = new_budget_bytes;
        if new_budget_bytes == 0 || self.config.effective_active_cap_bytes() == 0 {
            self.manifest.paused = true;
            if self.manifest.frame_count == 0 {
                self.manifest.recording_state = RecordingState::Unavailable;
                self.manifest.completeness = RecordingCompleteness::Unavailable;
            } else {
                self.manifest.recording_state = RecordingState::Interrupted;
                self.manifest.completeness = RecordingCompleteness::Interrupted;
            }
            let _ = self.publish_manifest_atomic(&[]);
        }
    }

    pub fn index(&self) -> &[FrameIndexEntry] {
        &self.index
    }

    pub fn is_zero_budget_unavailable(&self) -> bool {
        self.config.node_local_blob_budget_bytes == 0
    }

    /// Append one terminal output chunk (splitting automatically if needed so each frame stays
    /// within `MAX_DECOMPRESSED_FRAME_BYTES` and `MAX_COMPRESSED_FRAME_BYTES`).
    ///
    /// `keyframe_provider`: invoked at most ONCE per tail rotation to supply mandatory
    /// tail-start terminal state snapshot bytes. If the mandatory keyframe cannot fit
    /// `256 KiB` compressed or remaining session quota, emits `KeyframeOmitted`, marks
    /// `completeness = interrupted`, and pauses cleanly without corrupting prior frames!
    pub fn append_output<F>(
        &mut self,
        ts_start_ms: u64,
        ts_end_ms: u64,
        raw_offset_start: u64,
        raw_bytes: &[u8],
        keyframe_provider: Option<F>,
    ) -> Result<AppendOutcome, MhRecError>
    where
        F: FnOnce(u64) -> Vec<u8>,
    {
        if self.config.node_local_blob_budget_bytes == 0 {
            return Ok(AppendOutcome::SkippedUnavailable);
        }
        if self.manifest.paused {
            return Ok(AppendOutcome::SkippedPaused);
        }
        if raw_bytes.is_empty() {
            return Ok(AppendOutcome::Appended {
                frame_seq: self.manifest.next_frame_seq.saturating_sub(1),
                wire_bytes: 0,
                rotated_segments: 0,
                keyframe_written: false,
            });
        }

        let _worker_guard = crate::ssh_persist::resource_broker()
            .try_acquire_worker_guard()
            .map_err(|e| MhRecError::Unavailable(format!("compression worker cap reached: {e}")))?;
        let raw_offset_end = raw_offset_start.saturating_add(raw_bytes.len() as u64);
        let frame = SealedFrame::seal(
            self.manifest.next_frame_seq,
            ts_start_ms,
            ts_end_ms,
            raw_offset_start,
            raw_offset_end,
            FrameKind::Output,
            raw_bytes,
            self.config.zstd_level,
        )?;

        self.append_sealed_frame(frame, Some(raw_bytes), keyframe_provider)
    }

    /// Append an explicit non-rotation keyframe or marker frame.
    pub fn append_frame_raw(
        &mut self,
        frame_kind: FrameKind,
        ts_start_ms: u64,
        ts_end_ms: u64,
        raw_offset_start: u64,
        raw_offset_end: u64,
        raw_payload: &[u8],
    ) -> Result<AppendOutcome, MhRecError> {
        if self.config.node_local_blob_budget_bytes == 0 {
            return Ok(AppendOutcome::SkippedUnavailable);
        }
        if self.manifest.paused {
            return Ok(AppendOutcome::SkippedPaused);
        }
        let _worker_guard = crate::ssh_persist::resource_broker()
            .try_acquire_worker_guard()
            .map_err(|e| MhRecError::Unavailable(format!("compression worker cap reached: {e}")))?;
        let frame = SealedFrame::seal(
            self.manifest.next_frame_seq,
            ts_start_ms,
            ts_end_ms,
            raw_offset_start,
            raw_offset_end,
            frame_kind,
            raw_payload,
            self.config.zstd_level,
        )?;
        self.append_sealed_frame::<fn(u64) -> Vec<u8>>(frame, None, None)
    }

    /// Explicitly mark the recording as interrupted (e.g. forced teardown timeout before
    /// post-exit PTY drain completed — `Board A F10`).
    pub fn mark_interrupted(&mut self) {
        self.manifest.completeness = RecordingCompleteness::Interrupted;
        self.manifest.recording_state = RecordingState::Interrupted;
    }

    /// Mark the recording cleanly finalized on session exit (unless unavailable or interrupted).
    pub fn finalize(&mut self) -> Result<(), MhRecError> {
        if self.config.node_local_blob_budget_bytes == 0 {
            return Ok(());
        }
        if !self.manifest.paused {
            self.manifest.recording_state = match self.manifest.completeness {
                RecordingCompleteness::Compacted => RecordingState::Compacted,
                RecordingCompleteness::Interrupted => RecordingState::Interrupted,
                RecordingCompleteness::Unavailable => RecordingState::Unavailable,
                RecordingCompleteness::Complete => RecordingState::Complete,
            };
        }
        self.publish_manifest_atomic(&[])
    }

    /// Register a verified remote archive location and mark pinned (`storage_locations <= 4`).
    pub fn record_verified_archive_pin(
        &mut self,
        location: StorageLocation,
    ) -> Result<(), MhRecError> {
        if !location.verified {
            return Err(MhRecError::Unavailable(
                "cannot pin unverified remote storage location".into(),
            ));
        }
        if self.manifest.storage_locations.len() >= MAX_MANIFEST_STORAGE_LOCATIONS {
            self.manifest.storage_locations.remove(0);
        }
        self.manifest.storage_locations.push(location);
        self.manifest.pinned = true;
        if self.config.node_local_blob_budget_bytes > 0 {
            self.publish_manifest_atomic(&[])?;
        }
        Ok(())
    }

    fn append_sealed_frame<F>(
        &mut self,
        mut frame: SealedFrame,
        plain_output_for_excerpt: Option<&[u8]>,
        keyframe_provider: Option<F>,
    ) -> Result<AppendOutcome, MhRecError>
    where
        F: FnOnce(u64) -> Vec<u8>,
    {
        let wire_len = frame.header.total_wire_len() as u64;
        let active_cap = self.config.effective_active_cap_bytes();

        // Fail-closed pre-append budget gate (`P1 #13`):
        // If `active_cap == 0` (e.g., positive local blob budget smaller than
        // `reserved_publication_headroom_bytes`) or the single frame itself can
        // never fit `active_cap`, pause cleanly WITHOUT appending unchecked bytes!
        if active_cap == 0 || wire_len > active_cap {
            let reason = if active_cap == 0 {
                format!(
                    "recording_budget_below_publication_headroom:budget={}<headroom={}",
                    self.config
                        .session_cap_bytes
                        .min(self.config.node_local_blob_budget_bytes),
                    self.config.reserved_publication_headroom_bytes
                )
            } else {
                format!("frame_exceeds_active_recording_budget:{wire_len}>{active_cap}")
            };
            self.manifest.paused = true;
            if self.manifest.frame_count == 0 && active_cap == 0 {
                self.manifest.recording_state = RecordingState::Unavailable;
                self.manifest.completeness = RecordingCompleteness::Unavailable;
            } else {
                self.manifest.recording_state = RecordingState::Interrupted;
                self.manifest.completeness = RecordingCompleteness::Interrupted;
            }
            self.manifest.unavailable_reason = Some(reason.clone());
            self.publish_manifest_atomic(&[])?;
            return Ok(AppendOutcome::PausedKeyframeOmitted { reason });
        }

        // Decide whether this frame belongs in Head or Rotating Tail.
        let head_len = self
            .manifest
            .segments
            .iter()
            .find(|s| s.is_head)
            .map(|s| s.byte_len)
            .unwrap_or(0);
        let write_to_head = !self.manifest.head_sealed
            && head_len.saturating_add(wire_len) <= self.config.head_cap_bytes
            && self.manifest.total_compressed_bytes.saturating_add(wire_len) <= active_cap;

        if write_to_head {
            let file_offset = self.write_and_fsync_frame(HEAD_SEGMENT_NAME, true, &frame)?;
            self.index.push(FrameIndexEntry {
                segment: HEAD_SEGMENT_NAME.to_string(),
                file_offset,
                wire_len: wire_len as u32,
                frame_seq: frame.header.frame_seq,
                ts_start_ms: frame.header.ts_start_ms,
                ts_end_ms: frame.header.ts_end_ms,
                raw_offset_start: frame.header.raw_offset_start,
                raw_offset_end: frame.header.raw_offset_end,
                kind: frame.header.frame_kind as u8,
            });
            self.manifest.next_frame_seq = frame.header.frame_seq + 1;
            self.manifest.frame_count += 1;
            if frame.header.frame_kind == FrameKind::Keyframe {
                self.manifest.keyframe_count += 1;
            }
            if let Some(plain) = plain_output_for_excerpt {
                self.append_tail_excerpt(plain);
            }
            self.recompute_totals_and_ranges()?;
            self.publish_manifest_atomic(&[])?;
            return Ok(AppendOutcome::Appended {
                frame_seq: frame.header.frame_seq,
                wire_bytes: wire_len as usize,
                rotated_segments: 0,
                keyframe_written: false,
            });
        }

        // Head is full or sealed -> write to rotating tail segments.
        self.manifest.head_sealed = true;

        let mut superseded_files: Vec<String> = Vec::new();
        let mut rotated_segments = 0usize;
        let mut dropped_frames_total = 0u64;
        let mut gap_start = u64::MAX;
        let mut gap_end = 0u64;

        let needs_rotation = self
            .manifest
            .total_compressed_bytes
            .saturating_add(wire_len)
            > active_cap;

        let mut keyframe_written = false;

        if needs_rotation {
            // Prepare candidate mandatory keyframe first so we know its exact compressed wire size
            // when deciding how many oldest tail segments must rotate out!
            let candidate_kf: Option<Result<SealedFrame, MhRecFormatError>> =
                keyframe_provider.map(|provider| {
                    let raw_kf = provider(frame.header.raw_offset_start);
                    SealedFrame::seal(
                        self.manifest.next_frame_seq.saturating_add(1),
                        frame.header.ts_start_ms,
                        frame.header.ts_start_ms,
                        frame.header.raw_offset_start,
                        frame.header.raw_offset_start,
                        FrameKind::Keyframe,
                        &raw_kf,
                        self.config.zstd_level,
                    )
                });

            // Dry-run check BEFORE evicting any existing tail segment (`P1 #13`):
            // Verify that at least `head_bytes + wire_len + gap_allowance` fits `active_cap`
            // and at least one tail segment exists to evict. If not, preserve ALL existing
            // frames and pause cleanly without appending unchecked bytes!
            let tail_count = self.manifest.segments.iter().filter(|s| !s.is_head).count();
            let head_only_bytes: u64 = self
                .manifest
                .segments
                .iter()
                .filter(|s| s.is_head)
                .map(|s| s.byte_len)
                .sum();
            let min_post_evict_bytes = head_only_bytes.saturating_add(wire_len);
            if tail_count == 0 || min_post_evict_bytes > active_cap {
                let reason = format!(
                    "recording_budget_exhausted_no_evictable_tail:projected={}>active_cap={}",
                    self.manifest.total_compressed_bytes.saturating_add(wire_len),
                    active_cap
                );
                self.manifest.paused = true;
                self.manifest.completeness = RecordingCompleteness::Interrupted;
                self.manifest.recording_state = RecordingState::Interrupted;
                self.manifest.unavailable_reason = Some(reason.clone());
                self.publish_manifest_atomic(&[])?;
                return Ok(AppendOutcome::PausedKeyframeOmitted { reason });
            }

            let kf_needed_bytes = match candidate_kf.as_ref() {
                Some(Ok(kf)) => kf.header.total_wire_len() as u64,
                _ => 0,
            };
            // Reserve small allowance (256 B) for the typed CompactionGap marker frame.
            let extra_rotation_bytes = kf_needed_bytes.saturating_add(256);

            let mut projected_total = self
                .manifest
                .total_compressed_bytes
                .saturating_add(wire_len)
                .saturating_add(extra_rotation_bytes);

            while projected_total > active_cap {
                // Find oldest tail segment (NEVER evict immutable Head!).
                let Some(pos) = self.manifest.segments.iter().position(|s| !s.is_head) else {
                    break;
                };
                let victim = self.manifest.segments.remove(pos);
                gap_start = gap_start.min(victim.raw_offset_start);
                gap_end = gap_end.max(victim.raw_offset_end);
                dropped_frames_total = dropped_frames_total.saturating_add(victim.frame_count);
                projected_total = projected_total.saturating_sub(victim.byte_len);
                self.index.retain(|e| e.segment != victim.file_name);
                superseded_files.push(victim.file_name);
                rotated_segments += 1;
            }

            if rotated_segments > 0 {
                let new_tail_name = self.allocate_tail_segment_name();
                let gap_start_final = if gap_start == u64::MAX {
                    frame.header.raw_offset_start
                } else {
                    gap_start
                };
                let gap_end_final = gap_end.max(gap_start_final);

                // 1. Write typed non-renumbering CompactionGap marker frame at start of new tail.
                let gap_rec = CompactionGapRecord {
                    gap_start_offset: gap_start_final,
                    gap_end_offset: gap_end_final,
                    dropped_frames: dropped_frames_total,
                    reason: "tail_rotation_quota".into(),
                };
                let gap_payload = serde_json::to_vec(&gap_rec)?;
                let gap_frame = SealedFrame::seal(
                    self.manifest.next_frame_seq,
                    frame.header.ts_start_ms,
                    frame.header.ts_start_ms,
                    gap_start_final,
                    gap_end_final,
                    FrameKind::CompactionGap,
                    &gap_payload,
                    self.config.zstd_level,
                )?;
                let gap_off = self.write_and_fsync_frame(&new_tail_name, false, &gap_frame)?;
                self.index.push(FrameIndexEntry {
                    segment: new_tail_name.clone(),
                    file_offset: gap_off,
                    wire_len: gap_frame.header.total_wire_len() as u32,
                    frame_seq: gap_frame.header.frame_seq,
                    ts_start_ms: gap_frame.header.ts_start_ms,
                    ts_end_ms: gap_frame.header.ts_end_ms,
                    raw_offset_start: gap_frame.header.raw_offset_start,
                    raw_offset_end: gap_frame.header.raw_offset_end,
                    kind: gap_frame.header.frame_kind as u8,
                });
                self.manifest.next_frame_seq = gap_frame.header.frame_seq + 1;
                self.manifest.frame_count += 1;
                self.push_gap_marker(gap_rec);

                // 2. Write <= 1 mandatory keyframe at new tail start, or fallback to KeyframeOmitted.
                if let Some(kf_res) = candidate_kf {
                    let remaining_budget = active_cap.saturating_sub(
                        self.current_active_bytes().saturating_add(wire_len),
                    );
                    match kf_res {
                        Ok(kf_frame)
                            if (kf_frame.header.total_wire_len() as u64) <= remaining_budget =>
                        {
                            let kf_off =
                                self.write_and_fsync_frame(&new_tail_name, false, &kf_frame)?;
                            self.index.push(FrameIndexEntry {
                                segment: new_tail_name.clone(),
                                file_offset: kf_off,
                                wire_len: kf_frame.header.total_wire_len() as u32,
                                frame_seq: kf_frame.header.frame_seq,
                                ts_start_ms: kf_frame.header.ts_start_ms,
                                ts_end_ms: kf_frame.header.ts_end_ms,
                                raw_offset_start: kf_frame.header.raw_offset_start,
                                raw_offset_end: kf_frame.header.raw_offset_end,
                                kind: kf_frame.header.frame_kind as u8,
                            });
                            self.manifest.next_frame_seq = kf_frame.header.frame_seq + 1;
                            self.manifest.frame_count += 1;
                            self.manifest.keyframe_count += 1;
                            keyframe_written = true;
                        }
                        other => {
                            let reason = match other {
                                Err(MhRecFormatError::CompressedFrameTooLarge { bytes, limit }) => {
                                    format!("keyframe_compressed_exceeds_limit:{bytes}>{limit}")
                                }
                                Err(MhRecFormatError::DecompressedFrameTooLarge {
                                    bytes,
                                    limit,
                                }) => {
                                    format!("keyframe_uncompressed_exceeds_limit:{bytes}>{limit}")
                                }
                                Ok(kf_frame) => format!(
                                    "keyframe_exceeds_remaining_quota:{}>{remaining_budget}",
                                    kf_frame.header.total_wire_len()
                                ),
                                Err(e) => format!("keyframe_encode_error:{e}"),
                            };
                            let omit_payload = serde_json::to_vec(&serde_json::json!({
                                "reason": reason,
                                "raw_offset": frame.header.raw_offset_start,
                            }))?;
                            let omit_frame = SealedFrame::seal(
                                self.manifest.next_frame_seq,
                                frame.header.ts_start_ms,
                                frame.header.ts_start_ms,
                                frame.header.raw_offset_start,
                                frame.header.raw_offset_start,
                                FrameKind::KeyframeOmitted,
                                &omit_payload,
                                self.config.zstd_level,
                            )?;
                            let omit_off =
                                self.write_and_fsync_frame(&new_tail_name, false, &omit_frame)?;
                            self.index.push(FrameIndexEntry {
                                segment: new_tail_name,
                                file_offset: omit_off,
                                wire_len: omit_frame.header.total_wire_len() as u32,
                                frame_seq: omit_frame.header.frame_seq,
                                ts_start_ms: omit_frame.header.ts_start_ms,
                                ts_end_ms: omit_frame.header.ts_end_ms,
                                raw_offset_start: omit_frame.header.raw_offset_start,
                                raw_offset_end: omit_frame.header.raw_offset_end,
                                kind: omit_frame.header.frame_kind as u8,
                            });
                            self.manifest.next_frame_seq = omit_frame.header.frame_seq + 1;
                            self.manifest.frame_count += 1;
                            self.manifest.completeness = RecordingCompleteness::Interrupted;
                            self.manifest.recording_state = RecordingState::Interrupted;
                            self.manifest.paused = true;
                            self.recompute_totals_and_ranges()?;
                            self.publish_manifest_atomic(&superseded_files)?;
                            return Ok(AppendOutcome::PausedKeyframeOmitted { reason });
                        }
                    }
                }

                // Re-stamp frame_seq on the data frame after gap/keyframe frames!
                if frame.header.frame_seq != self.manifest.next_frame_seq {
                    let raw_again = frame.decompress()?;
                    frame = SealedFrame::seal(
                        self.manifest.next_frame_seq,
                        frame.header.ts_start_ms,
                        frame.header.ts_end_ms,
                        frame.header.raw_offset_start,
                        frame.header.raw_offset_end,
                        frame.header.frame_kind,
                        &raw_again,
                        self.config.zstd_level,
                    )?;
                }

                // Final hard invariant check before writing data frame post-rotation (`P1 #13`).
                if self
                    .current_active_bytes()
                    .saturating_add(frame.header.total_wire_len() as u64)
                    > active_cap
                {
                    let reason = format!(
                        "recording_budget_exceeded_post_rotation:projected={}>active_cap={}",
                        self.current_active_bytes()
                            .saturating_add(frame.header.total_wire_len() as u64),
                        active_cap
                    );
                    self.manifest.paused = true;
                    self.manifest.completeness = RecordingCompleteness::Interrupted;
                    self.manifest.recording_state = RecordingState::Interrupted;
                    self.manifest.unavailable_reason = Some(reason.clone());
                    self.recompute_totals_and_ranges()?;
                    self.publish_manifest_atomic(&superseded_files)?;
                    return Ok(AppendOutcome::PausedKeyframeOmitted { reason });
                }

                self.manifest.completeness = RecordingCompleteness::Compacted;
                self.manifest.recording_state = RecordingState::Compacted;

                let data_off = self.write_and_fsync_frame(&new_tail_name, false, &frame)?;
                self.index.push(FrameIndexEntry {
                    segment: new_tail_name,
                    file_offset: data_off,
                    wire_len: frame.header.total_wire_len() as u32,
                    frame_seq: frame.header.frame_seq,
                    ts_start_ms: frame.header.ts_start_ms,
                    ts_end_ms: frame.header.ts_end_ms,
                    raw_offset_start: frame.header.raw_offset_start,
                    raw_offset_end: frame.header.raw_offset_end,
                    kind: frame.header.frame_kind as u8,
                });
                self.manifest.next_frame_seq = frame.header.frame_seq + 1;
                self.manifest.frame_count += 1;
                if let Some(plain) = plain_output_for_excerpt {
                    self.append_tail_excerpt(plain);
                }
                self.recompute_totals_and_ranges()?;
                self.publish_manifest_atomic(&superseded_files)?;
                return Ok(AppendOutcome::Appended {
                    frame_seq: frame.header.frame_seq,
                    wire_bytes: frame.header.total_wire_len(),
                    rotated_segments,
                    keyframe_written,
                });
            }
        }

        // Strict pre-append cap invariant (`P1 #13`): NEVER fall through to an unchecked write!
        if self.current_active_bytes().saturating_add(wire_len) > active_cap {
            let reason = format!(
                "recording_budget_exhausted:projected={}>active_cap={}",
                self.current_active_bytes().saturating_add(wire_len),
                active_cap
            );
            self.manifest.paused = true;
            self.manifest.completeness = RecordingCompleteness::Interrupted;
            self.manifest.recording_state = RecordingState::Interrupted;
            self.manifest.unavailable_reason = Some(reason.clone());
            self.publish_manifest_atomic(&[])?;
            return Ok(AppendOutcome::PausedKeyframeOmitted { reason });
        }

        // No rotation needed: select current active tail segment or open a fresh one once segment target reached.
        let target_tail = match self.manifest.segments.iter().rfind(|s| !s.is_head) {
            Some(seg) if seg.byte_len.saturating_add(wire_len) <= self.config.tail_segment_target_bytes => {
                seg.file_name.clone()
            }
            _ => self.allocate_tail_segment_name(),
        };

        let file_off = self.write_and_fsync_frame(&target_tail, false, &frame)?;
        self.index.push(FrameIndexEntry {
            segment: target_tail,
            file_offset: file_off,
            wire_len: frame.header.total_wire_len() as u32,
            frame_seq: frame.header.frame_seq,
            ts_start_ms: frame.header.ts_start_ms,
            ts_end_ms: frame.header.ts_end_ms,
            raw_offset_start: frame.header.raw_offset_start,
            raw_offset_end: frame.header.raw_offset_end,
            kind: frame.header.frame_kind as u8,
        });
        self.manifest.next_frame_seq = frame.header.frame_seq + 1;
        self.manifest.frame_count += 1;
        if frame.header.frame_kind == FrameKind::Keyframe {
            self.manifest.keyframe_count += 1;
        }
        if let Some(plain) = plain_output_for_excerpt {
            self.append_tail_excerpt(plain);
        }
        self.recompute_totals_and_ranges()?;
        self.publish_manifest_atomic(&[])?;

        Ok(AppendOutcome::Appended {
            frame_seq: frame.header.frame_seq,
            wire_bytes: frame.header.total_wire_len(),
            rotated_segments: 0,
            keyframe_written: false,
        })
    }

    fn allocate_tail_segment_name(&mut self) -> String {
        let id = self.manifest.next_tail_segment_id;
        self.manifest.next_tail_segment_id = id.saturating_add(1);
        format!("tail-{id:08}.mhrec")
    }

    fn current_active_bytes(&self) -> u64 {
        self.manifest.segments.iter().map(|s| s.byte_len).sum()
    }

    fn write_and_fsync_frame(
        &mut self,
        segment_name: &str,
        is_head: bool,
        frame: &SealedFrame,
    ) -> Result<u64, MhRecError> {
        let seg_path = self.dir.join(segment_name);
        let wire = frame.to_wire_bytes();
        let file_offset = {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&seg_path)?;
            let pos = f.metadata()?.len();
            f.write_all(&wire)?;
            // Strict Step 1: fsync frame BEFORE updating manifest!
            f.sync_all()?;
            pos
        };

        let hdr = frame.header;
        if let Some(seg) = self
            .manifest
            .segments
            .iter_mut()
            .find(|s| s.file_name == segment_name)
        {
            seg.byte_len = file_offset + wire.len() as u64;
            seg.frame_count += 1;
            seg.last_frame_seq = seg.last_frame_seq.max(hdr.frame_seq);
            if matches!(hdr.frame_kind, FrameKind::Output | FrameKind::Keyframe) {
                if seg.raw_offset_end == 0 && seg.raw_offset_start == 0 {
                    seg.raw_offset_start = hdr.raw_offset_start;
                } else {
                    seg.raw_offset_start = seg.raw_offset_start.min(hdr.raw_offset_start);
                }
                seg.raw_offset_end = seg.raw_offset_end.max(hdr.raw_offset_end);
            }
            seg.ts_end_ms = seg.ts_end_ms.max(hdr.ts_end_ms);
        } else {
            self.manifest.segments.push(SegmentMeta {
                file_name: segment_name.to_string(),
                is_head,
                byte_len: file_offset + wire.len() as u64,
                frame_count: 1,
                first_frame_seq: hdr.frame_seq,
                last_frame_seq: hdr.frame_seq,
                raw_offset_start: hdr.raw_offset_start,
                raw_offset_end: hdr.raw_offset_end,
                ts_start_ms: hdr.ts_start_ms,
                ts_end_ms: hdr.ts_end_ms,
            });
        }
        Ok(file_offset)
    }

    fn push_gap_marker(&mut self, gap: CompactionGapRecord) {
        if self.manifest.gap_markers.len() >= MAX_MANIFEST_GAP_MARKERS {
            // Coalesce the two oldest markers to preserve exact offset coverage within <= 32 cap.
            if self.manifest.gap_markers.len() >= 2 {
                let first = self.manifest.gap_markers.remove(0);
                let second = &mut self.manifest.gap_markers[0];
                second.gap_start_offset = second.gap_start_offset.min(first.gap_start_offset);
                second.gap_end_offset = second.gap_end_offset.max(first.gap_end_offset);
                second.dropped_frames = second.dropped_frames.saturating_add(first.dropped_frames);
            }
        }
        self.manifest.gap_markers.push(gap);
    }

    fn append_tail_excerpt(&mut self, plain: &[u8]) {
        let s = String::from_utf8_lossy(plain);
        self.tail_excerpt_buf.push_str(&s);
        if self.tail_excerpt_buf.len() > MAX_TAIL_EXCERPT_BYTES {
            self.tail_excerpt_buf =
                clamp_tail_utf8(&self.tail_excerpt_buf, MAX_TAIL_EXCERPT_BYTES);
        }
        self.manifest.tail_excerpt = self.tail_excerpt_buf.clone();
    }

    fn recompute_totals_and_ranges(&mut self) -> Result<(), MhRecError> {
        self.manifest.total_compressed_bytes = self.current_active_bytes();
        self.manifest.retained_ranges = compute_retained_ranges(&self.manifest.segments);
        let mut hasher = Sha256::new();
        for seg in &self.manifest.segments {
            let data = fs::read(self.dir.join(&seg.file_name))?;
            hasher.update(&data);
        }
        self.manifest.sha256 = hex::encode(hasher.finalize());
        Ok(())
    }

    /// Strict crash-safe publication sequence:
    /// `temp manifest -> fsync -> atomic rename -> sync dir -> unlink superseded tail files`.
    fn publish_manifest_atomic(&self, superseded_files: &[String]) -> Result<(), MhRecError> {
        let manifest_path = self.dir.join(MANIFEST_FILE_NAME);
        let tmp_path = self
            .dir
            .join(format!("{MANIFEST_FILE_NAME}.tmp.{}", Uuid::new_v4()));
        let encoded = serde_json::to_vec(&self.manifest)?;
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            f.write_all(&encoded)?;
            // Strict Step 2: fsync temp manifest BEFORE rename!
            f.sync_all()?;
        }
        // Strict Step 3: atomic rename!
        fs::rename(&tmp_path, &manifest_path)?;
        sync_dir_best_effort(&self.dir);

        // Strict Step 4: unlink superseded tail segments ONLY AFTER atomic manifest publication!
        for dead in superseded_files {
            let _ = fs::remove_file(self.dir.join(dead));
        }
        Ok(())
    }

    /// Enforce maximum decompressed/compressed constants compile-time accessibility.
    pub fn frame_limits() -> (usize, usize, u64) {
        (
            MAX_COMPRESSED_FRAME_BYTES,
            MAX_DECOMPRESSED_FRAME_BYTES,
            RESERVED_PUBLICATION_HEADROOM_BYTES,
        )
    }
}

fn compute_retained_ranges(segments: &[SegmentMeta]) -> Vec<RetainedRange> {
    let mut ranges: Vec<RetainedRange> = Vec::new();
    for seg in segments {
        if let Some(last) = ranges.last_mut()
            && seg.raw_offset_start <= last.end_offset
        {
            last.end_offset = last.end_offset.max(seg.raw_offset_end);
            last.ts_end_ms = last.ts_end_ms.max(seg.ts_end_ms);
            continue;
        }
        ranges.push(RetainedRange {
            start_offset: seg.raw_offset_start,
            end_offset: seg.raw_offset_end,
            ts_start_ms: seg.ts_start_ms,
            ts_end_ms: seg.ts_end_ms,
        });
    }
    if ranges.len() > MAX_MANIFEST_RETAINED_RANGES {
        let excess = ranges.len() - MAX_MANIFEST_RETAINED_RANGES;
        ranges.drain(1..=excess);
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn zero_local_blob_budget_writes_zero_bytes_and_creates_no_files() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("isvoro-hk-session");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            120,
            40,
            1_700_000_000_000,
            0, // explicit isvoro-hk zero local blob budget!
        );

        let (mut rec, report) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();
        assert_eq!(report.recovered_frames, 0);
        assert!(rec.is_zero_budget_unavailable());
        assert_eq!(rec.manifest().recording_state, RecordingState::Unavailable);
        assert_eq!(rec.manifest().completeness, RecordingCompleteness::Unavailable);
        assert_eq!(
            rec.manifest().unavailable_reason.as_deref(),
            Some("zero_local_blob_budget")
        );

        // Attempt to append megabytes of PTY output -> strictly zero disk spooling!
        let chunk = vec![b'A'; 64 * 1024];
        for i in 0..20u64 {
            let out = rec
                .append_output::<fn(u64) -> Vec<u8>>(
                    1000 + i,
                    1001 + i,
                    i * 65536,
                    &chunk,
                    None,
                )
                .unwrap();
            assert_eq!(out, AppendOutcome::SkippedUnavailable);
        }
        rec.finalize().unwrap();
        assert!(
            !rec_dir.exists(),
            "zero_local_blob_budget MUST NOT create recording directory or write a single byte"
        );
    }

    #[test]
    fn crash_recovery_truncates_partial_corrupt_tail_frame_and_rebuilds_index() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("crash-session");
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let cfg = MhRecConfig::standard(sid, inc, 80, 24, 1_700_000_000_000, 128 * 1024 * 1024);

        {
            let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg.clone()).unwrap();
            rec.append_output::<fn(u64) -> Vec<u8>>(10, 11, 0, b"first line\r\n", None)
                .unwrap();
            rec.append_output::<fn(u64) -> Vec<u8>>(12, 13, 12, b"second line\r\n", None)
                .unwrap();
        }

        // Simulate SIGKILL mid-write: append half a corrupted frame + leave a stale temp manifest.
        let head_path = rec_dir.join(HEAD_SEGMENT_NAME);
        let valid_len = fs::metadata(&head_path).unwrap().len();
        {
            let mut f = OpenOptions::new().append(true).open(&head_path).unwrap();
            f.write_all(b"MHRC\x01\x00GARBAGE_PARTIAL_WRITE_BYTES")
                .unwrap();
        }
        fs::write(rec_dir.join("manifest.json.tmp.crash"), b"{broken").unwrap();

        let (rec, report) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();
        assert_eq!(report.recovered_frames, 2);
        assert_eq!(
            report.truncated_corrupt_bytes,
            b"MHRC\x01\x00GARBAGE_PARTIAL_WRITE_BYTES".len() as u64
        );
        assert_eq!(report.removed_temp_files, 1);
        assert_eq!(report.rebuilt_index_entries, 2);
        assert_eq!(fs::metadata(&head_path).unwrap().len(), valid_len);
        assert_eq!(rec.manifest().frame_count, 2);
        assert!(rec.manifest().tail_excerpt.contains("second line"));
    }

    #[test]
    fn head_plus_rotating_tail_compaction_preserves_offsets_and_handles_unfittable_keyframe() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("compact-session");
        let mut cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            120,
            40,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        // Tight test caps so rotation triggers fast while keeping real 576 KiB headroom!
        cfg.head_cap_bytes = 2 * 1024;
        cfg.tail_segment_target_bytes = 2 * 1024;
        cfg.session_cap_bytes = RESERVED_PUBLICATION_HEADROOM_BYTES + 10 * 1024;

        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg.clone()).unwrap();

        // Deterministic incompressible-ish chunks so compressed frame sizes stay predictable (~1.2 KiB each).
        let mut offset = 0u64;
        let mut rotated_seen = false;
        let mut keyframe_seen = false;
        for i in 0..16u64 {
            let mut payload = vec![0u8; 1_200];
            let mut s = 0x9E37_79B9_7F4A_7C15u64.wrapping_add(i * 1337);
            for b in &mut payload {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *b = (s & 0xFF) as u8;
            }
            let out = rec
                .append_output(
                    1000 + i * 10,
                    1005 + i * 10,
                    offset,
                    &payload,
                    Some(|_raw_off| b"\x1b[2J\x1b[Hkeyframe-state".to_vec()),
                )
                .unwrap();
            if let AppendOutcome::Appended {
                rotated_segments,
                keyframe_written,
                ..
            } = out
            {
                if rotated_segments > 0 {
                    rotated_seen = true;
                    if keyframe_written {
                        keyframe_seen = true;
                    }
                }
            }
            offset += payload.len() as u64;
        }

        assert!(rotated_seen, "expected tail rotation to trigger");
        assert!(keyframe_seen, "expected <=1 mandatory keyframe on rotation");
        assert_eq!(rec.manifest().completeness, RecordingCompleteness::Compacted);
        assert!(!rec.manifest().gap_markers.is_empty());
        assert!(
            rec.manifest().total_compressed_bytes <= cfg.effective_active_cap_bytes(),
            "active bytes must respect 576 KiB reserved publication headroom"
        );
        // Head segment must still exist and preserve raw_offset_start == 0 (never renumbered!).
        let head = rec.manifest().segments.iter().find(|s| s.is_head).unwrap();
        assert_eq!(head.raw_offset_start, 0);

        // Now force an unfittable mandatory keyframe (> 256 KiB incompressible) on next rotation!
        let mut unfittable_triggered = false;
        for i in 100..120u64 {
            let mut payload = vec![0u8; 2_400];
            let mut s = 0xCAFE_BABE_1234_5678u64.wrapping_add(i * 999);
            for b in &mut payload {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *b = (s & 0xFF) as u8;
            }
            let out = rec
                .append_output(
                    5000 + i,
                    5005 + i,
                    offset,
                    &payload,
                    Some(|_raw_off| {
                        // 320 KiB pseudorandom -> compresses > 256 KiB MAX_COMPRESSED_FRAME_BYTES!
                        let mut kf = vec![0u8; 320 * 1024];
                        let mut k = 0xFEED_FACE_DEAD_BEEFu64;
                        for b in &mut kf {
                            k ^= k << 13;
                            k ^= k >> 7;
                            k ^= k << 17;
                            *b = (k & 0xFF) as u8;
                        }
                        kf
                    }),
                )
                .unwrap();
            offset += payload.len() as u64;
            if matches!(out, AppendOutcome::PausedKeyframeOmitted { .. }) {
                unfittable_triggered = true;
                break;
            }
        }
        assert!(
            unfittable_triggered,
            "expected KeyframeOmitted fallback when mandatory keyframe cannot fit"
        );
        assert_eq!(
            rec.manifest().completeness,
            RecordingCompleteness::Interrupted
        );
        assert_eq!(rec.manifest().recording_state, RecordingState::Interrupted);
        assert!(rec.manifest().paused);

        // Subsequent append while paused is cleanly skipped without corrupting recording.
        let skipped = rec
            .append_output::<fn(u64) -> Vec<u8>>(9999, 10000, offset, b"after pause", None)
            .unwrap();
        assert_eq!(skipped, AppendOutcome::SkippedPaused);
    }

    #[test]
    fn recovery_ignores_and_cleans_superseded_and_uncommitted_tail_segments() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("superseded-tail-recovery");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            80,
            24,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );

        let valid_frames: u64;
        {
            let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg.clone()).unwrap();
            rec.append_output::<fn(u64) -> Vec<u8>>(10, 11, 0, b"committed-head\r\n", None)
                .unwrap();
            valid_frames = rec.manifest().frame_count;
            assert_eq!(valid_frames, 1);
        }

        // Simulate crash AFTER atomic manifest publication but BEFORE unlinking a superseded
        // tail file AND also simulate an uncommitted rotation tail file left on disk.
        let stale_frame =
            SealedFrame::seal(99, 100, 101, 500, 510, FrameKind::Output, b"stale-tail", 3)
                .unwrap();
        let superseded_path = rec_dir.join("tail-00000000.mhrec");
        let uncommitted_path = rec_dir.join("tail-00000099.mhrec");
        fs::write(&superseded_path, stale_frame.to_wire_bytes()).unwrap();
        fs::write(&uncommitted_path, stale_frame.to_wire_bytes()).unwrap();

        let (recovered, report) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();
        assert_eq!(report.removed_uncommitted_or_superseded_segments, 2);
        assert_eq!(recovered.manifest().frame_count, valid_frames);
        assert_eq!(recovered.manifest().segments.len(), 1);
        assert!(!superseded_path.exists(), "superseded tail must be unlinked");
        assert!(!uncommitted_path.exists(), "uncommitted rotation tail must be unlinked");
    }

    #[test]
    fn tiny_positive_budget_below_headroom_pauses_without_appending_unchecked_bytes() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("tiny-budget");
        // Positive budget (64 KiB) strictly smaller than 576 KiB reserved headroom -> active_cap == 0!
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            80,
            24,
            1_700_000_000_000,
            64 * 1024,
        );
        assert_eq!(cfg.effective_active_cap_bytes(), 0);
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();

        let outcome = rec
            .append_output::<fn(u64) -> Vec<u8>>(100, 101, 0, b"must not be written", None)
            .unwrap();
        assert!(matches!(outcome, AppendOutcome::PausedKeyframeOmitted { .. }));
        assert_eq!(rec.manifest().total_compressed_bytes, 0);
        assert_eq!(rec.manifest().frame_count, 0);
        assert!(rec.manifest().segments.is_empty());
        assert!(rec.manifest().paused);
        assert_eq!(rec.manifest().recording_state, RecordingState::Unavailable);

        // Also verify when Head fits but no evictable tail exists and next frame overflows active_cap:
        let rec_dir2 = tmp.path().join("head-only-full");
        let mut cfg2 = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            80,
            24,
            1_700_000_000_000,
            RESERVED_PUBLICATION_HEADROOM_BYTES + 256,
        );
        cfg2.session_cap_bytes = RESERVED_PUBLICATION_HEADROOM_BYTES + 256;
        cfg2.head_cap_bytes = 256;
        let (mut rec2, _) = MhRecRecorder::recover_or_open(rec_dir2, cfg2).unwrap();
        let ok1 = rec2
            .append_output::<fn(u64) -> Vec<u8>>(100, 101, 0, b"small-head-entry", None)
            .unwrap();
        assert!(matches!(ok1, AppendOutcome::Appended { .. }));
        let saved_bytes = rec2.manifest().total_compressed_bytes;
        assert!(saved_bytes > 0 && saved_bytes <= 256);

        // Next frame cannot fit within 256 B active_cap and there are 0 tail segments to evict!
        let mut big = vec![0u8; 400];
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        for b in &mut big {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s & 0xFF) as u8;
        }
        let overflow = rec2
            .append_output::<fn(u64) -> Vec<u8>>(200, 201, 16, &big, None)
            .unwrap();
        assert!(matches!(overflow, AppendOutcome::PausedKeyframeOmitted { .. }));
        assert_eq!(
            rec2.manifest().total_compressed_bytes,
            saved_bytes,
            "existing frames must be preserved and ZERO unchecked bytes appended"
        );
        assert_eq!(rec2.manifest().recording_state, RecordingState::Interrupted);
    }
}
