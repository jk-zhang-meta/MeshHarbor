// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe independent-frame `MHRec` terminal recording engine, Tier 3 archive
//! verification sink, `.mhrec`/`.cast` exporters, and bounded local compressed scanner.

pub mod archive;
pub mod export;
pub mod format;
pub mod recorder;
pub mod search;

pub use archive::{
    ArchiveError, ArchivePinReceipt, ArchiveSink, InMemoryArchiveSink, LocalArchiveNodeSink,
    pin_recording_with_archive_verification,
};
pub use export::{
    AsciicastExportReport, MhRecExportReport, decode_utf8_counting_replaced_bytes,
    export_asciicast, export_mhrec,
};
pub use format::{
    DEFAULT_HEAD_SEGMENT_CAP_BYTES, DEFAULT_SESSION_RECORDING_CAP_BYTES, FrameHeader, FrameKind,
    MAX_COMPRESSED_FRAME_BYTES, MAX_DECOMPRESSED_FRAME_BYTES, MHREC_FORMAT_REV, MHREC_FRAME_OVERHEAD,
    MHREC_HEADER_LEN, MHREC_MAGIC, MhRecFormatError, RESERVED_PUBLICATION_HEADROOM_BYTES,
    SealedFrame, crc32c, crc32c_update,
};
pub use recorder::{
    AppendOutcome, CompactionGapRecord, CrashRecoveryReport, FrameIndexEntry, HEAD_SEGMENT_NAME,
    MANIFEST_FILE_NAME, MhRecConfig, MhRecError, MhRecManifest, MhRecRecorder,
    RecordingCompleteness, RetainedRange, SegmentMeta, StorageLocation,
};
pub use search::{
    DEFAULT_MAX_CPU_WALL_MS, DEFAULT_MAX_DECOMPRESSED_SCAN_BYTES, DEFAULT_MAX_LOCAL_HITS,
    LocalRecordingHit, LocalSearchBounds, LocalSearchReport, SearchTruncationReason,
    search_recording_dir,
};
