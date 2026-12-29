// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pluggable Tier 3 `ArchiveSink` (S3 / R2 / Archive-Node compatible) verifying
//! remote SHA-256 before `pin` succeeds.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::export::export_mhrec;
use super::recorder::{MhRecError, MhRecRecorder, StorageLocation};

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("archive upload failed: {0}")]
    UploadFailed(String),
    #[error("remote checksum verification failed (expected {expected}, remote mismatch)")]
    ChecksumVerificationFailed { expected: String },
    #[error("archive object not found: {0}")]
    NotFound(String),
    #[error("recording error: {0}")]
    Recording(#[from] MhRecError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Receipt returned after uploading a recording artifact to a remote Tier 3 archive sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePinReceipt {
    pub location: StorageLocation,
    pub uploaded_bytes: usize,
    pub sha256: String,
}

/// Pluggable remote archive backend (S3 / Cloudflare R2 / Archive-Node compatible).
#[async_trait]
pub trait ArchiveSink: Send + Sync {
    fn sink_kind(&self) -> &'static str;

    async fn upload_recording(
        &self,
        object_key: &str,
        data: &[u8],
        expected_sha256: &str,
    ) -> Result<StorageLocation, ArchiveError>;

    async fn verify_remote_sha256(
        &self,
        location: &StorageLocation,
        expected_sha256: &str,
    ) -> Result<bool, ArchiveError>;

    async fn fetch_recording(&self, location: &StorageLocation) -> Result<Vec<u8>, ArchiveError>;
}

/// Upload an exported `.mhrec` artifact to `sink`, verify remote SHA-256 explicitly,
/// and mark the recording manifest pinned ONLY if remote checksum verification succeeds!
pub async fn pin_recording_with_archive_verification(
    recorder: &mut MhRecRecorder,
    sink: &dyn ArchiveSink,
    object_key: &str,
) -> Result<ArchivePinReceipt, ArchiveError> {
    if recorder.is_zero_budget_unavailable() {
        return Err(ArchiveError::Recording(MhRecError::Unavailable(
            "zero_local_blob_budget".into(),
        )));
    }
    let exported = export_mhrec(recorder.dir())?;
    let expected_sha256 = exported.sha256.clone();
    let uploaded_bytes = exported.bytes.len();

    let mut location = sink
        .upload_recording(object_key, &exported.bytes, &expected_sha256)
        .await?;

    let verified = sink
        .verify_remote_sha256(&location, &expected_sha256)
        .await?;
    if !verified {
        return Err(ArchiveError::ChecksumVerificationFailed {
            expected: expected_sha256,
        });
    }

    location.verified = true;
    location.sha256 = expected_sha256.clone();
    recorder.record_verified_archive_pin(location.clone())?;

    Ok(ArchivePinReceipt {
        location,
        uploaded_bytes,
        sha256: expected_sha256,
    })
}

/// In-memory archive sink for deterministic testing (supports fault injection for checksum mismatch).
#[derive(Default)]
pub struct InMemoryArchiveSink {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    corrupt_on_verify: Mutex<bool>,
}

impl InMemoryArchiveSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_corrupt_on_verify(&self, corrupt: bool) {
        *self.corrupt_on_verify.lock().unwrap() = corrupt;
    }
}

#[async_trait]
impl ArchiveSink for InMemoryArchiveSink {
    fn sink_kind(&self) -> &'static str {
        "s3_compatible"
    }

    async fn upload_recording(
        &self,
        object_key: &str,
        data: &[u8],
        expected_sha256: &str,
    ) -> Result<StorageLocation, ArchiveError> {
        let uri = format!("s3://meshharbor-archive/{object_key}");
        self.objects
            .lock()
            .unwrap()
            .insert(uri.clone(), data.to_vec());
        Ok(StorageLocation {
            kind: self.sink_kind().to_string(),
            uri,
            sha256: expected_sha256.to_string(),
            verified: false,
        })
    }

    async fn verify_remote_sha256(
        &self,
        location: &StorageLocation,
        expected_sha256: &str,
    ) -> Result<bool, ArchiveError> {
        if *self.corrupt_on_verify.lock().unwrap() {
            return Ok(false);
        }
        let guard = self.objects.lock().unwrap();
        let Some(bytes) = guard.get(&location.uri) else {
            return Err(ArchiveError::NotFound(location.uri.clone()));
        };
        let actual = hex::encode(Sha256::digest(bytes));
        Ok(actual == expected_sha256)
    }

    async fn fetch_recording(&self, location: &StorageLocation) -> Result<Vec<u8>, ArchiveError> {
        self.objects
            .lock()
            .unwrap()
            .get(&location.uri)
            .cloned()
            .ok_or_else(|| ArchiveError::NotFound(location.uri.clone()))
    }
}

/// Local filesystem archive-node sink verifying actual on-disk SHA-256 readback.
pub struct LocalArchiveNodeSink {
    root: PathBuf,
}

impl LocalArchiveNodeSink {
    pub fn new(root: PathBuf) -> Result<Self, std::io::Error> {
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }
}

#[async_trait]
impl ArchiveSink for LocalArchiveNodeSink {
    fn sink_kind(&self) -> &'static str {
        "archive_node"
    }

    async fn upload_recording(
        &self,
        object_key: &str,
        data: &[u8],
        expected_sha256: &str,
    ) -> Result<StorageLocation, ArchiveError> {
        let safe_name = object_key.replace(['/', '\\', ':'], "_");
        let dest = self.root.join(&safe_name);
        let tmp = self.root.join(format!("{safe_name}.tmp.{}", uuid::Uuid::new_v4()));
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &dest)?;
        Ok(StorageLocation {
            kind: self.sink_kind().to_string(),
            uri: format!("archive://local/{safe_name}"),
            sha256: expected_sha256.to_string(),
            verified: false,
        })
    }

    async fn verify_remote_sha256(
        &self,
        location: &StorageLocation,
        expected_sha256: &str,
    ) -> Result<bool, ArchiveError> {
        let bytes = self.fetch_recording(location).await?;
        let actual = hex::encode(Sha256::digest(&bytes));
        Ok(actual == expected_sha256)
    }

    async fn fetch_recording(&self, location: &StorageLocation) -> Result<Vec<u8>, ArchiveError> {
        let name = location
            .uri
            .strip_prefix("archive://local/")
            .ok_or_else(|| ArchiveError::NotFound(location.uri.clone()))?;
        let path = self.root.join(name);
        fs::read(&path).map_err(|_| ArchiveError::NotFound(location.uri.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mhrec::recorder::MhRecConfig;
    use tempfile::TempDir;
    use uuid::Uuid;

    #[tokio::test]
    async fn pin_requires_verified_remote_sha256_before_succeeding() {
        let tmp = TempDir::new().unwrap();
        let rec_dir = tmp.path().join("rec");
        let cfg = MhRecConfig::standard(
            Uuid::new_v4(),
            Uuid::new_v4(),
            100,
            30,
            1_700_000_000_000,
            64 * 1024 * 1024,
        );
        let (mut rec, _) = MhRecRecorder::recover_or_open(rec_dir, cfg).unwrap();
        rec.append_output::<fn(u64) -> Vec<u8>>(100, 110, 0, b"archive test output\r\n", None)
            .unwrap();

        let sink = InMemoryArchiveSink::new();
        sink.set_corrupt_on_verify(true);

        // Corrupt remote checksum MUST fail pin and keep manifest unpinned!
        let err = pin_recording_with_archive_verification(&mut rec, &sink, "s1.mhrec")
            .await
            .expect_err("corrupt checksum must fail pin");
        assert!(matches!(err, ArchiveError::ChecksumVerificationFailed { .. }));
        assert!(!rec.manifest().pinned);
        assert!(rec.manifest().storage_locations.is_empty());

        // Verified checksum succeeds and records verified StorageLocation!
        sink.set_corrupt_on_verify(false);
        let receipt = pin_recording_with_archive_verification(&mut rec, &sink, "s1.mhrec")
            .await
            .expect("verified pin succeeds");
        assert!(rec.manifest().pinned);
        assert_eq!(rec.manifest().storage_locations.len(), 1);
        assert!(rec.manifest().storage_locations[0].verified);
        assert_eq!(receipt.location.sha256, receipt.sha256);

        let fetched = sink.fetch_recording(&receipt.location).await.unwrap();
        assert_eq!(fetched.len(), receipt.uploaded_bytes);
    }
}
