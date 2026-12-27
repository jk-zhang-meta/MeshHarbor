// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Cross-Platform Quick Drop pure models, filename/path safety,
//! collision-safe allocator, and atomic `.part` + SHA-256 receive state machine.
//!
//! Conforms byte-for-byte to `wave1_api_contracts.md §1.4`:
//! - `GET/PUT /api/local/quick-drop/config`
//! - `POST /api/local/quick-drop/{send,respond,cancel}`
//!
//! Security invariants (Codex P0 #13):
//! - Rejects path traversal (`..`, `/`, `\`), NUL/control chars, NTFS alternate streams (`:`),
//!   and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
//! - Confines writes strictly inside the canonicalized `download_dir` with symlink-escape check.
//! - NEVER overwrites an existing file — allocates `file (1).ext`, `file (2).ext`, ...
//! - Enforces `<= 512 MiB` hard ceiling.
//! - Streams into a private `.part` file, verifies SHA-256 before atomic promotion, and
//!   removes `.part` automatically on drop, cancel, or mismatch.
//! - Shared-device drops ALWAYS require explicit receiver acceptance.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const QUICK_DROP_MAX_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const QUICK_DROP_MAX_TEXT_BYTES: usize = 512 * 1024; // 512 KiB
const MAX_FILENAME_BYTES: usize = 200;
const MAX_COLLISION_ATTEMPTS: usize = 9_999;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickDropKind {
    Text,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickDropStatus {
    Queued,
    Sending,
    AwaitingAccept,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossAccountDropPolicy {
    None,
    SharedContacts,
    #[default]
    AnyoneWithConfirm,
}

impl CrossAccountDropPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SharedContacts => "shared_contacts",
            Self::AnyoneWithConfirm => "anyone_with_confirm",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "shared_contacts" => Ok(Self::SharedContacts),
            "anyone_with_confirm" => Ok(Self::AnyoneWithConfirm),
            other => Err(format!("invalid accept_cross_account_from policy: {other:?}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDropRequest {
    pub transfer_id: String,
    pub sender_device_id: String,
    pub sender_device_name: String,
    #[serde(default)]
    pub sender_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_label: Option<String>,
    #[serde(default)]
    pub cross_account: bool,
    pub is_own_device: bool,
    pub kind: QuickDropKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_preview: Option<String>,
    pub bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub status: QuickDropStatus,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickDropConfig {
    pub download_dir: String,
    #[serde(default = "default_true")]
    pub auto_accept_own_devices: bool,
    #[serde(default)]
    pub accept_cross_account_from: CrossAccountDropPolicy,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub pending_requests: Vec<PendingDropRequest>,
}

impl Default for QuickDropConfig {
    fn default() -> Self {
        Self {
            download_dir: default_quick_drop_dir().to_string_lossy().to_string(),
            auto_accept_own_devices: true,
            accept_cross_account_from: CrossAccountDropPolicy::AnyoneWithConfirm,
            max_file_bytes: QUICK_DROP_MAX_FILE_BYTES,
            pending_requests: Vec::new(),
        }
    }
}

impl QuickDropConfig {
    pub fn validate(&self) -> Result<(), QuickDropError> {
        let dir = self.download_dir.trim();
        if dir.is_empty() {
            return Err(QuickDropError::InvalidDirectory(
                "download_dir must not be empty".into(),
            ));
        }
        if !Path::new(dir).is_absolute() {
            return Err(QuickDropError::InvalidDirectory(
                "download_dir must be an absolute path".into(),
            ));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > QUICK_DROP_MAX_FILE_BYTES {
            return Err(QuickDropError::SizeExceedsLimit {
                actual: self.max_file_bytes,
                max: QUICK_DROP_MAX_FILE_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickDropSendRequest {
    pub target_device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_account: Option<String>,
    pub kind: QuickDropKind,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickDropSendResponse {
    pub transfer_id: String,
    pub status: QuickDropStatus,
    pub bytes_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickDropRespondRequest {
    pub transfer_id: String,
    pub accept: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickDropCancelRequest {
    pub transfer_id: String,
}

#[derive(Debug, thiserror::Error)]
pub enum QuickDropError {
    #[error("invalid drop filename: {0}")]
    InvalidFilename(String),
    #[error("invalid download directory: {0}")]
    InvalidDirectory(String),
    #[error("symlink escape blocked: {0}")]
    SymlinkEscape(String),
    #[error("file size {actual} exceeds limit {max} bytes")]
    SizeExceedsLimit { actual: u64, max: u64 },
    #[error("transfer size mismatch (declared {declared} bytes, actual {actual} bytes)")]
    SizeMismatch { declared: u64, actual: u64 },
    #[error("missing or malformed expected sha256 digest (64 hex chars required)")]
    MissingOrInvalidDigest,
    #[error("sha256 digest mismatch (expected {expected}, actual {actual})")]
    DigestMismatch { expected: String, actual: String },
    #[error("atomic no-replace file promotion unsupported or failed: {0}")]
    AtomicPromotionUnsupported(String),
    #[error("collision-safe filename space exhausted")]
    CollisionSpaceExhausted,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate that `raw` is a canonical 64-character ASCII hexadecimal SHA-256 digest.
pub fn validate_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Shared-device drops ALWAYS require explicit receiver consent; own-device drops require
/// consent unless `auto_accept_own_devices == true`.
pub const fn requires_receiver_consent(is_own_device: bool, auto_accept_own_devices: bool) -> bool {
    !is_own_device || !auto_accept_own_devices
}

/// Authoritative receiver consent rule incorporating cross-account Quick Drop and
/// server-verified Platform Superadmin authority:
/// - Server-verified `superadmin_auto_accept == true`: auto-accepts immediately;
/// - Ordinary cross-account (`cross_account == true`) or non-own device: ALWAYS requires
///   explicit manual receiver confirmation even when `auto_accept_own_devices == true`;
/// - Same-account own device: follows `auto_accept_own_devices`.
pub const fn requires_receiver_consent_for_transfer(
    is_own_device: bool,
    cross_account: bool,
    auto_accept_own_devices: bool,
    superadmin_auto_accept: bool,
) -> bool {
    if superadmin_auto_accept {
        return false;
    }
    if cross_account || !is_own_device {
        return true;
    }
    !auto_accept_own_devices
}

/// Default per-user Quick Drop download directory (`~/Downloads/MeshHarbor`).
pub fn default_quick_drop_dir() -> PathBuf {
    if let Some(ud) = directories::UserDirs::new() {
        if let Some(dl) = ud.download_dir() {
            return dl.join("MeshHarbor");
        }
        return ud.home_dir().join("Downloads").join("MeshHarbor");
    }
    std::env::temp_dir().join("meshharbor-quick-drop")
}

/// Validate and normalize a single receiver filename component.
///
/// Rejects:
/// - empty string, `.`, `..`
/// - path separators (`/`, `\`) and NUL / ASCII control characters
/// - NTFS alternate data stream separators (`:`) and Windows forbidden chars (`< > " | ? *`)
/// - leading/trailing whitespace or trailing `.`
/// - Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), even with extensions
/// - filenames longer than 200 UTF-8 bytes
pub fn sanitize_drop_filename(raw: &str) -> Result<String, QuickDropError> {
    if raw.is_empty() {
        return Err(QuickDropError::InvalidFilename("empty filename".into()));
    }
    if raw.len() > MAX_FILENAME_BYTES {
        return Err(QuickDropError::InvalidFilename(format!(
            "filename exceeds {MAX_FILENAME_BYTES} bytes"
        )));
    }
    if raw == "." || raw == ".." || raw.contains("..") && (raw.contains('/') || raw.contains('\\')) {
        return Err(QuickDropError::InvalidFilename(
            "path traversal component forbidden".into(),
        ));
    }
    if raw != raw.trim() || raw.ends_with('.') {
        return Err(QuickDropError::InvalidFilename(
            "leading/trailing whitespace or trailing dot forbidden".into(),
        ));
    }
    for ch in raw.chars() {
        if ch == '/'
            || ch == '\\'
            || ch == '\0'
            || ch.is_control()
            || matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            return Err(QuickDropError::InvalidFilename(format!(
                "disallowed character `{}`",
                ch.escape_default()
            )));
        }
    }
    // Check Windows reserved device names on the stem before the first dot (e.g. `CON.txt` is reserved on Windows).
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(QuickDropError::InvalidFilename(format!(
            "reserved device filename `{stem}`"
        )));
    }
    Ok(raw.to_string())
}

/// Ensure `dir` exists as a real (non-symlink) directory and return its canonical path.
pub fn validate_download_dir_confinement(dir: &Path) -> Result<PathBuf, QuickDropError> {
    if !dir.is_absolute() {
        return Err(QuickDropError::InvalidDirectory(
            "download_dir must be absolute".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(QuickDropError::SymlinkEscape(format!(
                "download_dir `{}` must not be a symlink",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(QuickDropError::InvalidDirectory(format!(
                "`{}` is not a directory",
                dir.display()
            )));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    let canonical = fs::canonicalize(dir)?;
    Ok(canonical)
}

/// Ensure `candidate` resolves strictly inside `canonical_dir` and is not a symlink.
pub fn ensure_confined_child(canonical_dir: &Path, child_name: &str) -> Result<PathBuf, QuickDropError> {
    let safe = sanitize_drop_filename(child_name)?;
    let path = canonical_dir.join(&safe);
    if path.parent() != Some(canonical_dir) {
        return Err(QuickDropError::SymlinkEscape(
            "target escapes download_dir".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err(QuickDropError::SymlinkEscape(format!(
                "existing symlink at `{}`",
                path.display()
            )));
        }
    }
    Ok(path)
}

/// Allocate a collision-safe target path inside `canonical_dir` (`file.ext`, `file (1).ext`, ...).
/// NEVER overwrites an existing file or symlink.
pub fn allocate_collision_safe_path(
    canonical_dir: &Path,
    safe_filename: &str,
) -> Result<PathBuf, QuickDropError> {
    let safe = sanitize_drop_filename(safe_filename)?;
    let first = canonical_dir.join(&safe);
    if fs::symlink_metadata(&first).is_err() {
        return Ok(first);
    }

    let (stem, ext) = split_stem_ext(&safe);
    for idx in 1..=MAX_COLLISION_ATTEMPTS {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let candidate = canonical_dir.join(&candidate_name);
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }
    Err(QuickDropError::CollisionSpaceExhausted)
}

fn split_stem_ext(filename: &str) -> (&str, Option<&str>) {
    match filename.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < filename.len() => (&filename[..idx], Some(&filename[idx + 1..])),
        _ => (filename, None),
    }
}

/// Atomic `.part` + incremental SHA-256 receive session.
///
/// Automatically deletes the `.part` file on Drop if not cleanly finalized.
pub struct DropReceiveSession {
    canonical_dir: PathBuf,
    safe_filename: String,
    part_path: PathBuf,
    file: Option<File>,
    hasher: Sha256,
    declared_size: u64,
    written_bytes: u64,
    max_file_bytes: u64,
    finalized: bool,
}

impl DropReceiveSession {
    pub fn start(
        download_dir: &Path,
        raw_filename: &str,
        transfer_id: &str,
        declared_size: u64,
        max_file_bytes: u64,
    ) -> Result<Self, QuickDropError> {
        let cap = max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
        if declared_size > cap {
            return Err(QuickDropError::SizeExceedsLimit {
                actual: declared_size,
                max: cap,
            });
        }
        let safe_filename = sanitize_drop_filename(raw_filename)?;
        let canonical_dir = validate_download_dir_confinement(download_dir)?;
        let clean_tid: String = transfer_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect();
        if clean_tid.is_empty() {
            return Err(QuickDropError::InvalidFilename(
                "invalid transfer_id".into(),
            ));
        }
        let part_name = format!(".mhdrop-{clean_tid}.part");
        let part_path = canonical_dir.join(&part_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&part_path)?;

        Ok(Self {
            canonical_dir,
            safe_filename,
            part_path,
            file: Some(file),
            hasher: Sha256::new(),
            declared_size,
            written_bytes: 0,
            max_file_bytes: cap,
            finalized: false,
        })
    }

    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<u64, QuickDropError> {
        let next = self.written_bytes.saturating_add(chunk.len() as u64);
        if next > self.max_file_bytes {
            return Err(QuickDropError::SizeExceedsLimit {
                actual: next,
                max: self.max_file_bytes,
            });
        }
        if next > self.declared_size {
            return Err(QuickDropError::SizeMismatch {
                declared: self.declared_size,
                actual: next,
            });
        }
        if let Some(f) = &mut self.file {
            f.write_all(chunk)?;
        }
        self.hasher.update(chunk);
        self.written_bytes = next;
        Ok(self.written_bytes)
    }

    pub fn written_bytes(&self) -> u64 {
        self.written_bytes
    }

    pub fn declared_size(&self) -> u64 {
        self.declared_size
    }

    /// Flush, verify exact declared byte count AND non-empty valid 64-hex SHA-256 digest,
    /// and atomically promote to a collision-safe path using a strict no-replace primitive.
    ///
    /// Fails closed on unsupported filesystems (NEVER falls back to overwriting `rename`).
    pub fn finalize(
        mut self,
        expected_sha256: Option<&str>,
    ) -> Result<(PathBuf, String, u64), QuickDropError> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
            f.sync_all()?;
        }

        if self.written_bytes != self.declared_size {
            cleanup_part_file(&self.part_path, "size_mismatch");
            self.finalized = true;
            return Err(QuickDropError::SizeMismatch {
                declared: self.declared_size,
                actual: self.written_bytes,
            });
        }

        let Some(expected) = expected_sha256.and_then(validate_sha256_hex) else {
            cleanup_part_file(&self.part_path, "missing_or_invalid_digest");
            self.finalized = true;
            return Err(QuickDropError::MissingOrInvalidDigest);
        };

        let actual_sha = hex::encode(self.hasher.clone().finalize());
        if !actual_sha.eq_ignore_ascii_case(&expected) {
            cleanup_part_file(&self.part_path, "digest_mismatch");
            self.finalized = true;
            return Err(QuickDropError::DigestMismatch {
                expected,
                actual: actual_sha,
            });
        }

        // Collision-safe atomic no-replace promotion: NEVER overwrites an existing destination.
        let (stem, ext) = split_stem_ext(&self.safe_filename);
        for attempt in 0..=MAX_COLLISION_ATTEMPTS {
            let target_name = if attempt == 0 {
                self.safe_filename.clone()
            } else {
                match ext {
                    Some(e) => format!("{stem} ({attempt}).{e}"),
                    None => format!("{stem} ({attempt})"),
                }
            };
            let target = self.canonical_dir.join(&target_name);
            match promote_no_replace(&self.part_path, &target) {
                Ok(()) => {
                    #[cfg(unix)]
                    if let Ok(dir) = File::open(&self.canonical_dir) {
                        if let Err(e) = dir.sync_all() {
                            tracing::warn!(
                                dir = %self.canonical_dir.display(),
                                error = %e,
                                "quick-drop: fsync download_dir after promotion failed"
                            );
                        }
                    }
                    self.finalized = true;
                    return Ok((target, actual_sha, self.written_bytes));
                }
                Err(PromoteError::AlreadyExists) => continue,
                Err(PromoteError::UnsupportedOrFailed(msg)) => {
                    cleanup_part_file(&self.part_path, "atomic_promote_failed");
                    self.finalized = true;
                    return Err(QuickDropError::AtomicPromotionUnsupported(msg));
                }
            }
        }

        cleanup_part_file(&self.part_path, "collision_space_exhausted");
        self.finalized = true;
        Err(QuickDropError::CollisionSpaceExhausted)
    }

    pub fn cancel(mut self) -> Result<(), QuickDropError> {
        self.file.take();
        self.finalized = true;
        match fs::remove_file(&self.part_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                tracing::warn!(
                    path = %self.part_path.display(),
                    error = %e,
                    "quick-drop: failed to remove .part file on cancel"
                );
                Err(QuickDropError::Io(e))
            }
        }
    }
}

impl Drop for DropReceiveSession {
    fn drop(&mut self) {
        if !self.finalized {
            self.file.take();
            cleanup_part_file(&self.part_path, "drop_unfinalized");
        }
    }
}

enum PromoteError {
    AlreadyExists,
    UnsupportedOrFailed(String),
}

#[cfg(unix)]
fn promote_no_replace(part_path: &Path, target: &Path) -> Result<(), PromoteError> {
    match fs::hard_link(part_path, target) {
        Ok(()) => {
            if let Err(e) = fs::remove_file(part_path) {
                tracing::warn!(
                    path = %part_path.display(),
                    error = %e,
                    "quick-drop: failed to unlink .part staging file after atomic hard_link promotion"
                );
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(PromoteError::AlreadyExists),
        Err(e) => Err(PromoteError::UnsupportedOrFailed(format!(
            "hard_link {} -> {} failed: {e}",
            part_path.display(),
            target.display()
        ))),
    }
}

#[cfg(windows)]
fn promote_no_replace(part_path: &Path, target: &Path) -> Result<(), PromoteError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    let src_w: Vec<u16> = part_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: both buffers are valid NUL-terminated UTF-16 paths; flags=0 strictly
    // forbids MOVEFILE_REPLACE_EXISTING so existing files can never be clobbered.
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
    if ok != 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error().map(|c| c as u32) {
        Some(code) if code == ERROR_ALREADY_EXISTS || code == ERROR_FILE_EXISTS => {
            Err(PromoteError::AlreadyExists)
        }
        _ => Err(PromoteError::UnsupportedOrFailed(format!(
            "MoveFileExW (no-replace) {} -> {} failed: {err}",
            part_path.display(),
            target.display()
        ))),
    }
}

fn cleanup_part_file(part_path: &Path, reason: &str) {
    if let Err(e) = fs::remove_file(part_path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            path = %part_path.display(),
            reason,
            error = %e,
            "quick-drop: failed to remove .part staging file"
        );
    }
}

/// Conservative startup reclamation of abandoned `.mhdrop-*.part` staging files
/// left behind by hard process termination / power loss (which bypass Rust `Drop`).
///
/// Strictly confined to top-level regular (non-symlink) `.mhdrop-*.part` files inside
/// `download_dir` whose last modification time is older than `min_age`.
pub fn reclaim_abandoned_part_files(
    download_dir: &Path,
    min_age: Duration,
) -> Result<usize, QuickDropError> {
    if !download_dir.exists() {
        return Ok(0);
    }
    let canonical_dir = validate_download_dir_confinement(download_dir)?;
    let now = SystemTime::now();
    let mut reclaimed = 0usize;

    for entry in fs::read_dir(&canonical_dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    dir = %canonical_dir.display(),
                    error = %e,
                    "quick-drop: error reading download_dir during .part reclamation"
                );
                continue;
            }
        };
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !(name_str.starts_with(".mhdrop-") && name_str.ends_with(".part")) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if !min_age.is_zero() {
            let age_ok = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age >= min_age);
            if !age_ok {
                continue;
            }
        }
        match fs::remove_file(&path) {
            Ok(()) => reclaimed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "quick-drop: failed to reclaim abandoned .part file"
                );
            }
        }
    }
    Ok(reclaimed)
}

const fn default_true() -> bool {
    true
}

const fn default_max_file_bytes() -> u64 {
    QUICK_DROP_MAX_FILE_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_blocks_traversal_reserved_and_control_names() {
        for bad in [
            "",
            ".",
            "..",
            "../etc/passwd",
            "a/b.txt",
            "a\\b.txt",
            "bad\0name",
            "bad\nname",
            "CON",
            "con.txt",
            "PRN.log",
            "AUX",
            "NUL",
            "COM1",
            "LPT9.pdf",
            "stream.txt:Zone.Identifier",
            "trailing.",
            " leading.txt",
            "bad*glob.txt",
        ] {
            assert!(
                sanitize_drop_filename(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
        assert_eq!(sanitize_drop_filename("report_2026.pdf").unwrap(), "report_2026.pdf");
        assert_eq!(sanitize_drop_filename("照片 1.png").unwrap(), "照片 1.png");
    }

    #[test]
    fn shared_device_drop_always_requires_consent() {
        assert!(requires_receiver_consent(false, true));
        assert!(requires_receiver_consent(false, false));
        assert!(!requires_receiver_consent(true, true));
        assert!(requires_receiver_consent(true, false));

        // Cross-account NEVER auto-accepts for ordinary senders even if auto_accept_own_devices=true
        // or is_own_device were mistakenly true.
        assert!(requires_receiver_consent_for_transfer(false, true, true, false));
        assert!(requires_receiver_consent_for_transfer(true, true, true, false));
        assert!(requires_receiver_consent_for_transfer(false, true, false, false));
        // Server-verified Platform Superadmin auto-accepts immediately.
        assert!(!requires_receiver_consent_for_transfer(false, true, false, true));
        assert!(!requires_receiver_consent_for_transfer(false, true, true, true));
        // Same-account follows auto_accept_own_devices.
        assert!(!requires_receiver_consent_for_transfer(true, false, true, false));
        assert!(requires_receiver_consent_for_transfer(true, false, false, false));

        // CrossAccountDropPolicy roundtrip.
        assert_eq!(CrossAccountDropPolicy::default(), CrossAccountDropPolicy::AnyoneWithConfirm);
        for p in [
            CrossAccountDropPolicy::None,
            CrossAccountDropPolicy::SharedContacts,
            CrossAccountDropPolicy::AnyoneWithConfirm,
        ] {
            assert_eq!(CrossAccountDropPolicy::parse_str(p.as_str()).unwrap(), p);
        }
        assert!(CrossAccountDropPolicy::parse_str("auto_accept").is_err());
    }

    #[test]
    fn atomic_part_verifies_sha256_avoids_overwrite_and_cleans_up_on_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"hello meshharbor quick drop";
        let expected_sha = hex::encode(Sha256::digest(payload));

        // 1. First drop succeeds
        let mut s1 = DropReceiveSession::start(
            dir.path(),
            "notes.txt",
            "tx-1",
            payload.len() as u64,
            QUICK_DROP_MAX_FILE_BYTES,
        )
        .unwrap();
        s1.write_chunk(payload).unwrap();
        let (p1, sha1, bytes1) = s1.finalize(Some(&expected_sha)).unwrap();
        assert_eq!(p1.file_name().unwrap(), "notes.txt");
        assert_eq!(sha1, expected_sha);
        assert_eq!(bytes1, payload.len() as u64);

        // 2. Second drop with same filename allocates `notes (1).txt` (never overwrites)
        let mut s2 = DropReceiveSession::start(
            dir.path(),
            "notes.txt",
            "tx-2",
            payload.len() as u64,
            QUICK_DROP_MAX_FILE_BYTES,
        )
        .unwrap();
        s2.write_chunk(payload).unwrap();
        let (p2, _, _) = s2.finalize(Some(&expected_sha)).unwrap();
        assert_eq!(p2.file_name().unwrap(), "notes (1).txt");
        assert_eq!(fs::read(&p1).unwrap(), payload);
        assert_eq!(fs::read(&p2).unwrap(), payload);

        // 3. Digest mismatch (valid 64-hex wrong digest) cleans up `.part`
        let mut s3 = DropReceiveSession::start(
            dir.path(),
            "notes.txt",
            "tx-3",
            payload.len() as u64,
            QUICK_DROP_MAX_FILE_BYTES,
        )
        .unwrap();
        s3.write_chunk(payload).unwrap();
        let wrong_sha = "0".repeat(64);
        let err = s3.finalize(Some(&wrong_sha)).unwrap_err();
        assert!(matches!(err, QuickDropError::DigestMismatch { .. }));
        assert!(!dir.path().join(".mhdrop-tx-3.part").exists());

        // 3b. Missing, empty, or malformed digest MUST be rejected fail-closed!
        for bad_digest in [None, Some(""), Some("0000"), Some(&"z".repeat(64))] {
            let mut s_bad = DropReceiveSession::start(
                dir.path(),
                "notes.txt",
                "tx-bad-dig",
                payload.len() as u64,
                QUICK_DROP_MAX_FILE_BYTES,
            )
            .unwrap();
            s_bad.write_chunk(payload).unwrap();
            let err = s_bad.finalize(bad_digest).unwrap_err();
            assert!(matches!(err, QuickDropError::MissingOrInvalidDigest));
            assert!(!dir.path().join(".mhdrop-tx-bad-dig.part").exists());
        }

        // 3c. Truncated transfer (written < declared_size) MUST be rejected!
        let mut s_trunc = DropReceiveSession::start(
            dir.path(),
            "notes.txt",
            "tx-trunc",
            payload.len() as u64,
            QUICK_DROP_MAX_FILE_BYTES,
        )
        .unwrap();
        s_trunc.write_chunk(&payload[..5]).unwrap();
        let err = s_trunc.finalize(Some(&expected_sha)).unwrap_err();
        assert!(matches!(
            err,
            QuickDropError::SizeMismatch {
                declared,
                actual: 5
            } if declared == payload.len() as u64
        ));
        assert!(!dir.path().join(".mhdrop-tx-trunc.part").exists());

        // 3d. Startup reclamation removes abandoned `.mhdrop-*.part` files only
        let orphan = dir.path().join(".mhdrop-orphan-1.part");
        fs::write(&orphan, b"stale").unwrap();
        let keep = dir.path().join("normal.txt");
        fs::write(&keep, b"keep").unwrap();
        let reclaimed = reclaim_abandoned_part_files(dir.path(), Duration::ZERO).unwrap();
        assert_eq!(reclaimed, 1);
        assert!(!orphan.exists());
        assert!(keep.exists());

        // 4. Size limit (> 512 MiB) rejected up front
        let over = DropReceiveSession::start(
            dir.path(),
            "huge.bin",
            "tx-4",
            QUICK_DROP_MAX_FILE_BYTES + 1,
            QUICK_DROP_MAX_FILE_BYTES,
        );
        assert!(matches!(over, Err(QuickDropError::SizeExceedsLimit { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_download_dir_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = validate_download_dir_confinement(&link).unwrap_err();
        assert!(matches!(err, QuickDropError::SymlinkEscape(_)));
    }
}
