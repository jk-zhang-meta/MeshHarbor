//! MeshHarbor 8.0.0 Mobile Quick Drop (`M9`) configuration, transfer tracker,
//! filename/path safety, collision-safe `.part` receive materialization, and
//! bounded 2 MiB chunked JSON relay helpers.
//!
//! Security & mobile invariants:
//! - Hard ceilings: `<= 512 MiB` file, `<= 512 KiB` text, `<= 4 MiB` inline Base64,
//!   and `2 MiB` raw chunks (~2.67 MiB Base64) for `> 4 MiB` files so every HTTP POST
//!   stays strictly under the central server's `8 MiB` `DefaultBodyLimit`.
//! - Streams files from/to disk one chunk at a time without buffering whole large files
//!   in memory (protecting iOS `< 50 MiB` Jetsam limits).
//! - Rejects path traversal (`..`, `/`, `\`), control/NUL chars, NTFS streams (`:`),
//!   and Windows reserved filenames (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
//! - Never marks incoming offers `"completed"` until bytes are verified (SHA-256 + exact
//!   length) and atomically promoted to a unique non-overwriting path inside `download_dir`
//!   (or verified UTF-8 text is recorded for text drops).

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::config::write_atomic_private;
use crate::error::{MobileError, Result};

/// Maximum Quick Drop file size (512 MiB).
pub const QUICK_DROP_MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum Quick Drop text payload size (512 KiB).
pub const QUICK_DROP_MAX_TEXT_BYTES: usize = 512 * 1024;
/// Maximum raw bytes sent inline inside a single `"offer"` JSON request (4 MiB).
pub const QUICK_DROP_INLINE_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Aggregate in-memory byte budget for ALL pending inline offers awaiting receiver consent
/// (4 MiB raw total) so iOS `MeshHarborTunnel` stays safely within its 50 MiB Jetsam cap (P1-13).
pub const MAX_PENDING_INLINE_BYTES: usize = 4 * 1024 * 1024;
/// Raw chunk size for `> 4 MiB` chunked JSON relay uploads (2 MiB raw -> ~2.67 MiB Base64).
pub const QUICK_DROP_CHUNK_BYTES: usize = 2 * 1024 * 1024;

const QUICK_DROP_CONFIG_FILENAME: &str = "quick_drop_config.json";
const MAX_TRACKED_TRANSFERS: usize = 128;
const MAX_FILENAME_BYTES: usize = 200;
const MAX_TRANSFER_ID_BYTES: usize = 64;
const MAX_COLLISION_ATTEMPTS: usize = 9_999;

static PART_NONCE: AtomicU64 = AtomicU64::new(1);

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDropRequest {
    pub transfer_id: String,
    pub sender_device_id: String,
    pub sender_device_name: String,
    #[serde(default)]
    pub sender_user_id: String,
    pub is_own_device: bool,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_preview: Option<String>,
    pub bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub status: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileQuickDropConfig {
    pub download_dir: String,
    #[serde(default = "default_true")]
    pub auto_accept_own_devices: bool,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub pending_requests: Vec<PendingDropRequest>,
}

const fn default_true() -> bool {
    true
}

const fn default_max_file_bytes() -> u64 {
    QUICK_DROP_MAX_FILE_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickDropTransferSnapshot {
    pub ok: bool,
    pub transfer_id: String,
    pub status: String,
    pub bytes_sent: u64,
    pub bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Lost-wakeup-free async cancellation token backed by `tokio::sync::watch`.
///
/// Retains an `Arc<watch::Receiver<bool>>` internally so `cancel()` ALWAYS transitions the
/// stored state to `true` even before any `.cancelled().await` watcher subscribes (P1-04).
#[derive(Clone)]
pub struct TransferCancelToken {
    tx: watch::Sender<bool>,
    _keep_rx: Arc<watch::Receiver<bool>>,
}

impl TransferCancelToken {
    pub fn new(initially_cancelled: bool) -> Self {
        let (tx, rx) = watch::channel(initially_cancelled);
        Self {
            tx,
            _keep_rx: Arc::new(rx),
        }
    }

    pub fn cancel(&self) {
        let _ = self.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub fn same_channel(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }

    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

/// Retained outgoing `> 4 MiB` chunked file transfer waiting for deferred receiver
/// acceptance (`awaiting_accept` -> `accepted`/`sending`) (P1-06).
#[derive(Debug, Clone)]
pub struct PendingOutgoingChunkedTransfer {
    pub transfer_id: String,
    pub file_path: PathBuf,
    pub target_device_id: String,
    pub kind: String,
    pub total_chunks: u32,
    pub bytes_total: u64,
    pub sha256: String,
    pub account_id: String,
    pub account_generation: u64,
    pub next_chunk_index: u32,
    pub bytes_sent: u64,
    /// Positive receiver/relay acceptance confirmation (`accepted`/`sending`) required
    /// before claiming and streaming chunks (P1-06).
    pub receiver_accepted: bool,
    pub streaming_active: bool,
    pub created_at_ms: u64,
}

/// Authoritative receiver status update to post back to `POST /api/account/quick-drop/relay`
/// once incoming payload materialization succeeds or fails (P1-07).
#[derive(Debug, Clone)]
pub struct RelayStatusReport {
    pub transfer_id: String,
    pub kind: String,
    pub status: String,
    pub bytes_sent: u64,
    pub bytes_total: u64,
    pub error: Option<String>,
}

/// Structured side effects produced by `MobileQuickDropStore::ingest_signal`.
#[derive(Debug, Clone, Default)]
pub struct IngestSignalOutcome {
    pub event: Option<Value>,
    pub relay_status: Option<RelayStatusReport>,
    pub resume_outgoing_transfer_id: Option<String>,
}

/// Outcome of accepting an incoming Quick Drop offer via `quickdrop.respond(accept=true)`.
#[derive(Debug, Clone)]
pub enum AcceptIncomingOutcome {
    Materialized(QuickDropTransferSnapshot),
    AwaitingChunks(QuickDropTransferSnapshot),
    Failed(QuickDropTransferSnapshot),
    AlreadyTerminal(QuickDropTransferSnapshot),
    NotTracked,
}

struct TrackedTransfer {
    target_device_id: String,
    kind: String,
    status: String,
    bytes_sent: u64,
    bytes_total: u64,
    error: Option<String>,
    cancel_token: TransferCancelToken,
    terminal_token: TransferCancelToken,
    updated_at_ms: u64,
}

struct IncomingFileStaging {
    canonical_dir: PathBuf,
    safe_filename: String,
    part_path: PathBuf,
    file: Option<File>,
    declared_size: u64,
    max_file_bytes: u64,
    total_chunks: u32,
    received_chunks: BTreeSet<u32>,
    written_bytes: u64,
    finalized: bool,
}

impl IncomingFileStaging {
    fn start(
        download_dir: &Path,
        raw_filename: &str,
        transfer_id: &str,
        declared_size: Option<u64>,
        max_file_bytes: u64,
        total_chunks: u32,
    ) -> Result<Self> {
        // P1-08: Preserve distinction between missing (`None`) vs explicitly declared zero.
        let declared_size = declared_size.ok_or_else(|| {
            MobileError::Protocol(
                "incoming quick drop file missing declared bytes_total".into(),
            )
        })?;
        if declared_size == 0 && total_chunks > 1 {
            return Err(MobileError::Protocol(
                "chunked incoming quick drop declared bytes_total must be > 0".into(),
            ));
        }
        let cap = max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
        if declared_size > cap {
            return Err(MobileError::InvalidArgument(format!(
                "incoming file size {declared_size} exceeds quick drop limit {cap}"
            )));
        }
        let safe_filename = sanitize_drop_filename(raw_filename)?;
        let canonical_dir = validate_download_dir_confinement(download_dir)?;
        let clean_tid: String = transfer_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(40)
            .collect();
        if clean_tid.is_empty() {
            return Err(MobileError::InvalidArgument("invalid transfer_id".into()));
        }
        let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
        let part_name = format!(".mhdrop-{clean_tid}-{nonce}.part");
        let part_path = canonical_dir.join(&part_name);

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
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
            declared_size,
            max_file_bytes: cap,
            total_chunks,
            received_chunks: BTreeSet::new(),
            written_bytes: 0,
            finalized: false,
        })
    }

    fn write_chunk_at(
        &mut self,
        chunk_index: u32,
        total_chunks_hint: Option<u32>,
        offset: u64,
        data: &[u8],
    ) -> Result<u64> {
        if let Some(hint) = total_chunks_hint {
            if hint == 0 {
                return Err(MobileError::Protocol("total_chunks must be >= 1".into()));
            }
            if self.total_chunks == 0 {
                self.total_chunks = hint;
            } else if self.total_chunks != hint {
                return Err(MobileError::Protocol(format!(
                    "chunk total_chunks mismatch (offer={}, chunk={hint})",
                    self.total_chunks
                )));
            }
        }
        if self.total_chunks == 0 || chunk_index >= self.total_chunks {
            return Err(MobileError::Protocol(format!(
                "chunk_index {chunk_index} out of range for total_chunks {}",
                self.total_chunks
            )));
        }
        if self.received_chunks.contains(&chunk_index) {
            return Err(MobileError::Protocol(format!(
                "duplicate chunk_index {chunk_index}"
            )));
        }
        let len = data.len() as u64;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| MobileError::Protocol("chunk offset overflow".into()))?;
        let next_written = self
            .written_bytes
            .checked_add(len)
            .ok_or_else(|| MobileError::Protocol("written bytes overflow".into()))?;
        if end > self.max_file_bytes || next_written > self.max_file_bytes {
            return Err(MobileError::InvalidArgument(format!(
                "incoming chunk exceeds quick drop limit {}",
                self.max_file_bytes
            )));
        }
        if end > self.declared_size || next_written > self.declared_size {
            return Err(MobileError::Protocol(format!(
                "incoming chunk exceeds declared size {} bytes",
                self.declared_size
            )));
        }
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| MobileError::Protocol("staging file already closed".into()))?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        self.received_chunks.insert(chunk_index);
        self.written_bytes = next_written;
        Ok(self.written_bytes)
    }

    fn is_complete(&self) -> bool {
        self.total_chunks > 0 && self.received_chunks.len() == self.total_chunks as usize
    }

    fn finalize(mut self, expected_sha256: Option<&str>) -> Result<(PathBuf, String, u64)> {
        let Some(expected) = expected_sha256.and_then(validate_sha256_hex) else {
            return Err(MobileError::Protocol(
                "missing or malformed expected sha256 digest (64 hex chars required)".into(),
            ));
        };

        let mut f = self
            .file
            .take()
            .ok_or_else(|| MobileError::Protocol("staging file already closed".into()))?;
        f.flush()?;
        f.sync_all()?;

        let disk_len = f.metadata()?.len();
        if self.written_bytes != self.declared_size || disk_len != self.declared_size {
            return Err(MobileError::Protocol(format!(
                "received file size mismatch (declared={}, written={}, disk={disk_len})",
                self.declared_size, self.written_bytes
            )));
        }

        f.seek(SeekFrom::Start(0))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut hashed_total: u64 = 0;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hashed_total = hashed_total.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        drop(f);

        if hashed_total != self.declared_size {
            return Err(MobileError::Protocol(format!(
                "hashed byte count {hashed_total} != declared size {}",
                self.declared_size
            )));
        }
        let actual_sha = hex::encode(hasher.finalize());
        if !actual_sha.eq_ignore_ascii_case(&expected) {
            return Err(MobileError::Protocol(format!(
                "sha256 digest mismatch (expected {expected}, actual {actual_sha})"
            )));
        }

        let target = promote_collision_safe(&self.canonical_dir, &self.safe_filename, &self.part_path)?;
        self.finalized = true;
        Ok((target, actual_sha, self.written_bytes))
    }
}

impl Drop for IncomingFileStaging {
    fn drop(&mut self) {
        if !self.finalized {
            self.file.take();
            let _ = fs::remove_file(&self.part_path);
        }
    }
}

struct IncomingDropRecord {
    request: PendingDropRequest,
    /// Exact declared byte length from the wire offer (`None` if omitted — fail-closed on inline).
    bytes_total_declared: Option<u64>,
    chunked: bool,
    total_chunks: u32,
    chunk_size: u64,
    accepted: bool,
    accept_in_progress: bool,
    /// Single raw decoded payload buffer for pending consent-gated inline offers, strictly
    /// capped in aggregate to `MAX_PENDING_INLINE_BYTES` (4 MiB) (P1-13).
    inline_payload: Option<Vec<u8>>,
    bytes_received: u64,
    saved_path: Option<String>,
    received_text: Option<String>,
    error: Option<String>,
    staging: Option<IncomingFileStaging>,
    updated_at_ms: u64,
}

impl IncomingDropRecord {
    fn is_materialized(&self) -> bool {
        self.request.status == "completed"
            && (self.saved_path.is_some() || self.received_text.is_some())
    }

    fn inline_len(&self) -> usize {
        self.inline_payload.as_ref().map_or(0, Vec::len)
    }

    fn to_snapshot(&self) -> QuickDropTransferSnapshot {
        QuickDropTransferSnapshot {
            ok: self.request.status != "failed",
            transfer_id: self.request.transfer_id.clone(),
            status: self.request.status.clone(),
            bytes_sent: self.bytes_received,
            bytes_total: self.request.bytes_total,
            saved_path: self.saved_path.clone(),
            text: self.received_text.clone(),
            error: self.error.clone(),
        }
    }
}

struct QuickDropStoreInner {
    config: MobileQuickDropConfig,
    incoming: HashMap<String, IncomingDropRecord>,
    pending_inline_bytes: usize,
    transfers: HashMap<String, TrackedTransfer>,
    pending_outgoing: HashMap<String, PendingOutgoingChunkedTransfer>,
}

impl QuickDropStoreInner {
    fn recompute_pending_inline_bytes(&mut self) {
        self.pending_inline_bytes = self.incoming.values().map(IncomingDropRecord::inline_len).sum();
    }

    /// Evict oldest consent-waiting inline offers until adding `needed` bytes stays within
    /// `MAX_PENDING_INLINE_BYTES` (P1-13).
    fn make_room_for_pending_inline(&mut self, needed: usize) {
        while self.pending_inline_bytes.saturating_add(needed) > MAX_PENDING_INLINE_BYTES {
            let oldest = self
                .incoming
                .iter()
                .filter(|(_, r)| r.inline_payload.is_some())
                .min_by_key(|(_, r)| r.updated_at_ms)
                .map(|(k, _)| k.clone());
            let Some(tid) = oldest else {
                break;
            };
            if let Some(rec) = self.incoming.get_mut(&tid) {
                if let Some(dropped) = rec.inline_payload.take() {
                    self.pending_inline_bytes =
                        self.pending_inline_bytes.saturating_sub(dropped.len());
                }
                if !is_terminal_status(&rec.request.status) {
                    rec.request.status = "failed".to_string();
                    rec.error = Some("evicted: pending inline memory budget exceeded".to_string());
                    rec.updated_at_ms = now_unix_ms();
                    if let Some(t) = self.transfers.get(&tid) {
                        t.terminal_token.cancel();
                    }
                }
            }
        }
    }
}

/// Thread-safe Quick Drop configuration, incoming offer/receive queue, and outgoing transfer state.
pub struct MobileQuickDropStore {
    config_path: PathBuf,
    inner: Mutex<QuickDropStoreInner>,
}

impl MobileQuickDropStore {
    pub fn open(storage_dir: &Path) -> Self {
        let config_path = storage_dir.join(QUICK_DROP_CONFIG_FILENAME);
        let default_dir = storage_dir
            .join("quick-drop")
            .to_string_lossy()
            .to_string();
        let mut config = fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MobileQuickDropConfig>(&raw).ok())
            .unwrap_or(MobileQuickDropConfig {
                download_dir: default_dir.clone(),
                auto_accept_own_devices: true,
                max_file_bytes: QUICK_DROP_MAX_FILE_BYTES,
                pending_requests: Vec::new(),
            });
        if config.download_dir.trim().is_empty() {
            config.download_dir = default_dir;
        }
        config.max_file_bytes = config.max_file_bytes.clamp(1, QUICK_DROP_MAX_FILE_BYTES);
        config.pending_requests.clear();

        Self {
            config_path,
            inner: Mutex::new(QuickDropStoreInner {
                config,
                incoming: HashMap::new(),
                pending_inline_bytes: 0,
                transfers: HashMap::new(),
                pending_outgoing: HashMap::new(),
            }),
        }
    }

    /// Total raw bytes currently buffered across consent-waiting inline incoming offers (P1-13).
    pub fn pending_inline_bytes(&self) -> usize {
        self.inner.lock().pending_inline_bytes
    }

    pub fn config_view(&self) -> MobileQuickDropConfig {
        let g = self.inner.lock();
        let mut cfg = g.config.clone();
        let mut pending: Vec<PendingDropRequest> = g
            .incoming
            .values()
            .filter(|r| r.request.status == "awaiting_accept")
            .map(|r| r.request.clone())
            .collect();
        pending.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        cfg.pending_requests = pending;
        cfg
    }

    pub fn update_config(
        &self,
        download_dir: Option<&str>,
        auto_accept_own_devices: Option<bool>,
        max_file_bytes: Option<u64>,
    ) -> Result<MobileQuickDropConfig> {
        let persisted = {
            let mut g = self.inner.lock();
            let mut next = g.config.clone();
            if let Some(dir) = download_dir {
                let trimmed = dir.trim();
                if trimmed.is_empty() || !Path::new(trimmed).is_absolute() {
                    return Err(MobileError::InvalidArgument(
                        "download_dir must be a non-empty absolute path".into(),
                    ));
                }
                if let Ok(meta) = fs::symlink_metadata(trimmed) {
                    if meta.file_type().is_symlink() {
                        return Err(MobileError::InvalidArgument(
                            "download_dir must not be a symlink".into(),
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(MobileError::InvalidArgument(
                            "download_dir must point to a directory".into(),
                        ));
                    }
                }
                next.download_dir = trimmed.to_string();
            }
            if let Some(auto) = auto_accept_own_devices {
                next.auto_accept_own_devices = auto;
            }
            if let Some(cap) = max_file_bytes {
                if cap == 0 || cap > QUICK_DROP_MAX_FILE_BYTES {
                    return Err(MobileError::InvalidArgument(format!(
                        "max_file_bytes must be between 1 and {QUICK_DROP_MAX_FILE_BYTES}"
                    )));
                }
                next.max_file_bytes = cap;
            }
            next.pending_requests.clear();
            let encoded = serde_json::to_vec_pretty(&next)?;
            write_atomic_private(&self.config_path, &encoded)?;
            g.config = next;
            let mut view = g.config.clone();
            let mut pending: Vec<PendingDropRequest> = g
                .incoming
                .values()
                .filter(|r| r.request.status == "awaiting_accept")
                .map(|r| r.request.clone())
                .collect();
            pending.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
            view.pending_requests = pending;
            view
        };
        Ok(persisted)
    }

    pub fn max_file_bytes(&self) -> u64 {
        self.inner
            .lock()
            .config
            .max_file_bytes
            .min(QUICK_DROP_MAX_FILE_BYTES)
    }

    /// Register or refresh a tracked outgoing transfer and return its shared cancellation token.
    ///
    /// Terminal `"cancelled"` status is sticky: registering/refreshing a cancelled transfer
    /// NEVER resets it back to `"queued"`, `"sending"`, or `"completed"`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_transfer(
        &self,
        transfer_id: &str,
        target_device_id: &str,
        kind: &str,
        status: &str,
        bytes_sent: u64,
        bytes_total: u64,
        error: Option<String>,
    ) -> TransferCancelToken {
        self.register_transfer_tokens(
            transfer_id,
            target_device_id,
            kind,
            status,
            bytes_sent,
            bytes_total,
            error,
        )
        .0
    }

    /// Atomically register or refresh a tracked outgoing transfer and return BOTH its
    /// `(cancel_token, terminal_token)` under the same mutex acquisition so capacity eviction
    /// cannot occur between registration and watcher token acquisition (P1-07).
    #[allow(clippy::too_many_arguments)]
    pub fn register_transfer_tokens(
        &self,
        transfer_id: &str,
        target_device_id: &str,
        kind: &str,
        status: &str,
        bytes_sent: u64,
        bytes_total: u64,
        error: Option<String>,
    ) -> (TransferCancelToken, TransferCancelToken) {
        let mut g = self.inner.lock();
        let now_ms = now_unix_ms();
        let inc_terminal = g
            .incoming
            .get(transfer_id)
            .is_some_and(|inc| is_terminal_status(&inc.request.status));
        if let Some(existing) = g.transfers.get_mut(transfer_id) {
            // P1-07: Already-terminal transfer records (including cancellation tombstones)
            // are strictly immutable verbatim — check BEFORE mutating any metadata fields!
            if is_terminal_status(&existing.status) {
                if existing.status == "cancelled" {
                    existing.cancel_token.cancel();
                }
                existing.terminal_token.cancel();
                return (
                    existing.cancel_token.clone(),
                    existing.terminal_token.clone(),
                );
            }
            if !target_device_id.is_empty() && existing.target_device_id.is_empty() {
                existing.target_device_id = target_device_id.to_string();
            }
            if !kind.is_empty() && existing.kind.is_empty() {
                existing.kind = kind.to_string();
            }
            if existing.cancel_token.is_cancelled() {
                existing.status = "cancelled".to_string();
                existing.terminal_token.cancel();
                existing.updated_at_ms = now_ms;
                return (
                    existing.cancel_token.clone(),
                    existing.terminal_token.clone(),
                );
            }
            existing.status = status.to_string();
            if status == "cancelled" {
                existing.cancel_token.cancel();
            }
            if is_terminal_status(status) || inc_terminal {
                existing.terminal_token.cancel();
            }
            existing.bytes_sent = existing.bytes_sent.max(bytes_sent);
            if bytes_total > 0 {
                existing.bytes_total = bytes_total;
            }
            if error.is_some() {
                existing.error = error;
            }
            existing.updated_at_ms = now_ms;
            return (
                existing.cancel_token.clone(),
                existing.terminal_token.clone(),
            );
        }
        evict_oldest_transfer(&mut g.transfers, &[transfer_id]);
        let token = TransferCancelToken::new(status == "cancelled");
        let terminal_token =
            TransferCancelToken::new(is_terminal_status(status) || inc_terminal);
        g.transfers.insert(
            transfer_id.to_string(),
            TrackedTransfer {
                target_device_id: target_device_id.to_string(),
                kind: kind.to_string(),
                status: status.to_string(),
                bytes_sent,
                bytes_total,
                error,
                cancel_token: token.clone(),
                terminal_token: terminal_token.clone(),
                updated_at_ms: now_ms,
            },
        );
        (token, terminal_token)
    }

    /// Bind a server-assigned alias transfer ID to share the exact same cancellation token.
    pub fn bind_transfer_alias(
        &self,
        original_tid: &str,
        effective_tid: &str,
        target_device_id: &str,
        kind: &str,
        status: &str,
        bytes_sent: u64,
        bytes_total: u64,
    ) -> TransferCancelToken {
        if original_tid == effective_tid {
            return self.register_transfer(
                effective_tid,
                target_device_id,
                kind,
                status,
                bytes_sent,
                bytes_total,
                None,
            );
        }
        let mut g = self.inner.lock();
        let now_ms = now_unix_ms();
        let orig_token = g.transfers.get(original_tid).map(|t| t.cancel_token.clone());
        let orig_terminal_token = g
            .transfers
            .get(original_tid)
            .map(|t| t.terminal_token.clone());
        let orig_terminal = g
            .transfers
            .get(original_tid)
            .filter(|t| is_terminal_status(&t.status))
            .map(|t| (t.status.clone(), t.bytes_sent, t.bytes_total, t.error.clone()));
        let inc_terminal = g
            .incoming
            .get(effective_tid)
            .is_some_and(|inc| is_terminal_status(&inc.request.status));

        // P1-07: Never mutate or overwrite an already-terminal record at `effective_tid`
        // (including unexpected-EOF `failed`, `completed`, `rejected`, or `cancelled` tombstones).
        if let Some(existing) = g.transfers.get_mut(effective_tid) {
            if is_terminal_status(&existing.status) {
                if existing.status == "cancelled" {
                    existing.cancel_token.cancel();
                }
                existing.terminal_token.cancel();
                if let Some(ott) = orig_terminal_token.as_ref() {
                    ott.cancel();
                }
                return existing.cancel_token.clone();
            }
            if !target_device_id.is_empty() && existing.target_device_id.is_empty() {
                existing.target_device_id = target_device_id.to_string();
            }
            if !kind.is_empty() && existing.kind.is_empty() {
                existing.kind = kind.to_string();
            }
            let orig_cancelled = orig_token
                .as_ref()
                .is_some_and(TransferCancelToken::is_cancelled);
            if existing.cancel_token.is_cancelled() || orig_cancelled {
                existing.cancel_token.cancel();
                existing.terminal_token.cancel();
                if let Some(ot) = orig_token.as_ref() {
                    ot.cancel();
                }
                if let Some(ott) = orig_terminal_token.as_ref() {
                    ott.cancel();
                }
                existing.status = "cancelled".to_string();
            } else if let Some((term_status, term_sent, term_total, term_err)) = orig_terminal {
                existing.status = term_status;
                if existing.status == "cancelled" {
                    existing.cancel_token.cancel();
                }
                existing.terminal_token.cancel();
                if let Some(ott) = orig_terminal_token.as_ref() {
                    ott.cancel();
                }
                existing.bytes_sent = existing.bytes_sent.max(term_sent);
                if term_total > 0 {
                    existing.bytes_total = term_total;
                }
                if existing.error.is_none() {
                    existing.error = term_err;
                }
            } else {
                existing.status = status.to_string();
                if status == "cancelled" {
                    existing.cancel_token.cancel();
                    if let Some(ot) = orig_token.as_ref() {
                        ot.cancel();
                    }
                }
                if is_terminal_status(status) || inc_terminal {
                    existing.terminal_token.cancel();
                    if let Some(ott) = orig_terminal_token.as_ref() {
                        ott.cancel();
                    }
                }
                existing.bytes_sent = existing.bytes_sent.max(bytes_sent);
                if bytes_total > 0 {
                    existing.bytes_total = bytes_total;
                }
            }
            existing.updated_at_ms = now_ms;
            return existing.cancel_token.clone();
        }

        let token = orig_token.unwrap_or_else(|| TransferCancelToken::new(status == "cancelled"));
        let (eff_status, eff_sent, eff_total, eff_err) =
            if let Some((term_status, term_sent, term_total, term_err)) = orig_terminal {
                if term_status == "cancelled" {
                    token.cancel();
                }
                (
                    term_status,
                    term_sent,
                    if term_total > 0 {
                        term_total
                    } else {
                        bytes_total
                    },
                    term_err,
                )
            } else if token.is_cancelled() {
                ("cancelled".to_string(), bytes_sent, bytes_total, None)
            } else {
                if status == "cancelled" {
                    token.cancel();
                }
                (status.to_string(), bytes_sent, bytes_total, None)
            };
        let eff_is_term = is_terminal_status(&eff_status) || inc_terminal;
        let terminal_token =
            orig_terminal_token.unwrap_or_else(|| TransferCancelToken::new(eff_is_term));
        if eff_is_term {
            terminal_token.cancel();
        }
        evict_oldest_transfer(&mut g.transfers, &[original_tid, effective_tid]);
        g.transfers.insert(
            effective_tid.to_string(),
            TrackedTransfer {
                target_device_id: target_device_id.to_string(),
                kind: kind.to_string(),
                status: eff_status,
                bytes_sent: eff_sent,
                bytes_total: eff_total,
                error: eff_err,
                cancel_token: token.clone(),
                terminal_token,
                updated_at_ms: now_ms,
            },
        );
        token
    }

    /// Update transfer progress/status, strictly preventing late completions or status
    /// refreshes from overwriting terminal `"cancelled"` state, preventing unknown status
    /// strings from normalizing to `"sending"` (P1-06), and NEVER marking an unmaterialized
    /// incoming transfer `"completed"` (P1-09). Returns the effective status.
    pub fn update_transfer(
        &self,
        transfer_id: &str,
        status: &str,
        bytes_sent: u64,
        bytes_total: u64,
        error: Option<String>,
    ) -> String {
        let mut g = self.inner.lock();
        let Some(norm_status) = parse_known_status(status) else {
            if let Some(inc) = g.incoming.get(transfer_id) {
                return inc.request.status.clone();
            }
            if let Some(entry) = g.transfers.get(transfer_id) {
                return entry.status.clone();
            }
            return "unknown".to_string();
        };

        if let Some(entry) = g.transfers.get_mut(transfer_id) {
            // P1-07: ALL terminal states (`completed`, `failed`, `rejected`, `cancelled`)
            // are strictly immutable once reached so late status polls or WS events can
            // never overwrite an established terminal failure/completion/cancellation.
            if entry.cancel_token.is_cancelled() && !is_terminal_status(&entry.status) {
                entry.status = "cancelled".to_string();
                entry.terminal_token.cancel();
                entry.updated_at_ms = now_unix_ms();
                g.pending_outgoing.remove(transfer_id);
                return "cancelled".to_string();
            }
            if is_terminal_status(&entry.status) {
                if entry.status == "cancelled" {
                    entry.cancel_token.cancel();
                }
                entry.terminal_token.cancel();
                let status = entry.status.clone();
                g.pending_outgoing.remove(transfer_id);
                return status;
            }
            entry.status = norm_status.to_string();
            if norm_status == "cancelled" {
                entry.cancel_token.cancel();
            }
            if is_terminal_status(norm_status) {
                entry.terminal_token.cancel();
            }
            entry.bytes_sent = entry.bytes_sent.max(bytes_sent);
            if bytes_total > 0 {
                entry.bytes_total = bytes_total;
            }
            if error.is_some() {
                entry.error = error;
            }
            entry.updated_at_ms = now_unix_ms();
            let eff = entry.status.clone();
            if eff == "sending"
                && let Some(pending) = g.pending_outgoing.get_mut(transfer_id)
            {
                pending.receiver_accepted = true;
            }
            if is_terminal_status(&eff) {
                g.pending_outgoing.remove(transfer_id);
            }
            return eff;
        }

        // P1-09: Incoming transfers may NEVER transition to `"completed"` via external
        // status updates unless local materialization already succeeded.
        let inner = &mut *g;
        if let Some(inc) = inner.incoming.get_mut(transfer_id) {
            if is_terminal_status(&inc.request.status) {
                return inc.request.status.clone();
            }
            match norm_status {
                "completed" => {
                    if inc.is_materialized() {
                        return "completed".to_string();
                    }
                    return inc.request.status.clone();
                }
                "cancelled" | "rejected" | "failed" => {
                    inc.request.status = norm_status.to_string();
                    inc.staging.take();
                    if let Some(dropped) = inc.inline_payload.take() {
                        inner.pending_inline_bytes =
                            inner.pending_inline_bytes.saturating_sub(dropped.len());
                    }
                    if error.is_some() {
                        inc.error = error;
                    }
                    inc.updated_at_ms = now_unix_ms();
                    return inc.request.status.clone();
                }
                _ => return inc.request.status.clone(),
            }
        }

        // P1-09: Untracked transfers have neither an outgoing tracker entry nor a local
        // incoming materialization record, so NEVER pass through relay `"completed"` blindly!
        if norm_status == "completed" {
            return "sending".to_string();
        }
        norm_status.to_string()
    }

    pub fn is_transfer_cancelled(&self, transfer_id: &str) -> bool {
        let g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id)
            && (t.status == "cancelled" || t.cancel_token.is_cancelled())
        {
            return true;
        }
        g.incoming
            .get(transfer_id)
            .is_some_and(|r| r.request.status == "cancelled")
    }

    pub fn get_transfer(&self, transfer_id: &str) -> Option<QuickDropTransferSnapshot> {
        let g = self.inner.lock();
        if let Some(inc) = g.incoming.get(transfer_id) {
            return Some(inc.to_snapshot());
        }
        g.transfers
            .get(transfer_id)
            .map(|t| QuickDropTransferSnapshot {
                ok: t.status != "failed",
                transfer_id: transfer_id.to_string(),
                status: t.status.clone(),
                bytes_sent: t.bytes_sent,
                bytes_total: t.bytes_total,
                saved_path: None,
                text: None,
                error: t.error.clone(),
            })
    }

    /// Return a terminal snapshot (`completed`, `failed`, `rejected`, `cancelled`) if EITHER
    /// the outgoing transfer tracker OR the incoming receive tracker has already reached a
    /// terminal state for `transfer_id` — checking outgoing (`g.transfers`) FIRST so a
    /// non-terminal incoming record sharing the same ID can NEVER mask a terminal outgoing
    /// record (P1-07).
    pub fn get_terminal_transfer_any(
        &self,
        transfer_id: &str,
    ) -> Option<QuickDropTransferSnapshot> {
        let g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id) {
            if is_terminal_status(&t.status) {
                return Some(QuickDropTransferSnapshot {
                    ok: t.status != "failed",
                    transfer_id: transfer_id.to_string(),
                    status: t.status.clone(),
                    bytes_sent: t.bytes_sent,
                    bytes_total: t.bytes_total,
                    saved_path: None,
                    text: None,
                    error: t.error.clone(),
                });
            }
            if t.cancel_token.is_cancelled() {
                return Some(QuickDropTransferSnapshot {
                    ok: true,
                    transfer_id: transfer_id.to_string(),
                    status: "cancelled".to_string(),
                    bytes_sent: t.bytes_sent,
                    bytes_total: t.bytes_total,
                    saved_path: None,
                    text: None,
                    error: t.error.clone(),
                });
            }
        }
        if let Some(inc) = g.incoming.get(transfer_id)
            && is_terminal_status(&inc.request.status)
        {
            return Some(inc.to_snapshot());
        }
        None
    }

    /// Return a lost-wakeup-free async watch token that fires whenever `transfer_id` reaches
    /// ANY terminal state (`completed`, `failed`, `rejected`, `cancelled`) across outgoing or
    /// incoming tracking, allowing `tokio::select!` to race relay submission against every
    /// concurrent terminal transition without a TOCTOU window (P1-07).
    ///
    /// If `transfer_id` is absent from `g.transfers` (e.g. already evicted under capacity
    /// pressure before watcher acquisition), fails closed by returning an immediately signalled
    /// token so no watcher can ever remain orphaned.
    pub fn terminal_token(&self, transfer_id: &str) -> TransferCancelToken {
        let g = self.inner.lock();
        let inc_terminal = g
            .incoming
            .get(transfer_id)
            .is_some_and(|inc| is_terminal_status(&inc.request.status));
        if let Some(t) = g.transfers.get(transfer_id) {
            if inc_terminal || is_terminal_status(&t.status) || t.cancel_token.is_cancelled() {
                t.terminal_token.cancel();
            }
            return t.terminal_token.clone();
        }
        TransferCancelToken::new(true)
    }

    pub fn resolve_transfer_target_and_kind(
        &self,
        transfer_id: &str,
    ) -> (Option<String>, Option<String>) {
        let g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id) {
            return (
                (!t.target_device_id.is_empty()).then(|| t.target_device_id.clone()),
                (!t.kind.is_empty()).then(|| t.kind.clone()),
            );
        }
        if let Some(p) = g.incoming.get(transfer_id) {
            return (None, Some(p.request.kind.clone()));
        }
        (None, None)
    }

    /// Immediately cancel an outgoing or incoming transfer, waking any in-flight chunk
    /// upload loop and deleting any unfinalized `.part` staging file.
    /// Already-terminal transfers (`completed`, `failed`, `rejected`, `cancelled`) are
    /// strictly immutable and remain untouched (P1-07).
    pub fn mark_cancelled(&self, transfer_id: &str) {
        let mut g = self.inner.lock();
        let now_ms = now_unix_ms();
        g.pending_outgoing.remove(transfer_id);
        let mut had_incoming = false;
        let inner = &mut *g;
        if let Some(inc) = inner.incoming.get_mut(transfer_id) {
            had_incoming = true;
            if !is_terminal_status(&inc.request.status) {
                inc.request.status = "cancelled".to_string();
                inc.staging.take();
                if let Some(dropped) = inc.inline_payload.take() {
                    inner.pending_inline_bytes =
                        inner.pending_inline_bytes.saturating_sub(dropped.len());
                }
                inc.updated_at_ms = now_ms;
            }
        }
        if let Some(t) = inner.transfers.get_mut(transfer_id) {
            if !is_terminal_status(&t.status) {
                t.cancel_token.cancel();
                t.terminal_token.cancel();
                t.status = "cancelled".to_string();
                t.updated_at_ms = now_ms;
            } else {
                t.terminal_token.cancel();
            }
        } else if !had_incoming {
            // Insert a cancelled tombstone so a racing `quickdrop.send(transfer_id)`
            // observes cancellation immediately and never overwrites it (P1-05).
            evict_oldest_transfer(&mut inner.transfers, &[transfer_id]);
            inner.transfers.insert(
                transfer_id.to_string(),
                TrackedTransfer {
                    target_device_id: String::new(),
                    kind: String::new(),
                    status: "cancelled".to_string(),
                    bytes_sent: 0,
                    bytes_total: 0,
                    error: None,
                    cancel_token: TransferCancelToken::new(true),
                    terminal_token: TransferCancelToken::new(true),
                    updated_at_ms: now_ms,
                },
            );
        }
    }

    /// Retain a deferred `> 4 MiB` outgoing chunked file transfer awaiting receiver accept (P1-06).
    pub fn register_pending_outgoing(&self, entry: PendingOutgoingChunkedTransfer) {
        let mut g = self.inner.lock();
        if let Some(t) = g.transfers.get(&entry.transfer_id)
            && (is_terminal_status(&t.status) || t.cancel_token.is_cancelled())
        {
            return;
        }
        while g.pending_outgoing.len() >= MAX_TRACKED_TRANSFERS {
            if let Some(oldest) = g
                .pending_outgoing
                .iter()
                .min_by_key(|(_, v)| v.created_at_ms)
                .map(|(k, _)| k.clone())
            {
                g.pending_outgoing.remove(&oldest);
            } else {
                break;
            }
        }
        g.pending_outgoing.insert(entry.transfer_id.clone(), entry);
    }

    /// Record explicit positive receiver/relay acceptance (`accepted`/`sending`) on a pending
    /// outgoing chunked transfer so `claim_pending_outgoing` can proceed (P1-06).
    pub fn mark_pending_outgoing_accepted(&self, transfer_id: &str) -> bool {
        let mut g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id)
            && (is_terminal_status(&t.status) || t.cancel_token.is_cancelled())
        {
            g.pending_outgoing.remove(transfer_id);
            return false;
        }
        if let Some(pending) = g.pending_outgoing.get_mut(transfer_id) {
            pending.receiver_accepted = true;
            return true;
        }
        false
    }

    /// Atomically claim an ACCEPTED, unclaimed pending outgoing chunked transfer so concurrent
    /// WS events, status polls, and `quickdrop.resume_chunks` calls never double-stream or
    /// stream before explicit receiver acceptance (P1-06).
    pub fn claim_pending_outgoing(
        &self,
        transfer_id: &str,
    ) -> Option<(PendingOutgoingChunkedTransfer, TransferCancelToken)> {
        let mut g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id)
            && (is_terminal_status(&t.status) || t.cancel_token.is_cancelled())
        {
            g.pending_outgoing.remove(transfer_id);
            return None;
        }
        let pending = g.pending_outgoing.get_mut(transfer_id)?;
        if !pending.receiver_accepted || pending.streaming_active {
            return None;
        }
        pending.streaming_active = true;
        let cloned = pending.clone();
        let token = g
            .transfers
            .get(transfer_id)
            .map(|t| t.cancel_token.clone())
            .unwrap_or_else(|| TransferCancelToken::new(false));
        Some((cloned, token))
    }

    /// True if a non-terminal, unclaimed pending outgoing transfer exists (even if still
    /// awaiting acceptance — used by the background acceptance watcher).
    pub fn has_unclaimed_pending_outgoing(&self, transfer_id: &str) -> bool {
        let g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id)
            && (is_terminal_status(&t.status) || t.cancel_token.is_cancelled())
        {
            return false;
        }
        g.pending_outgoing
            .get(transfer_id)
            .is_some_and(|p| !p.streaming_active)
    }

    /// True if a pending outgoing transfer exists, is explicitly accepted, and is unclaimed (P1-06).
    pub fn has_accepted_unclaimed_pending_outgoing(&self, transfer_id: &str) -> bool {
        let g = self.inner.lock();
        if let Some(t) = g.transfers.get(transfer_id)
            && (is_terminal_status(&t.status) || t.cancel_token.is_cancelled())
        {
            return false;
        }
        g.pending_outgoing
            .get(transfer_id)
            .is_some_and(|p| p.receiver_accepted && !p.streaming_active)
    }

    /// Release an active streaming claim (e.g. via RAII drop guard on I/O read error) so
    /// ownership is never permanently wedged; removes the entry if now terminal (P1-07).
    pub fn release_pending_outgoing_claim(&self, transfer_id: &str) {
        let mut g = self.inner.lock();
        let is_term = g
            .transfers
            .get(transfer_id)
            .is_some_and(|t| is_terminal_status(&t.status) || t.cancel_token.is_cancelled());
        if is_term {
            g.pending_outgoing.remove(transfer_id);
        } else if let Some(pending) = g.pending_outgoing.get_mut(transfer_id) {
            pending.streaming_active = false;
        }
    }

    pub fn advance_pending_outgoing(
        &self,
        transfer_id: &str,
        next_chunk_index: u32,
        bytes_sent: u64,
    ) {
        let mut g = self.inner.lock();
        if let Some(p) = g.pending_outgoing.get_mut(transfer_id) {
            p.next_chunk_index = p.next_chunk_index.max(next_chunk_index);
            p.bytes_sent = p.bytes_sent.max(bytes_sent);
        }
    }

    pub fn finish_pending_outgoing(&self, transfer_id: &str) {
        self.inner.lock().pending_outgoing.remove(transfer_id);
    }

    /// Reject a pending incoming Quick Drop offer, dropping any buffered inline payload
    /// or `.part` staging file immediately.
    pub fn reject_incoming(&self, transfer_id: &str) {
        let mut g = self.inner.lock();
        let inner = &mut *g;
        if let Some(inc) = inner.incoming.get_mut(transfer_id) {
            if is_terminal_status(&inc.request.status) {
                return;
            }
            inc.request.status = "rejected".to_string();
            inc.staging.take();
            if let Some(dropped) = inc.inline_payload.take() {
                inner.pending_inline_bytes =
                    inner.pending_inline_bytes.saturating_sub(dropped.len());
            }
            inc.updated_at_ms = now_unix_ms();
            if let Some(t) = inner.transfers.get(transfer_id) {
                t.terminal_token.cancel();
            }
        }
    }

    /// Accept a pending incoming Quick Drop offer (`quickdrop.respond(accept=true)`).
    ///
    /// Strictly idempotent and terminal-monotonic (P1-11):
    /// - Terminal records return `AlreadyTerminal` unchanged.
    /// - Repeated accept on an already-accepted/receiving chunked transfer reuses existing
    ///   staging instead of wiping received chunks!
    /// - Inline offers verify exact declared length + SHA-256 and publish atomically before
    ///   transitioning to `"completed"` (P1-08, P1-09, P1-10).
    pub fn accept_incoming(&self, transfer_id: &str) -> AcceptIncomingOutcome {
        enum Plan {
            AlreadyTerminal(QuickDropTransferSnapshot),
            AlreadyAwaiting(QuickDropTransferSnapshot),
            Inline {
                download_dir: PathBuf,
                max_file_bytes: u64,
                kind: String,
                file_name: Option<String>,
                bytes_total_declared: Option<u64>,
                expected_sha256: Option<String>,
                inline_payload: Vec<u8>,
            },
            Chunked {
                download_dir: PathBuf,
                max_file_bytes: u64,
                file_name: Option<String>,
                bytes_total_declared: Option<u64>,
                expected_sha256: Option<String>,
                total_chunks: u32,
                chunked: bool,
            },
        }

        let plan = {
            let mut g = self.inner.lock();
            let download_dir = PathBuf::from(g.config.download_dir.clone());
            let max_file_bytes = g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
            let Some(inc) = g.incoming.get_mut(transfer_id) else {
                return AcceptIncomingOutcome::NotTracked;
            };
            if is_terminal_status(&inc.request.status) {
                Plan::AlreadyTerminal(inc.to_snapshot())
            } else if inc.accept_in_progress
                || (inc.accepted
                    && (inc.staging.is_some()
                        || inc.request.status == "sending"
                        || inc.inline_payload.is_none()))
            {
                Plan::AlreadyAwaiting(inc.to_snapshot())
            } else {
                inc.accepted = true;
                inc.accept_in_progress = true;
                inc.updated_at_ms = now_unix_ms();
                if let Some(payload) = inc.inline_payload.take()
                    && !inc.chunked
                    && inc.total_chunks <= 1
                {
                    let taken_len = payload.len();
                    let kind = inc.request.kind.clone();
                    let file_name = inc.request.file_name.clone();
                    let bytes_total_declared = inc.bytes_total_declared;
                    let expected_sha256 = inc.request.sha256.clone();
                    g.pending_inline_bytes = g.pending_inline_bytes.saturating_sub(taken_len);
                    Plan::Inline {
                        download_dir,
                        max_file_bytes,
                        kind,
                        file_name,
                        bytes_total_declared,
                        expected_sha256,
                        inline_payload: payload,
                    }
                } else {
                    if let Some(dropped) = inc.inline_payload.take() {
                        g.pending_inline_bytes =
                            g.pending_inline_bytes.saturating_sub(dropped.len());
                    }
                    let inc = g.incoming.get(transfer_id).expect("checked above");
                    Plan::Chunked {
                        download_dir,
                        max_file_bytes,
                        file_name: inc.request.file_name.clone(),
                        bytes_total_declared: inc.bytes_total_declared,
                        expected_sha256: inc.request.sha256.clone(),
                        total_chunks: inc.total_chunks,
                        chunked: inc.chunked,
                    }
                }
            }
        };

        match plan {
            Plan::AlreadyTerminal(snap) => AcceptIncomingOutcome::AlreadyTerminal(snap),
            Plan::AlreadyAwaiting(snap) => AcceptIncomingOutcome::AwaitingChunks(snap),
            Plan::Inline {
                download_dir,
                max_file_bytes,
                kind,
                file_name,
                bytes_total_declared,
                expected_sha256,
                inline_payload,
            } => {
                let mat = materialize_inline_raw(
                    &download_dir,
                    max_file_bytes,
                    transfer_id,
                    &kind,
                    file_name.as_deref(),
                    bytes_total_declared,
                    expected_sha256.as_deref(),
                    &inline_payload,
                );
                let mut g = self.inner.lock();
                let inner = &mut *g;
                let Some(inc) = inner.incoming.get_mut(transfer_id) else {
                    if let Ok((_, Some(path), _)) = &mat {
                        let _ = fs::remove_file(path);
                    }
                    return AcceptIncomingOutcome::NotTracked;
                };
                inc.accept_in_progress = false;
                if is_terminal_status(&inc.request.status) {
                    if let Ok((_, Some(path), _)) = &mat {
                        let _ = fs::remove_file(path);
                    }
                    return AcceptIncomingOutcome::AlreadyTerminal(inc.to_snapshot());
                }
                match mat {
                    Ok((written, saved_path, text)) => {
                        inc.request.status = "completed".to_string();
                        inc.bytes_received = written;
                        inc.saved_path = saved_path;
                        inc.received_text = text;
                        inc.error = None;
                        inc.updated_at_ms = now_unix_ms();
                        if let Some(t) = inner.transfers.get(transfer_id) {
                            t.terminal_token.cancel();
                        }
                        AcceptIncomingOutcome::Materialized(inc.to_snapshot())
                    }
                    Err(err) => {
                        inc.request.status = "failed".to_string();
                        inc.error = Some(err.to_string());
                        inc.updated_at_ms = now_unix_ms();
                        if let Some(t) = inner.transfers.get(transfer_id) {
                            t.terminal_token.cancel();
                        }
                        AcceptIncomingOutcome::Failed(inc.to_snapshot())
                    }
                }
            }
            Plan::Chunked {
                download_dir,
                max_file_bytes,
                file_name,
                bytes_total_declared,
                expected_sha256,
                total_chunks,
                chunked,
            } => {
                let staging_res = if chunked || total_chunks > 1 {
                    prepare_chunked_staging(
                        &download_dir,
                        max_file_bytes,
                        transfer_id,
                        file_name.as_deref(),
                        bytes_total_declared,
                        expected_sha256.as_deref(),
                        total_chunks,
                    )
                    .map(Some)
                } else {
                    Ok(None)
                };
                let mut g = self.inner.lock();
                let inner = &mut *g;
                let Some(inc) = inner.incoming.get_mut(transfer_id) else {
                    return AcceptIncomingOutcome::NotTracked;
                };
                inc.accept_in_progress = false;
                if is_terminal_status(&inc.request.status) {
                    return AcceptIncomingOutcome::AlreadyTerminal(inc.to_snapshot());
                }
                match staging_res {
                    Ok(staging) => {
                        if inc.staging.is_none()
                            && let Some(st) = staging
                        {
                            inc.staging = Some(st);
                        }
                        inc.request.status = "sending".to_string();
                        inc.error = None;
                        inc.updated_at_ms = now_unix_ms();
                        AcceptIncomingOutcome::AwaitingChunks(inc.to_snapshot())
                    }
                    Err(err) => {
                        inc.request.status = "failed".to_string();
                        inc.error = Some(err.to_string());
                        inc.updated_at_ms = now_unix_ms();
                        if let Some(t) = inner.transfers.get(transfer_id) {
                            t.terminal_token.cancel();
                        }
                        AcceptIncomingOutcome::Failed(inc.to_snapshot())
                    }
                }
            }
        }
    }

    /// Backwards-compatible wrapper used by unit tests; prefer `accept_incoming`/`reject_incoming`.
    pub fn mark_responded(&self, transfer_id: &str, accept: bool) {
        if accept {
            let _ = self.accept_incoming(transfer_id);
        } else {
            self.reject_incoming(transfer_id);
        }
    }

    /// Ingest an incoming `rc:account.quick_drop` WS signal into the incoming receive state
    /// machine and/or outgoing transfer tracker.
    ///
    /// Never marks a bare offer `"completed"` without verified payload delivery (P1-07),
    /// and signals deferred chunked outgoing resume when `"accept"` / `"sending"` arrives (P1-06).
    pub fn ingest_signal(&self, payload: &Value) -> IngestSignalOutcome {
        let Some(tid) = payload
            .get("transfer_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return IngestSignalOutcome::default();
        };
        let action = payload
            .get("action")
            .or_else(|| payload.get("signal_type"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "offer".to_string());

        match action.as_str() {
            "offer" => self.ingest_offer_signal(tid, payload),
            "chunk" => self.ingest_chunk_signal(tid, payload),
            "cancel" => {
                self.mark_cancelled(tid);
                let snap = self.get_transfer(tid);
                let eff_status = snap
                    .as_ref()
                    .map(|s| s.status.as_str())
                    .unwrap_or("cancelled");
                let ev = Self::build_status_event(
                    tid,
                    eff_status,
                    snap.as_ref().map(|s| s.bytes_sent).unwrap_or(0),
                    snap.as_ref()
                        .map(|s| s.bytes_total)
                        .or_else(|| payload.get("bytes_total").and_then(Value::as_u64))
                        .unwrap_or(0),
                    snap.as_ref().and_then(|s| s.saved_path.clone()),
                    snap.as_ref().and_then(|s| s.text.clone()),
                    snap.as_ref()
                        .and_then(|s| s.error.clone())
                        .or_else(|| {
                            payload
                                .get("error")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        }),
                );
                IngestSignalOutcome {
                    event: Some(ev),
                    relay_status: None,
                    resume_outgoing_transfer_id: None,
                }
            }
            "reject" => {
                let err = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                self.reject_incoming(tid);
                let eff_status = self.update_transfer(
                    tid,
                    "rejected",
                    0,
                    payload.get("bytes_total").and_then(Value::as_u64).unwrap_or(0),
                    err.clone(),
                );
                let snap = self.get_transfer(tid);
                let ev = Self::build_status_event(
                    tid,
                    &eff_status,
                    snap.as_ref().map(|s| s.bytes_sent).unwrap_or(0),
                    snap.as_ref().map(|s| s.bytes_total).unwrap_or(0),
                    None,
                    None,
                    err,
                );
                IngestSignalOutcome {
                    event: Some(ev),
                    relay_status: None,
                    resume_outgoing_transfer_id: None,
                }
            }
            "accept" => {
                let eff_status_opt: Option<String> = {
                    let mut g = self.inner.lock();
                    let inner = &mut *g;
                    let incoming_terminal = inner
                        .incoming
                        .get(tid)
                        .is_some_and(|inc| is_terminal_status(&inc.request.status));
                    if incoming_terminal {
                        // P1-07: Any terminal incoming record MUST NOT transition any tracked
                        // record or emit `"sending"` on a late WS `accept`; preserve stored
                        // terminal status verbatim.
                        None
                    } else {
                        if let Some(inc) = inner.incoming.get_mut(tid) {
                            inc.accepted = true;
                            inc.request.status = "sending".to_string();
                            inc.updated_at_ms = now_unix_ms();
                        }
                        if let Some(t) = inner.transfers.get_mut(tid) {
                            if t.cancel_token.is_cancelled() && !is_terminal_status(&t.status) {
                                t.status = "cancelled".to_string();
                                t.terminal_token.cancel();
                                t.updated_at_ms = now_unix_ms();
                            } else if !is_terminal_status(&t.status) {
                                t.status = "sending".to_string();
                                t.updated_at_ms = now_unix_ms();
                                if let Some(p) = inner.pending_outgoing.get_mut(tid) {
                                    p.receiver_accepted = true;
                                }
                            }
                            Some(t.status.clone())
                        } else {
                            if let Some(p) = inner.pending_outgoing.get_mut(tid) {
                                p.receiver_accepted = true;
                            }
                            Some("sending".to_string())
                        }
                    }
                };
                let Some(eff_status) = eff_status_opt else {
                    return IngestSignalOutcome::default();
                };
                let resume = (eff_status == "sending"
                    && self.has_accepted_unclaimed_pending_outgoing(tid))
                .then(|| tid.to_string());
                let snap = self.get_transfer(tid);
                let ev = Self::build_status_event(
                    tid,
                    &eff_status,
                    snap.as_ref().map(|s| s.bytes_sent).unwrap_or(0),
                    snap.as_ref()
                        .map(|s| s.bytes_total)
                        .or_else(|| payload.get("bytes_total").and_then(Value::as_u64))
                        .unwrap_or(0),
                    snap.as_ref().and_then(|s| s.saved_path.clone()),
                    snap.as_ref().and_then(|s| s.text.clone()),
                    snap.as_ref().and_then(|s| s.error.clone()),
                );
                IngestSignalOutcome {
                    event: Some(ev),
                    relay_status: None,
                    resume_outgoing_transfer_id: resume,
                }
            }
            "status" => {
                let Some(raw_status) = payload.get("status").and_then(Value::as_str) else {
                    return IngestSignalOutcome::default();
                };
                // P1-06: Unknown status values NEVER normalize to `"sending"`.
                let Some(norm) = parse_known_status(raw_status) else {
                    return IngestSignalOutcome::default();
                };
                let bytes_sent = payload
                    .get("bytes_sent")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let bytes_total = payload
                    .get("bytes_total")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let err = payload
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::to_string);

                // P1-09: Never propagate relay `"completed"` unless `tid` is either a
                // locally tracked outgoing transfer or a locally materialized incoming transfer!
                if norm == "completed" {
                    let g = self.inner.lock();
                    let is_tracked_outgoing = g.transfers.contains_key(tid);
                    let is_materialized_incoming = g
                        .incoming
                        .get(tid)
                        .is_some_and(IncomingDropRecord::is_materialized);
                    if !is_tracked_outgoing && !is_materialized_incoming {
                        return IngestSignalOutcome::default();
                    }
                }

                let eff_status = if norm == "cancelled" {
                    self.mark_cancelled(tid);
                    self.get_transfer(tid)
                        .map(|s| s.status)
                        .unwrap_or_else(|| "cancelled".to_string())
                } else if norm == "rejected" {
                    self.reject_incoming(tid);
                    self.update_transfer(tid, "rejected", bytes_sent, bytes_total, err.clone())
                } else {
                    self.update_transfer(tid, norm, bytes_sent, bytes_total, err.clone())
                };

                let resume = (eff_status == "sending"
                    && self.has_accepted_unclaimed_pending_outgoing(tid))
                .then(|| tid.to_string());
                let snap = self.get_transfer(tid);
                let ev = Self::build_status_event(
                    tid,
                    &eff_status,
                    snap.as_ref().map(|s| s.bytes_sent).unwrap_or(bytes_sent),
                    snap.as_ref().map(|s| s.bytes_total).unwrap_or(bytes_total),
                    snap.as_ref().and_then(|s| s.saved_path.clone()),
                    snap.as_ref().and_then(|s| s.text.clone()),
                    snap.as_ref().and_then(|s| s.error.clone()).or(err),
                );
                IngestSignalOutcome {
                    event: Some(ev),
                    relay_status: None,
                    resume_outgoing_transfer_id: resume,
                }
            }
            _ => IngestSignalOutcome {
                event: Some(Self::build_signal_event(payload)),
                relay_status: None,
                resume_outgoing_transfer_id: None,
            },
        }
    }

    fn ingest_offer_signal(&self, tid: &str, payload: &Value) -> IngestSignalOutcome {
        let is_own = payload
            .get("is_own_device")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auto_accept_override = payload
            .get("auto_accept")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let kind = payload
            .get("kind")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file".to_string());
        let file_name = payload
            .get("file_name")
            .or_else(|| payload.get("filename"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let text_preview = payload
            .get("text_preview")
            .and_then(Value::as_str)
            .map(str::to_string);
        let bytes_total_declared = payload.get("bytes_total").and_then(Value::as_u64);
        let bytes_total = bytes_total_declared.unwrap_or(0);
        let expected_sha256 = payload
            .get("sha256")
            .and_then(Value::as_str)
            .map(str::to_string);
        let total_chunks = payload
            .get("total_chunks")
            .and_then(Value::as_u64)
            .map(|n| n.min(u32::MAX as u64) as u32)
            .unwrap_or(0);
        let chunk_size = payload
            .get("chunk_size")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .unwrap_or(QUICK_DROP_CHUNK_BYTES as u64);
        let inline_content_b64 = payload
            .get("inline_content_b64")
            .and_then(Value::as_str);
        let inline_text = payload.get("text").and_then(Value::as_str);

        let has_inline_payload =
            inline_content_b64.is_some() || (kind == "text" && inline_text.is_some());
        let chunked = payload
            .get("chunked")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || total_chunks > 1;
        let is_inline_complete_offer = has_inline_payload && !chunked;

        // Decode inline payload ONCE upfront with strict byte bounds before buffering (P1-13).
        let decoded_inline: Option<Result<Vec<u8>>> = if is_inline_complete_offer {
            let max_inline = match kind.as_str() {
                "text" => QUICK_DROP_MAX_TEXT_BYTES.min(MAX_PENDING_INLINE_BYTES),
                _ => (QUICK_DROP_INLINE_MAX_BYTES as usize).min(MAX_PENDING_INLINE_BYTES),
            };
            Some(if let Some(b64) = inline_content_b64 {
                decode_bounded_inline_b64(b64, max_inline)
            } else if let Some(txt) = inline_text {
                if txt.len() > max_inline {
                    Err(MobileError::InvalidArgument(format!(
                        "incoming quick drop text exceeds {max_inline} byte limit"
                    )))
                } else {
                    Ok(txt.as_bytes().to_vec())
                }
            } else {
                Err(MobileError::Protocol(
                    "incoming inline offer missing payload".into(),
                ))
            })
        } else {
            None
        };

        let (needs_consent, download_dir, max_file_bytes, pending_inline_err) = {
            let mut g = self.inner.lock();
            // P1-11: Idempotent & terminal-monotonic incoming offer ingestion.
            if g.transfers
                .get(tid)
                .is_some_and(|t| t.status == "cancelled" || t.cancel_token.is_cancelled())
            {
                return IngestSignalOutcome::default();
            }
            if g.incoming.contains_key(tid) {
                return IngestSignalOutcome::default();
            }

            let needs_consent =
                !auto_accept_override && (!is_own || !g.config.auto_accept_own_devices);
            let download_dir = PathBuf::from(g.config.download_dir.clone());
            let max_file_bytes = g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
            let now_ms = now_unix_ms();

            let mut buffered_inline: Option<Vec<u8>> = None;
            let mut inline_err: Option<String> = None;
            if needs_consent {
                match decoded_inline.as_ref() {
                    Some(Ok(bytes)) => {
                        let cap = max_file_bytes.min(QUICK_DROP_INLINE_MAX_BYTES) as usize;
                        if bytes.len() > cap || bytes.len() > MAX_PENDING_INLINE_BYTES {
                            inline_err = Some(format!(
                                "inline payload {} bytes exceeds limit",
                                bytes.len()
                            ));
                        } else {
                            g.make_room_for_pending_inline(bytes.len());
                            g.pending_inline_bytes =
                                g.pending_inline_bytes.saturating_add(bytes.len());
                            buffered_inline = Some(bytes.clone());
                        }
                    }
                    Some(Err(e)) => {
                        inline_err = Some(e.to_string());
                    }
                    None => {}
                }
            }

            let initial_status = if inline_err.is_some() {
                "failed"
            } else if needs_consent {
                "awaiting_accept"
            } else {
                "sending"
            };
            let req = PendingDropRequest {
                transfer_id: tid.to_string(),
                sender_device_id: payload
                    .get("source_device_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                sender_device_name: payload
                    .get("source_device_name")
                    .and_then(Value::as_str)
                    .unwrap_or("MeshHarbor Device")
                    .to_string(),
                sender_user_id: payload
                    .get("sender_user_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                is_own_device: is_own,
                kind: kind.clone(),
                file_name: file_name.clone(),
                text_preview,
                bytes_total,
                sha256: expected_sha256.clone(),
                status: initial_status.to_string(),
                created_at_ms: now_ms,
            };
            evict_oldest_incoming(&mut g.incoming);
            g.incoming.insert(
                tid.to_string(),
                IncomingDropRecord {
                    request: req,
                    bytes_total_declared,
                    chunked,
                    total_chunks,
                    chunk_size,
                    accepted: !needs_consent && inline_err.is_none(),
                    accept_in_progress: false,
                    inline_payload: buffered_inline,
                    bytes_received: 0,
                    saved_path: None,
                    received_text: None,
                    error: inline_err.clone(),
                    staging: None,
                    updated_at_ms: now_ms,
                },
            );
            g.recompute_pending_inline_bytes();
            if inline_err.is_some()
                && let Some(t) = g.transfers.get(tid)
            {
                t.terminal_token.cancel();
            }
            (needs_consent, download_dir, max_file_bytes, inline_err)
        };

        if let Some(msg) = pending_inline_err {
            return IngestSignalOutcome {
                event: Some(Self::build_status_event(
                    tid,
                    "failed",
                    0,
                    bytes_total,
                    None,
                    None,
                    Some(msg.clone()),
                )),
                relay_status: Some(RelayStatusReport {
                    transfer_id: tid.to_string(),
                    kind,
                    status: "failed".to_string(),
                    bytes_sent: 0,
                    bytes_total,
                    error: Some(msg),
                }),
                resume_outgoing_transfer_id: None,
            };
        }

        if needs_consent {
            return IngestSignalOutcome {
                event: Some(Self::build_signal_event(payload)),
                relay_status: None,
                resume_outgoing_transfer_id: None,
            };
        }

        // Auto-accepted incoming inline offer: verify SHA-256 + exact declared size + materialize atomically!
        if is_inline_complete_offer {
            let mat = match decoded_inline {
                Some(Ok(raw)) => materialize_inline_raw(
                    &download_dir,
                    max_file_bytes,
                    tid,
                    &kind,
                    file_name.as_deref(),
                    bytes_total_declared,
                    expected_sha256.as_deref(),
                    &raw,
                ),
                Some(Err(err)) => Err(err),
                None => Err(MobileError::Protocol(
                    "incoming inline offer missing payload".into(),
                )),
            };

            #[cfg(test)]
            invoke_test_after_unlocked_io_hook("inline", tid);

            let mut g = self.inner.lock();
            let inner = &mut *g;
            let Some(inc) = inner.incoming.get_mut(tid) else {
                if let Ok((_, Some(path), _)) = &mat {
                    let _ = fs::remove_file(path);
                }
                return IngestSignalOutcome::default();
            };
            // P1-07: Never overwrite ANY terminal state (`cancelled`, `rejected`, `failed`,
            // `completed`) reached concurrently while inline materialization ran unlocked.
            if is_terminal_status(&inc.request.status) {
                if let Ok((_, Some(path), _)) = &mat
                    && inc.saved_path.as_deref() != Some(path.as_str())
                {
                    let _ = fs::remove_file(path);
                }
                return IngestSignalOutcome {
                    event: Some(Self::build_status_event(
                        tid,
                        &inc.request.status,
                        inc.bytes_received,
                        inc.request.bytes_total,
                        inc.saved_path.clone(),
                        inc.received_text.clone(),
                        inc.error.clone(),
                    )),
                    relay_status: None,
                    resume_outgoing_transfer_id: None,
                };
            }
            return match mat {
                Ok((written, saved_path, verified_text)) => {
                    inc.request.status = "completed".to_string();
                    inc.bytes_received = written;
                    inc.saved_path = saved_path.clone();
                    inc.received_text = verified_text.clone();
                    inc.error = None;
                    inc.updated_at_ms = now_unix_ms();
                    if let Some(t) = inner.transfers.get(tid) {
                        t.terminal_token.cancel();
                    }
                    let eff_total = inc.request.bytes_total;
                    let ev = Self::build_status_event(
                        tid,
                        "completed",
                        written,
                        eff_total,
                        saved_path,
                        verified_text,
                        None,
                    );
                    IngestSignalOutcome {
                        event: Some(ev),
                        relay_status: Some(RelayStatusReport {
                            transfer_id: tid.to_string(),
                            kind,
                            status: "completed".to_string(),
                            bytes_sent: written,
                            bytes_total: eff_total,
                            error: None,
                        }),
                        resume_outgoing_transfer_id: None,
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    inc.request.status = "failed".to_string();
                    inc.error = Some(msg.clone());
                    inc.updated_at_ms = now_unix_ms();
                    if let Some(t) = inner.transfers.get(tid) {
                        t.terminal_token.cancel();
                    }
                    let ev = Self::build_status_event(
                        tid,
                        "failed",
                        0,
                        bytes_total,
                        None,
                        None,
                        Some(msg.clone()),
                    );
                    IngestSignalOutcome {
                        event: Some(ev),
                        relay_status: Some(RelayStatusReport {
                            transfer_id: tid.to_string(),
                            kind,
                            status: "failed".to_string(),
                            bytes_sent: 0,
                            bytes_total,
                            error: Some(msg),
                        }),
                        resume_outgoing_transfer_id: None,
                    }
                }
            };
        }

        // Auto-accepted chunked offer: open `.part` staging now (fail fast on invalid metadata).
        if chunked {
            let staging_res = prepare_chunked_staging(
                &download_dir,
                max_file_bytes,
                tid,
                file_name.as_deref(),
                bytes_total_declared,
                expected_sha256.as_deref(),
                total_chunks,
            );
            #[cfg(test)]
            invoke_test_after_unlocked_io_hook("chunked_staging", tid);

            match staging_res {
                Ok(staging) => {
                    let mut g = self.inner.lock();
                    let Some(inc) = g.incoming.get_mut(tid) else {
                        drop(staging);
                        return IngestSignalOutcome::default();
                    };
                    // P1-07: Never overwrite ANY terminal state reached while staging ran unlocked.
                    if is_terminal_status(&inc.request.status) {
                        drop(staging);
                        return IngestSignalOutcome {
                            event: Some(Self::build_status_event(
                                tid,
                                &inc.request.status,
                                inc.bytes_received,
                                inc.request.bytes_total,
                                inc.saved_path.clone(),
                                inc.received_text.clone(),
                                inc.error.clone(),
                            )),
                            relay_status: None,
                            resume_outgoing_transfer_id: None,
                        };
                    }
                    if inc.staging.is_none() {
                        inc.staging = Some(staging);
                    }
                    inc.request.status = "sending".to_string();
                    inc.updated_at_ms = now_unix_ms();
                    IngestSignalOutcome {
                        event: Some(Self::build_status_event(
                            tid,
                            "sending",
                            inc.bytes_received,
                            inc.request.bytes_total,
                            None,
                            None,
                            None,
                        )),
                        relay_status: None,
                        resume_outgoing_transfer_id: None,
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    let mut g = self.inner.lock();
                    let inner = &mut *g;
                    let Some(inc) = inner.incoming.get_mut(tid) else {
                        return IngestSignalOutcome::default();
                    };
                    // P1-07: Guard error branch too so an already-terminal state is never
                    // overwritten with `"failed"`.
                    if is_terminal_status(&inc.request.status) {
                        return IngestSignalOutcome {
                            event: Some(Self::build_status_event(
                                tid,
                                &inc.request.status,
                                inc.bytes_received,
                                inc.request.bytes_total,
                                inc.saved_path.clone(),
                                inc.received_text.clone(),
                                inc.error.clone(),
                            )),
                            relay_status: None,
                            resume_outgoing_transfer_id: None,
                        };
                    }
                    inc.request.status = "failed".to_string();
                    inc.error = Some(msg.clone());
                    inc.updated_at_ms = now_unix_ms();
                    if let Some(t) = inner.transfers.get(tid) {
                        t.terminal_token.cancel();
                    }
                    IngestSignalOutcome {
                        event: Some(Self::build_status_event(
                            tid,
                            "failed",
                            0,
                            bytes_total,
                            None,
                            None,
                            Some(msg.clone()),
                        )),
                        relay_status: Some(RelayStatusReport {
                            transfer_id: tid.to_string(),
                            kind,
                            status: "failed".to_string(),
                            bytes_sent: 0,
                            bytes_total,
                            error: Some(msg),
                        }),
                        resume_outgoing_transfer_id: None,
                    }
                }
            }
        } else {
            // Bare metadata offer (no inline payload, not marked chunked yet): remain in
            // `"sending"` until actual payload/chunks are verified and written (P1-07).
            IngestSignalOutcome {
                event: Some(Self::build_status_event(
                    tid,
                    "sending",
                    0,
                    bytes_total,
                    None,
                    None,
                    None,
                )),
                relay_status: None,
                resume_outgoing_transfer_id: None,
            }
        }
    }

    fn ingest_chunk_signal(&self, tid: &str, payload: &Value) -> IngestSignalOutcome {
        struct ChunkContext {
            download_dir: PathBuf,
            max_file_bytes: u64,
            kind: String,
            file_name: Option<String>,
            bytes_total_declared: Option<u64>,
            expected_sha256: Option<String>,
            total_chunks: u32,
            chunk_size: u64,
            staging: Option<IncomingFileStaging>,
        }

        let mut ctx = {
            let mut g = self.inner.lock();
            let download_dir = PathBuf::from(g.config.download_dir.clone());
            let max_file_bytes = g.config.max_file_bytes.min(QUICK_DROP_MAX_FILE_BYTES);
            let Some(inc) = g.incoming.get_mut(tid) else {
                return IngestSignalOutcome::default();
            };
            if !inc.accepted || is_terminal_status(&inc.request.status) {
                return IngestSignalOutcome::default();
            }
            ChunkContext {
                download_dir,
                max_file_bytes,
                kind: inc.request.kind.clone(),
                file_name: inc.request.file_name.clone(),
                bytes_total_declared: inc.bytes_total_declared,
                expected_sha256: inc.request.sha256.clone(),
                total_chunks: inc.total_chunks,
                chunk_size: inc.chunk_size,
                staging: inc.staging.take(),
            }
        };

        enum ChunkStep {
            InProgress(IncomingFileStaging, u64),
            Completed(u64, String),
            Cancelled,
        }

        let chunk_result: Result<ChunkStep> = (|| {
            let chunk_index = payload
                .get("chunk_index")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| MobileError::Protocol("chunk signal missing chunk_index".into()))?;
            let chunk_total_opt = payload
                .get("total_chunks")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            let chunk_b64 = payload
                .get("chunk_b64")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| MobileError::Protocol("chunk signal missing chunk_b64".into()))?;
            let declared_chunk_sha = payload
                .get("chunk_sha256")
                .and_then(Value::as_str)
                .and_then(validate_sha256_hex)
                .ok_or_else(|| {
                    MobileError::Protocol(
                        "chunk signal missing or malformed chunk_sha256".into(),
                    )
                })?;

            let raw = decode_bounded_inline_b64(chunk_b64, QUICK_DROP_INLINE_MAX_BYTES as usize)?;
            let actual_chunk_sha = sha256_hex(&raw);
            if !actual_chunk_sha.eq_ignore_ascii_case(&declared_chunk_sha) {
                return Err(MobileError::Protocol(format!(
                    "chunk {chunk_index} sha256 mismatch (expected {declared_chunk_sha}, actual {actual_chunk_sha})"
                )));
            }

            let mut staging = match ctx.staging.take() {
                Some(st) => st,
                None => prepare_chunked_staging(
                    &ctx.download_dir,
                    ctx.max_file_bytes,
                    tid,
                    ctx.file_name.as_deref(),
                    ctx.bytes_total_declared,
                    ctx.expected_sha256.as_deref(),
                    chunk_total_opt.unwrap_or(ctx.total_chunks),
                )?,
            };

            let offset = payload
                .get("offset")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| (chunk_index as u64).saturating_mul(ctx.chunk_size));
            let written = staging.write_chunk_at(chunk_index, chunk_total_opt, offset, &raw)?;

            if staging.is_complete() {
                #[cfg(test)]
                invoke_test_after_unlocked_io_hook("chunk_before_finalize", tid);
                // P1-07: Verify the transfer did not enter ANY terminal state
                // (`cancelled`, `rejected`, `failed`, `completed`) before atomic promotion.
                let already_terminal_or_gone = {
                    let g = self.inner.lock();
                    g.incoming
                        .get(tid)
                        .is_none_or(|inc| is_terminal_status(&inc.request.status))
                        || g.transfers.get(tid).is_some_and(|t| {
                            is_terminal_status(&t.status) || t.cancel_token.is_cancelled()
                        })
                };
                if already_terminal_or_gone {
                    drop(staging);
                    return Ok(ChunkStep::Cancelled);
                }
                let (final_path, _sha, total_written) =
                    staging.finalize(ctx.expected_sha256.as_deref())?;
                Ok(ChunkStep::Completed(
                    total_written,
                    final_path.to_string_lossy().to_string(),
                ))
            } else {
                Ok(ChunkStep::InProgress(staging, written))
            }
        })();

        #[cfg(test)]
        invoke_test_after_unlocked_io_hook("chunk_after_io", tid);

        let mut g = self.inner.lock();
        let inner = &mut *g;
        let Some(inc) = inner.incoming.get_mut(tid) else {
            if let Ok(ChunkStep::Completed(_, path)) = chunk_result {
                let _ = fs::remove_file(path);
            }
            return IngestSignalOutcome::default();
        };
        // P1-07: Recheck ALL terminal states (`completed`, `failed`, `rejected`, `cancelled`)
        // after unlocked chunk I/O before mutating status or promoting.
        if is_terminal_status(&inc.request.status) {
            if let Ok(ChunkStep::Completed(_, path)) = &chunk_result
                && inc.saved_path.as_deref() != Some(path.as_str())
            {
                let _ = fs::remove_file(path);
            }
            return IngestSignalOutcome {
                event: Some(Self::build_status_event(
                    tid,
                    &inc.request.status,
                    inc.bytes_received,
                    inc.request.bytes_total,
                    inc.saved_path.clone(),
                    inc.received_text.clone(),
                    inc.error.clone(),
                )),
                relay_status: None,
                resume_outgoing_transfer_id: None,
            };
        }

        match chunk_result {
            Ok(ChunkStep::InProgress(staging, written)) => {
                inc.staging = Some(staging);
                inc.bytes_received = written;
                inc.request.status = "sending".to_string();
                inc.updated_at_ms = now_unix_ms();
                IngestSignalOutcome {
                    event: Some(Self::build_status_event(
                        tid,
                        "sending",
                        written,
                        inc.request.bytes_total,
                        None,
                        None,
                        None,
                    )),
                    relay_status: None,
                    resume_outgoing_transfer_id: None,
                }
            }
            Ok(ChunkStep::Completed(total_written, saved_path)) => {
                inc.staging = None;
                inc.bytes_received = total_written;
                inc.request.status = "completed".to_string();
                inc.saved_path = Some(saved_path.clone());
                inc.error = None;
                inc.updated_at_ms = now_unix_ms();
                if let Some(t) = inner.transfers.get(tid) {
                    t.terminal_token.cancel();
                }
                let eff_total = inc.request.bytes_total.max(total_written);
                IngestSignalOutcome {
                    event: Some(Self::build_status_event(
                        tid,
                        "completed",
                        total_written,
                        eff_total,
                        Some(saved_path),
                        None,
                        None,
                    )),
                    relay_status: Some(RelayStatusReport {
                        transfer_id: tid.to_string(),
                        kind: ctx.kind,
                        status: "completed".to_string(),
                        bytes_sent: total_written,
                        bytes_total: eff_total,
                        error: None,
                    }),
                    resume_outgoing_transfer_id: None,
                }
            }
            Ok(ChunkStep::Cancelled) => IngestSignalOutcome::default(),
            Err(err) => {
                let msg = err.to_string();
                inc.staging = None;
                inc.request.status = "failed".to_string();
                inc.error = Some(msg.clone());
                inc.updated_at_ms = now_unix_ms();
                if let Some(t) = inner.transfers.get(tid) {
                    t.terminal_token.cancel();
                }
                IngestSignalOutcome {
                    event: Some(Self::build_status_event(
                        tid,
                        "failed",
                        inc.bytes_received,
                        inc.request.bytes_total,
                        None,
                        None,
                        Some(msg.clone()),
                    )),
                    relay_status: Some(RelayStatusReport {
                        transfer_id: tid.to_string(),
                        kind: ctx.kind,
                        status: "failed".to_string(),
                        bytes_sent: inc.bytes_received,
                        bytes_total: inc.request.bytes_total,
                        error: Some(msg),
                    }),
                    resume_outgoing_transfer_id: None,
                }
            }
        }
    }

    pub fn clear_ephemeral(&self) {
        let mut g = self.inner.lock();
        g.incoming.clear(); // Drop automatically deletes any in-progress `.part` files!
        g.pending_inline_bytes = 0;
        g.pending_outgoing.clear();
        for t in g.transfers.values() {
            t.cancel_token.cancel();
        }
        g.transfers.clear();
    }

    /// Build a live `quickdrop_status` event carrying BOTH top-level fields and `"payload"`
    /// so Android (`obj.optJSONObject("payload")`) and iOS / direct consumers both read
    /// `transfer_id`, `status`, `bytes_sent`, `bytes_total`, `saved_path`, `text`, and `error`.
    pub fn build_status_event(
        transfer_id: &str,
        status: &str,
        bytes_sent: u64,
        bytes_total: u64,
        saved_path: Option<String>,
        text: Option<String>,
        error: Option<String>,
    ) -> Value {
        let ok = status != "failed";
        let mut inner = json!({
            "ok": ok,
            "transfer_id": transfer_id,
            "status": status,
            "bytes_sent": bytes_sent,
            "bytes_total": bytes_total,
        });
        if let Some(ref sp) = saved_path {
            inner["saved_path"] = json!(sp);
        }
        if let Some(ref t) = text {
            inner["text"] = json!(t);
        }
        if let Some(ref err) = error {
            inner["error"] = json!(err);
        }
        let mut outer = json!({
            "type": "quickdrop_status",
            "t": "quickdrop_status",
            "ok": ok,
            "transfer_id": transfer_id,
            "status": status,
            "bytes_sent": bytes_sent,
            "bytes_total": bytes_total,
            "payload": inner,
        });
        if let Some(sp) = saved_path {
            outer["saved_path"] = json!(sp);
        }
        if let Some(t) = text {
            outer["text"] = json!(t);
        }
        if let Some(err) = error {
            outer["error"] = json!(err);
        }
        outer
    }

    pub fn build_signal_event(payload: &Value) -> Value {
        let action = payload
            .get("action")
            .or_else(|| payload.get("signal_type"))
            .and_then(Value::as_str)
            .unwrap_or("offer");
        let event_type = if action.eq_ignore_ascii_case("offer") {
            "quickdrop_request"
        } else {
            "quickdrop_status"
        };
        json!({
            "type": event_type,
            "t": event_type,
            "payload": payload,
        })
    }
}

fn evict_oldest_transfer(map: &mut HashMap<String, TrackedTransfer>, protected_keys: &[&str]) {
    while map.len() >= MAX_TRACKED_TRANSFERS {
        // Prefer evicting the oldest already-terminal transfer so active watchers stay tracked;
        // never evict `protected_keys` (e.g. `original_tid` during `bind_transfer_alias`), and
        // only signal an evicted active entry's `terminal_token` when no surviving alias entry
        // shares the same watch channel (P1-07).
        let oldest = map
            .iter()
            .filter(|(k, v)| {
                !protected_keys.contains(&k.as_str()) && is_terminal_status(&v.status)
            })
            .min_by_key(|(_, v)| v.updated_at_ms)
            .or_else(|| {
                map.iter()
                    .filter(|(k, _)| !protected_keys.contains(&k.as_str()))
                    .min_by_key(|(_, v)| v.updated_at_ms)
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            if let Some(evicted) = map.remove(&key)
                && !is_terminal_status(&evicted.status)
                && !map
                    .values()
                    .any(|other| other.terminal_token.same_channel(&evicted.terminal_token))
            {
                evicted.terminal_token.cancel();
            }
        } else {
            break;
        }
    }
}

fn evict_oldest_incoming(map: &mut HashMap<String, IncomingDropRecord>) {
    while map.len() >= MAX_TRACKED_TRANSFERS {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| v.updated_at_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        } else {
            break;
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_AFTER_UNLOCKED_IO_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(&str, &str)>>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
fn invoke_test_after_unlocked_io_hook(stage: &str, tid: &str) {
    TEST_AFTER_UNLOCKED_IO_HOOK.with(|slot| {
        if let Some(cb) = slot.borrow_mut().as_mut() {
            cb(stage, tid);
        }
    });
}

#[cfg(test)]
struct TestAfterUnlockedIoHookGuard;

#[cfg(test)]
impl TestAfterUnlockedIoHookGuard {
    fn install<F: FnMut(&str, &str) + 'static>(cb: F) -> Self {
        TEST_AFTER_UNLOCKED_IO_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(cb));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for TestAfterUnlockedIoHookGuard {
    fn drop(&mut self) {
        TEST_AFTER_UNLOCKED_IO_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

pub(crate) fn is_terminal_status(status: &str) -> bool {
    matches!(status, "completed" | "failed" | "rejected" | "cancelled")
}

fn parse_known_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "queued" => Some("queued"),
        "awaiting_accept" => Some("awaiting_accept"),
        "accepted" | "sending" => Some("sending"),
        "completed" => Some("completed"),
        "failed" => Some("failed"),
        "rejected" => Some("rejected"),
        "cancelled" | "canceled" => Some("cancelled"),
        _ => None,
    }
}

fn prepare_chunked_staging(
    download_dir: &Path,
    max_file_bytes: u64,
    transfer_id: &str,
    file_name: Option<&str>,
    bytes_total_declared: Option<u64>,
    expected_sha256: Option<&str>,
    total_chunks: u32,
) -> Result<IncomingFileStaging> {
    let raw_name = file_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MobileError::Protocol("chunked incoming file offer missing file_name".into())
        })?;
    // P1-08: Reject missing declared length (`None`) and explicit zero (`Some(0)`)
    // distinctly so missing vs zero declared length is never conflated before staging.
    let declared = bytes_total_declared.ok_or_else(|| {
        MobileError::Protocol("chunked incoming file offer missing declared bytes_total".into())
    })?;
    if declared == 0 {
        return Err(MobileError::Protocol(
            "chunked incoming file offer must declare non-zero bytes_total".into(),
        ));
    }
    if expected_sha256.and_then(validate_sha256_hex).is_none() {
        return Err(MobileError::Protocol(
            "chunked incoming file offer missing valid 64-hex sha256".into(),
        ));
    }
    IncomingFileStaging::start(
        download_dir,
        raw_name,
        transfer_id,
        Some(declared),
        max_file_bytes,
        total_chunks,
    )
}

#[allow(clippy::too_many_arguments)]
fn materialize_inline_raw(
    download_dir: &Path,
    max_file_bytes: u64,
    transfer_id: &str,
    kind: &str,
    file_name: Option<&str>,
    declared_bytes: Option<u64>,
    expected_sha256: Option<&str>,
    raw: &[u8],
) -> Result<(u64, Option<String>, Option<String>)> {
    let Some(expected_sha) = expected_sha256.and_then(validate_sha256_hex) else {
        return Err(MobileError::Protocol(
            "incoming quick drop missing valid 64-hex sha256 digest".into(),
        ));
    };
    // P1-08: Unconditionally enforce declared exact byte length (reject missing or mismatched,
    // including when declared == 0 and payload is non-empty!).
    let Some(expected_len) = declared_bytes else {
        return Err(MobileError::Protocol(
            "incoming inline quick drop missing declared bytes_total".into(),
        ));
    };

    match kind {
        "text" => {
            if raw.len() > QUICK_DROP_MAX_TEXT_BYTES {
                return Err(MobileError::InvalidArgument(format!(
                    "incoming quick drop text exceeds {QUICK_DROP_MAX_TEXT_BYTES} byte limit"
                )));
            }
            if raw.len() as u64 != expected_len {
                return Err(MobileError::Protocol(format!(
                    "incoming text size mismatch (declared={expected_len}, actual={})",
                    raw.len()
                )));
            }
            let text_str = std::str::from_utf8(raw)
                .map_err(|_| {
                    MobileError::Protocol("incoming text drop payload is not valid UTF-8".into())
                })?
                .to_string();
            let actual_sha = sha256_hex(raw);
            if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
                return Err(MobileError::Protocol(format!(
                    "incoming text sha256 mismatch (expected {expected_sha}, actual {actual_sha})"
                )));
            }
            Ok((raw.len() as u64, None, Some(text_str)))
        }
        "file" => {
            let raw_name = file_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MobileError::Protocol("incoming inline file offer missing file_name".into())
                })?;
            let max_inline = max_file_bytes.min(QUICK_DROP_INLINE_MAX_BYTES);
            if expected_len > max_inline || raw.len() as u64 > max_inline {
                return Err(MobileError::InvalidArgument(format!(
                    "incoming inline file exceeds {max_inline} byte limit"
                )));
            }
            let actual_len = raw.len() as u64;
            if actual_len != expected_len {
                return Err(MobileError::Protocol(format!(
                    "incoming file size mismatch (declared={expected_len}, actual={actual_len})"
                )));
            }
            let actual_sha = sha256_hex(raw);
            if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
                return Err(MobileError::Protocol(format!(
                    "incoming file sha256 mismatch (expected {expected_sha}, actual {actual_sha})"
                )));
            }

            // P1-08: Pass the declared expected length (`Option<u64>`) to file staging directly.
            let mut staging = IncomingFileStaging::start(
                download_dir,
                raw_name,
                transfer_id,
                Some(expected_len),
                max_file_bytes,
                1,
            )?;
            staging.write_chunk_at(0, Some(1), 0, raw)?;
            let (final_path, _sha, written) = staging.finalize(Some(&expected_sha))?;
            Ok((written, Some(final_path.to_string_lossy().to_string()), None))
        }
        other => Err(MobileError::Protocol(format!(
            "unsupported quick drop kind '{other}'"
        ))),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PromoteError {
    AlreadyExists,
    UnsupportedAtomic,
    Failed(String),
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn atomic_rename_no_replace(part_path: &Path, target: &Path) -> std::result::Result<(), PromoteError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let src = CString::new(part_path.as_os_str().as_bytes())
        .map_err(|_| PromoteError::Failed("staging path contains interior NUL".into()))?;
    let dst = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| PromoteError::Failed("target path contains interior NUL".into()))?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            src.as_ptr(),
            libc::AT_FDCWD,
            dst.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EEXIST) => Err(PromoteError::AlreadyExists),
        Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {
            Err(PromoteError::UnsupportedAtomic)
        }
        Some(libc::EXDEV) => Err(PromoteError::Failed(format!(
            "cross-device atomic rename {} -> {} refused (EXDEV)",
            part_path.display(),
            target.display()
        ))),
        _ => Err(PromoteError::Failed(format!(
            "renameat2(RENAME_NOREPLACE) {} -> {} failed: {err}",
            part_path.display(),
            target.display()
        ))),
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn atomic_rename_no_replace(part_path: &Path, target: &Path) -> std::result::Result<(), PromoteError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    const RENAME_EXCL: libc::c_uint = 0x0000_0004;
    unsafe extern "C" {
        fn renamex_np(
            from: *const libc::c_char,
            to: *const libc::c_char,
            flags: libc::c_uint,
        ) -> libc::c_int;
    }
    let src = CString::new(part_path.as_os_str().as_bytes())
        .map_err(|_| PromoteError::Failed("staging path contains interior NUL".into()))?;
    let dst = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| PromoteError::Failed("target path contains interior NUL".into()))?;
    let rc = unsafe { renamex_np(src.as_ptr(), dst.as_ptr(), RENAME_EXCL) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EEXIST) => Err(PromoteError::AlreadyExists),
        Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {
            Err(PromoteError::UnsupportedAtomic)
        }
        Some(libc::EXDEV) => Err(PromoteError::Failed(format!(
            "cross-device atomic rename {} -> {} refused (EXDEV)",
            part_path.display(),
            target.display()
        ))),
        _ => Err(PromoteError::Failed(format!(
            "renamex_np(RENAME_EXCL) {} -> {} failed: {err}",
            part_path.display(),
            target.display()
        ))),
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn atomic_rename_no_replace(
    _part_path: &Path,
    _target: &Path,
) -> std::result::Result<(), PromoteError> {
    Err(PromoteError::UnsupportedAtomic)
}

/// Atomically publish `part_path` (staged in the exact same directory) to `target` without
/// overwriting an existing file and WITHOUT any non-atomic copy-into-final-path fallback (P1-10).
fn promote_no_replace(part_path: &Path, target: &Path) -> std::result::Result<(), PromoteError> {
    // 1. Prefer OS-native atomic no-replace rename (`renameat2(RENAME_NOREPLACE)` / `renamex_np`).
    match atomic_rename_no_replace(part_path, target) {
        Ok(()) => return Ok(()),
        Err(PromoteError::AlreadyExists) => return Err(PromoteError::AlreadyExists),
        Err(PromoteError::Failed(msg)) => return Err(PromoteError::Failed(msg)),
        Err(PromoteError::UnsupportedAtomic) => {}
    }

    // 2. Atomic same-filesystem hard link + unlink of `.part`. Fails closed cleanly on
    //    cross-device or unsupported filesystems without ever exposing a partial file at `target`.
    match fs::hard_link(part_path, target) {
        Ok(()) => {
            let _ = fs::remove_file(part_path);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Err(PromoteError::AlreadyExists),
        Err(e) => Err(PromoteError::Failed(format!(
            "atomic promotion {} -> {} failed (refusing non-atomic copy fallback): {e}",
            part_path.display(),
            target.display()
        ))),
    }
}

fn promote_collision_safe(
    canonical_dir: &Path,
    safe_filename: &str,
    part_path: &Path,
) -> Result<PathBuf> {
    let (stem, ext) = split_stem_ext(safe_filename);
    for attempt in 0..=MAX_COLLISION_ATTEMPTS {
        let target_name = if attempt == 0 {
            safe_filename.to_string()
        } else {
            match ext {
                Some(e) => format!("{stem} ({attempt}).{e}"),
                None => format!("{stem} ({attempt})"),
            }
        };
        let target = canonical_dir.join(&target_name);
        match promote_no_replace(part_path, &target) {
            Ok(()) => {
                #[cfg(unix)]
                if let Ok(dir) = File::open(canonical_dir) {
                    let _ = dir.sync_all();
                }
                return Ok(target);
            }
            Err(PromoteError::AlreadyExists) => continue,
            Err(PromoteError::UnsupportedAtomic) => {
                return Err(MobileError::Protocol(
                    "atomic quick drop file promotion unsupported on filesystem".into(),
                ));
            }
            Err(PromoteError::Failed(msg)) => {
                return Err(MobileError::Protocol(format!(
                    "atomic quick drop file promotion failed: {msg}"
                )));
            }
        }
    }
    Err(MobileError::Protocol(
        "collision-safe quick drop filename space exhausted".into(),
    ))
}

fn split_stem_ext(filename: &str) -> (&str, Option<&str>) {
    match filename.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < filename.len() => {
            (&filename[..idx], Some(&filename[idx + 1..]))
        }
        _ => (filename, None),
    }
}

/// Ensure `download_dir` exists as a real non-symlink directory and return its canonical path.
pub fn validate_download_dir_confinement(dir: &Path) -> Result<PathBuf> {
    if !dir.is_absolute() {
        return Err(MobileError::InvalidArgument(
            "download_dir must be an absolute path".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(MobileError::InvalidArgument(
                "download_dir must not be a symlink".into(),
            ));
        }
        if !meta.is_dir() {
            return Err(MobileError::InvalidArgument(
                "download_dir must point to a directory".into(),
            ));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    Ok(fs::canonicalize(dir)?)
}

/// Validate a client-supplied or wire Quick Drop `transfer_id` (1..=64 safe ASCII chars).
pub fn validate_transfer_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TRANSFER_ID_BYTES {
        return Err(MobileError::InvalidArgument(format!(
            "transfer_id must be 1..={MAX_TRANSFER_ID_BYTES} bytes"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(MobileError::InvalidArgument(
            "transfer_id may contain only ASCII letters, digits, '-' and '_'".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a canonical 64-character ASCII hexadecimal SHA-256 digest.
pub fn validate_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Validate a 24-hex MeshHarbor device ID.
pub fn validate_target_device_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 24 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MobileError::InvalidArgument(
            "target_device_id must be a 24-hex device ID".into(),
        ));
    }
    Ok(trimmed)
}

/// Sanitize a Quick Drop filename (blocks traversal, control chars, NTFS ADS, Windows reserved names).
pub fn sanitize_drop_filename(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(MobileError::InvalidArgument(
            "quick drop filename cannot be empty".into(),
        ));
    }
    if raw.len() > MAX_FILENAME_BYTES {
        return Err(MobileError::InvalidArgument(format!(
            "quick drop filename exceeds {MAX_FILENAME_BYTES} bytes"
        )));
    }
    if raw == "." || raw == ".." || raw != raw.trim() || raw.ends_with('.') {
        return Err(MobileError::InvalidArgument(format!(
            "invalid quick drop filename '{raw}'"
        )));
    }
    for ch in raw.chars() {
        if ch == '/'
            || ch == '\\'
            || ch == '\0'
            || ch.is_control()
            || matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            return Err(MobileError::InvalidArgument(format!(
                "quick drop filename contains disallowed character '{}'",
                ch.escape_default()
            )));
        }
    }
    let stem = raw.split('.').next().unwrap_or(raw).to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(MobileError::InvalidArgument(format!(
            "reserved filename '{stem}' is forbidden"
        )));
    }
    Ok(raw.to_string())
}

/// Decode and validate a bounded inline Quick Drop Base64 payload (`<= QUICK_DROP_INLINE_MAX_BYTES`).
pub fn decode_bounded_inline_b64(b64: &str, max_raw: usize) -> Result<Vec<u8>> {
    let trimmed = b64.trim();
    let max_b64_len = (max_raw / 3 + 2) * 4 + 16;
    if trimmed.len() > max_b64_len {
        return Err(MobileError::InvalidArgument(format!(
            "inline_content_b64 exceeds {max_raw} byte decoded ceiling"
        )));
    }
    let decoded = B64
        .decode(trimmed)
        .map_err(|e| MobileError::InvalidArgument(format!("invalid inline_content_b64: {e}")))?;
    if decoded.len() > max_raw {
        return Err(MobileError::InvalidArgument(format!(
            "inline_content_b64 decoded size {} exceeds {max_raw} byte ceiling",
            decoded.len()
        )));
    }
    Ok(decoded)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn quickdrop_filename_transfer_id_and_config_validation() {
        for bad in [
            "", ".", "..", "../a.txt", "a/b.txt", "a\\b.txt", "CON.txt", "f:ads", "a.",
        ] {
            assert!(sanitize_drop_filename(bad).is_err(), "expected reject: {bad}");
        }
        assert_eq!(sanitize_drop_filename("photo_01.jpg").unwrap(), "photo_01.jpg");

        for bad_tid in ["", "   ", "../evil", "a/b", "a b", &"x".repeat(65)] {
            assert!(
                validate_transfer_id(bad_tid).is_err(),
                "expected reject tid: {bad_tid}"
            );
        }
        assert_eq!(
            validate_transfer_id("  client_tx-01  ").unwrap(),
            "client_tx-01"
        );

        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        assert!(store.config_view().auto_accept_own_devices);
        assert_eq!(store.max_file_bytes(), QUICK_DROP_MAX_FILE_BYTES);

        assert!(store.update_config(Some("relative/path"), None, None).is_err());
        assert!(
            store
                .update_config(None, None, Some(QUICK_DROP_MAX_FILE_BYTES + 1))
                .is_err()
        );
        let sub = tmp.path().join("drops");
        fs::create_dir_all(&sub).unwrap();
        let updated = store
            .update_config(Some(sub.to_str().unwrap()), Some(false), Some(10 * 1024 * 1024))
            .unwrap();
        assert!(!updated.auto_accept_own_devices);
        assert_eq!(updated.max_file_bytes, 10 * 1024 * 1024);
    }

    #[test]
    fn quickdrop_cancel_is_sticky_and_cannot_be_overwritten_by_late_completion() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        // Cancel even BEFORE register_transfer arrives (race protection).
        store.mark_cancelled("tx-early-cancel");
        let tok = store.register_transfer(
            "tx-early-cancel",
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            1024,
            None,
        );
        assert!(tok.is_cancelled());
        assert_eq!(
            store.update_transfer("tx-early-cancel", "completed", 1024, 1024, None),
            "cancelled"
        );
        assert_eq!(
            store.get_transfer("tx-early-cancel").unwrap().status,
            "cancelled"
        );
    }

    #[test]
    fn quickdrop_signal_updates_pending_requests_and_never_prematurely_completes_bare_offer() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        // 1. Shared offer requires consent -> awaiting_accept.
        let out1 = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-shared-1",
            "source_device_id": "507f1f77bcf86cd799439011",
            "source_device_name": "Friend Laptop",
            "is_own_device": false,
            "kind": "file",
            "file_name": "slides.pdf",
            "bytes_total": 1024,
        }));
        assert_eq!(out1.event.unwrap()["type"], "quickdrop_request");
        let cfg = store.config_view();
        assert_eq!(cfg.pending_requests.len(), 1);
        assert_eq!(cfg.pending_requests[0].transfer_id, "tx-shared-1");
        assert_eq!(cfg.pending_requests[0].status, "awaiting_accept");

        store.mark_responded("tx-shared-1", true);
        assert!(store.config_view().pending_requests.is_empty());
        assert_eq!(store.get_transfer("tx-shared-1").unwrap().status, "sending");

        // 2. Auto-accepted BARE metadata offer (no inline payload) MUST NOT be marked completed!
        let out2 = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-bare-own-1",
            "source_device_id": "507f1f77bcf86cd799439011",
            "source_device_name": "My Mac",
            "is_own_device": true,
            "kind": "file",
            "file_name": "video.mp4",
            "bytes_total": 8192,
        }));
        assert!(out2.relay_status.is_none());
        assert_eq!(
            store.get_transfer("tx-bare-own-1").unwrap().status,
            "sending"
        );
    }

    #[test]
    fn quickdrop_incoming_inline_and_chunked_materialization_verifies_sha256_and_avoids_overwrite() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("downloads");
        fs::create_dir_all(&dl).unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        store
            .update_config(Some(dl.to_str().unwrap()), Some(true), None)
            .unwrap();

        // Pre-seed existing `note.txt` so collision-safe promotion MUST allocate `note (1).txt`.
        fs::write(dl.join("note.txt"), b"existing-do-not-overwrite").unwrap();

        // 1. Auto-accepted inline file offer writes atomically & verifies SHA-256.
        let body = b"hello verified inline drop!";
        let body_sha = sha256_hex(body);
        let inline_out = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-inline-ok",
            "source_device_id": "507f1f77bcf86cd799439011",
            "source_device_name": "My Mac",
            "is_own_device": true,
            "kind": "file",
            "file_name": "note.txt",
            "bytes_total": body.len(),
            "sha256": body_sha,
            "inline_content_b64": B64.encode(body),
        }));
        let snap = store.get_transfer("tx-inline-ok").unwrap();
        assert_eq!(snap.status, "completed");
        let saved = PathBuf::from(snap.saved_path.expect("saved_path must be present"));
        assert_eq!(saved.file_name().unwrap(), "note (1).txt");
        assert_eq!(fs::read(&saved).unwrap(), body);
        assert_eq!(fs::read(dl.join("note.txt")).unwrap(), b"existing-do-not-overwrite");
        assert_eq!(inline_out.relay_status.unwrap().status, "completed");
        assert_eq!(
            inline_out.event.unwrap()["saved_path"].as_str(),
            Some(saved.to_str().unwrap())
        );

        // 2. Tampered inline SHA-256 fails closed without writing file or leaving .part!
        let bad_out = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-inline-bad",
            "source_device_id": "507f1f77bcf86cd799439011",
            "is_own_device": true,
            "kind": "file",
            "file_name": "tampered.bin",
            "bytes_total": body.len(),
            "sha256": "0".repeat(64),
            "inline_content_b64": B64.encode(body),
        }));
        assert_eq!(store.get_transfer("tx-inline-bad").unwrap().status, "failed");
        assert_eq!(bad_out.relay_status.unwrap().status, "failed");
        assert!(!dl.join("tampered.bin").exists());

        // 3. Chunked incoming file (3 chunks): stays "sending" until final chunk verified!
        let c0 = vec![0x11u8; 1024];
        let c1 = vec![0x22u8; 1024];
        let c2 = vec![0x33u8; 512];
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        full.extend_from_slice(&c2);
        let full_sha = sha256_hex(&full);

        let ch_offer = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-chunked-in",
            "source_device_id": "507f1f77bcf86cd799439011",
            "is_own_device": true,
            "kind": "file",
            "file_name": "archive.bin",
            "bytes_total": full.len(),
            "sha256": full_sha,
            "chunked": true,
            "total_chunks": 3,
            "chunk_size": 1024,
        }));
        assert_eq!(store.get_transfer("tx-chunked-in").unwrap().status, "sending");
        assert!(ch_offer.relay_status.is_none());

        for (idx, (chunk, off)) in [(&c0, 0u64), (&c1, 1024u64), (&c2, 2048u64)]
            .into_iter()
            .enumerate()
        {
            let res = store.ingest_signal(&json!({
                "action": "chunk",
                "transfer_id": "tx-chunked-in",
                "chunk_index": idx,
                "total_chunks": 3,
                "offset": off,
                "chunk_bytes": chunk.len(),
                "chunk_sha256": sha256_hex(chunk),
                "chunk_b64": B64.encode(chunk),
                "bytes_total": full.len(),
            }));
            if idx < 2 {
                assert_eq!(store.get_transfer("tx-chunked-in").unwrap().status, "sending");
                assert!(res.relay_status.is_none());
                assert!(!dl.join("archive.bin").exists());
            } else {
                let done = store.get_transfer("tx-chunked-in").unwrap();
                assert_eq!(done.status, "completed");
                assert_eq!(done.bytes_sent, full.len() as u64);
                let final_p = PathBuf::from(done.saved_path.expect("saved_path"));
                assert_eq!(final_p.file_name().unwrap(), "archive.bin");
                assert_eq!(fs::read(&final_p).unwrap(), full);
                assert_eq!(res.relay_status.unwrap().status, "completed");
            }
        }

        // Verify zero leftover `.part` files in download_dir!
        let leftover_parts: Vec<_> = fs::read_dir(&dl)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftover_parts.is_empty(), "expected 0 leftover .part files");
    }

    #[tokio::test]
    async fn r3_p1_04_cancel_token_sticky_before_subscriber_exists() {
        // P1-04: Cancel with zero active subscribers MUST still latch `true` and wake
        // any later `.cancelled().await` immediately.
        let tok = TransferCancelToken::new(false);
        assert!(!tok.is_cancelled());
        tok.cancel();
        assert!(tok.is_cancelled(), "cancel() must latch true even with 0 subscribers");
        tokio::time::timeout(std::time::Duration::from_millis(50), tok.cancelled())
            .await
            .expect("cancelled().await must return immediately after prior cancel()");

        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        let reg_tok = store.register_transfer(
            "tx-p1-04-hash",
            "65f100000000000000000088",
            "file",
            "queued",
            0,
            4096,
            None,
        );
        store.mark_cancelled("tx-p1-04-hash");
        assert!(reg_tok.is_cancelled());
    }

    #[test]
    fn r3_p1_06_deferred_resume_requires_positive_accept_and_rejects_unknown_status() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        let tid = "tx-p1-06-gate";
        store.register_transfer(
            tid,
            "65f100000000000000000088",
            "file",
            "awaiting_accept",
            0,
            6 * 1024 * 1024,
            None,
        );
        store.register_pending_outgoing(PendingOutgoingChunkedTransfer {
            transfer_id: tid.to_string(),
            file_path: tmp.path().join("dummy.bin"),
            target_device_id: "65f100000000000000000088".to_string(),
            kind: "file".to_string(),
            total_chunks: 3,
            bytes_total: 6 * 1024 * 1024,
            sha256: "a".repeat(64),
            account_id: "acc-1".to_string(),
            account_generation: 1,
            next_chunk_index: 0,
            bytes_sent: 0,
            receiver_accepted: false,
            streaming_active: false,
            created_at_ms: 1,
        });

        // 1. Unaccepted transfer CANNOT be claimed.
        assert!(store.claim_pending_outgoing(tid).is_none());

        // 2. Unknown status string MUST NOT normalize to `sending` or trigger resume!
        let unk_out = store.ingest_signal(&json!({
            "action": "status",
            "transfer_id": tid,
            "status": "unknown_bogus_state",
        }));
        assert!(unk_out.resume_outgoing_transfer_id.is_none());
        assert_eq!(store.get_transfer(tid).unwrap().status, "awaiting_accept");
        assert_eq!(
            store.update_transfer(tid, "weird_state", 0, 6 * 1024 * 1024, None),
            "awaiting_accept"
        );
        assert!(store.claim_pending_outgoing(tid).is_none());

        // 3. Explicit positive `accepted` status enables claim!
        let acc_out = store.ingest_signal(&json!({
            "action": "status",
            "transfer_id": tid,
            "status": "accepted",
        }));
        assert_eq!(acc_out.resume_outgoing_transfer_id.as_deref(), Some(tid));
        let (claimed, _) = store.claim_pending_outgoing(tid).expect("accepted must be claimable");
        assert!(claimed.receiver_accepted);
        // Second concurrent claim returns None; releasing claim makes it claimable again.
        assert!(store.claim_pending_outgoing(tid).is_none());
        store.release_pending_outgoing_claim(tid);
        assert!(store.claim_pending_outgoing(tid).is_some());
    }

    #[test]
    fn r3_p1_08_inline_enforces_exact_declared_length_including_zero_and_missing() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("dl");
        fs::create_dir_all(&dl).unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        store
            .update_config(Some(dl.to_str().unwrap()), Some(true), None)
            .unwrap();

        let body = b"non-empty-payload";
        let sha = sha256_hex(body);

        // 1. Declared length == 0 with non-empty file payload MUST fail closed!
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-zero-lie-file",
            "is_own_device": true,
            "kind": "file",
            "file_name": "lie.bin",
            "bytes_total": 0,
            "sha256": sha,
            "inline_content_b64": B64.encode(body),
        }));
        assert_eq!(store.get_transfer("tx-zero-lie-file").unwrap().status, "failed");
        assert!(!dl.join("lie.bin").exists());

        // 2. Missing `bytes_total` MUST fail closed!
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-missing-len",
            "is_own_device": true,
            "kind": "file",
            "file_name": "missing.bin",
            "sha256": sha,
            "inline_content_b64": B64.encode(body),
        }));
        assert_eq!(store.get_transfer("tx-missing-len").unwrap().status, "failed");
        assert!(!dl.join("missing.bin").exists());

        // 3. Declared length == 0 with non-empty text MUST fail closed!
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-zero-lie-text",
            "is_own_device": true,
            "kind": "text",
            "bytes_total": 0,
            "sha256": sha,
            "text": "non-empty-payload",
        }));
        assert_eq!(store.get_transfer("tx-zero-lie-text").unwrap().status, "failed");

        // 4. Genuinely 0-byte file with declared `bytes_total: 0` & empty SHA-256 succeeds!
        let empty_sha = sha256_hex(b"");
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-true-empty",
            "is_own_device": true,
            "kind": "file",
            "file_name": "empty.txt",
            "bytes_total": 0,
            "sha256": empty_sha,
            "inline_content_b64": "",
        }));
        let ok_snap = store.get_transfer("tx-true-empty").unwrap();
        assert_eq!(ok_snap.status, "completed");
        assert_eq!(ok_snap.bytes_sent, 0);
        assert_eq!(fs::read(ok_snap.saved_path.unwrap()).unwrap(), b"");
    }

    #[test]
    fn r3_p1_09_incoming_never_reports_completed_before_local_materialization() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        // Bare incoming offer (not yet materialized).
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-in-premature",
            "is_own_device": true,
            "kind": "file",
            "file_name": "report.pdf",
            "bytes_total": 4096,
        }));
        assert_eq!(store.get_transfer("tx-in-premature").unwrap().status, "sending");

        // Subsequent relay status claiming `completed` MUST NOT emit completed or flip status!
        let status_out = store.ingest_signal(&json!({
            "action": "status",
            "transfer_id": "tx-in-premature",
            "status": "completed",
            "bytes_sent": 4096,
            "bytes_total": 4096,
        }));
        assert!(status_out.event.is_none());
        assert_eq!(
            store.update_transfer("tx-in-premature", "completed", 4096, 4096, None),
            "sending"
        );
        assert_eq!(store.get_transfer("tx-in-premature").unwrap().status, "sending");
    }

    #[test]
    fn r3_p1_10_atomic_publication_no_replace_and_no_partial_file_on_failure() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let existing = dir.join("doc.txt");
        fs::write(&existing, b"original-content").unwrap();

        let part = dir.join(".mhdrop-tx1-1.part");
        fs::write(&part, b"new-verified-content").unwrap();

        // 1. Atomic no-replace refuses to overwrite existing file.
        assert_eq!(
            promote_no_replace(&part, &existing),
            Err(PromoteError::AlreadyExists)
        );
        assert_eq!(fs::read(&existing).unwrap(), b"original-content");
        assert!(part.exists());

        // 2. Collision-safe atomic promotion allocates `doc (1).txt` and consumes `.part`.
        let published = promote_collision_safe(dir, "doc.txt", &part).unwrap();
        assert_eq!(published.file_name().unwrap(), "doc (1).txt");
        assert_eq!(fs::read(&published).unwrap(), b"new-verified-content");
        assert!(!part.exists());

        // 3. Failure with missing `.part` fails closed without creating a partial file at target.
        let missing_part = dir.join(".mhdrop-nonexistent.part");
        let never_target = dir.join("must-not-exist.bin");
        assert!(promote_no_replace(&missing_part, &never_target).is_err());
        assert!(!never_target.exists());
    }

    #[test]
    fn r3_p1_11_incoming_offer_and_accept_idempotent_and_terminal_monotonic() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("dl");
        fs::create_dir_all(&dl).unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        store
            .update_config(Some(dl.to_str().unwrap()), Some(false), None)
            .unwrap();

        // 1. Replayed offer NEVER revives a cancelled incoming transfer.
        let offer_cancel = json!({
            "action": "offer",
            "transfer_id": "tx-replay-cancelled",
            "is_own_device": false,
            "kind": "text",
            "bytes_total": 5,
            "sha256": sha256_hex(b"hello"),
            "text": "hello",
        });
        store.ingest_signal(&offer_cancel);
        store.mark_cancelled("tx-replay-cancelled");
        assert_eq!(
            store.get_transfer("tx-replay-cancelled").unwrap().status,
            "cancelled"
        );
        let replay = store.ingest_signal(&offer_cancel);
        assert!(replay.event.is_none());
        assert_eq!(
            store.get_transfer("tx-replay-cancelled").unwrap().status,
            "cancelled"
        );

        // 2. Repeated accept on an already-accepted chunked transfer MUST preserve chunks!
        let c0 = vec![0xAAu8; 512];
        let c1 = vec![0xBBu8; 512];
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        let full_sha = sha256_hex(&full);

        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-repeat-accept",
            "is_own_device": false,
            "kind": "file",
            "file_name": "chunked.bin",
            "bytes_total": full.len(),
            "sha256": full_sha,
            "chunked": true,
            "total_chunks": 2,
            "chunk_size": 512,
        }));
        assert!(matches!(
            store.accept_incoming("tx-repeat-accept"),
            AcceptIncomingOutcome::AwaitingChunks(_)
        ));
        // Deliver chunk 0.
        store.ingest_signal(&json!({
            "action": "chunk",
            "transfer_id": "tx-repeat-accept",
            "chunk_index": 0,
            "total_chunks": 2,
            "offset": 0,
            "chunk_sha256": sha256_hex(&c0),
            "chunk_b64": B64.encode(&c0),
        }));
        // Repeat accept + replayed offer MUST NOT wipe chunk 0 staging!
        assert!(matches!(
            store.accept_incoming("tx-repeat-accept"),
            AcceptIncomingOutcome::AwaitingChunks(_)
        ));
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-repeat-accept",
            "is_own_device": false,
            "kind": "file",
            "file_name": "chunked.bin",
            "bytes_total": full.len(),
            "sha256": full_sha,
            "chunked": true,
            "total_chunks": 2,
            "chunk_size": 512,
        }));
        // Deliver chunk 1 -> completes with intact `c0 || c1`!
        store.ingest_signal(&json!({
            "action": "chunk",
            "transfer_id": "tx-repeat-accept",
            "chunk_index": 1,
            "total_chunks": 2,
            "offset": 512,
            "chunk_sha256": sha256_hex(&c1),
            "chunk_b64": B64.encode(&c1),
        }));
        let done = store.get_transfer("tx-repeat-accept").unwrap();
        assert_eq!(done.status, "completed");
        assert_eq!(fs::read(done.saved_path.unwrap()).unwrap(), full);
    }

    #[test]
    fn r3_p1_13_pending_inline_offers_bounded_to_4mib_aggregate() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        store.update_config(None, Some(false), None).unwrap();

        // Flood ten 1 MiB pending inline offers -> aggregate retained bytes MUST stay <= 4 MiB!
        let one_mib = vec![0x42u8; 1024 * 1024];
        let one_mib_b64 = B64.encode(&one_mib);
        let one_mib_sha = sha256_hex(&one_mib);
        for i in 0..10u32 {
            store.ingest_signal(&json!({
                "action": "offer",
                "transfer_id": format!("tx-flood-{i:02}"),
                "is_own_device": false,
                "kind": "file",
                "file_name": format!("f{i}.bin"),
                "bytes_total": one_mib.len(),
                "sha256": one_mib_sha,
                "inline_content_b64": one_mib_b64,
            }));
            assert!(
                store.pending_inline_bytes() <= MAX_PENDING_INLINE_BYTES,
                "pending inline bytes {} exceeded 4 MiB cap after offer {i}",
                store.pending_inline_bytes()
            );
            // Tiny delay so monotonic updated_at_ms distinguishes oldest eviction cleanly.
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(store.pending_inline_bytes(), MAX_PENDING_INLINE_BYTES);
        assert_eq!(store.config_view().pending_requests.len(), 4);
        assert_eq!(store.get_transfer("tx-flood-00").unwrap().status, "failed");
        assert_eq!(
            store.get_transfer("tx-flood-09").unwrap().status,
            "awaiting_accept"
        );
    }

    #[test]
    fn r4_p1_07_terminal_states_strictly_immutable_in_update_transfer_and_signals() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        for (tid, terminal) in [
            ("tx-term-failed", "failed"),
            ("tx-term-completed", "completed"),
            ("tx-term-rejected", "rejected"),
            ("tx-term-cancelled", "cancelled"),
        ] {
            store.register_transfer(
                tid,
                "65f100000000000000000088",
                "file",
                "sending",
                512,
                4096,
                None,
            );
            let err_opt = (terminal == "failed").then(|| "unexpected EOF".to_string());
            assert_eq!(
                store.update_transfer(tid, terminal, 512, 4096, err_opt),
                terminal
            );

            // Subsequent polls & WS events MUST NEVER overwrite ANY terminal state!
            for next in ["completed", "sending", "queued", "awaiting_accept", "rejected", "cancelled", "failed"] {
                assert_eq!(
                    store.update_transfer(tid, next, 4096, 4096, Some("late".into())),
                    terminal,
                    "terminal `{terminal}` must stay immutable against `{next}`"
                );
                let out = store.ingest_signal(&json!({
                    "action": "status",
                    "transfer_id": tid,
                    "status": next,
                    "bytes_sent": 4096,
                    "bytes_total": 4096,
                }));
                if let Some(ev) = out.event {
                    assert_eq!(ev["status"], terminal);
                }
            }
            store.mark_cancelled(tid);
            let cancel_ev = store.ingest_signal(&json!({
                "action": "cancel",
                "transfer_id": tid,
            }));
            assert_eq!(cancel_ev.event.unwrap()["status"], terminal);
            let accept_ev = store.ingest_signal(&json!({
                "action": "accept",
                "transfer_id": tid,
            }));
            assert_eq!(accept_ev.event.unwrap()["status"], terminal);

            let snap = store.get_transfer(tid).unwrap();
            assert_eq!(snap.status, terminal);
            assert_eq!(snap.bytes_sent, 512);
            if terminal == "failed" {
                assert_eq!(snap.error.as_deref(), Some("unexpected EOF"));
            }
        }
    }

    #[test]
    fn r4_p1_08_chunked_staging_rejects_missing_and_zero_declared_length_distinctly() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("dl");
        fs::create_dir_all(&dl).unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        store
            .update_config(Some(dl.to_str().unwrap()), Some(true), None)
            .unwrap();

        let valid_sha = "e".repeat(64);

        // 1. Direct `IncomingFileStaging::start` rejects `None` unconditionally and `Some(0)` when total_chunks > 1.
        let err_none = IncomingFileStaging::start(&dl, "a.bin", "tx-direct-none", None, 4096, 1)
            .err()
            .expect("missing declared_size must fail");
        assert!(err_none.to_string().contains("missing declared bytes_total"));
        let err_zero_multi =
            IncomingFileStaging::start(&dl, "b.bin", "tx-direct-zero", Some(0), 4096, 2)
                .err()
                .expect("zero declared_size with total_chunks > 1 must fail");
        assert!(err_zero_multi.to_string().contains("must be > 0"));

        // 2. Auto-accepted chunked offer with MISSING `bytes_total` fails with missing-length error.
        let out_missing = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-chunk-missing",
            "is_own_device": true,
            "kind": "file",
            "file_name": "missing.bin",
            "sha256": valid_sha,
            "chunked": true,
            "total_chunks": 2,
            "chunk_size": 1024,
        }));
        let snap_missing = store.get_transfer("tx-chunk-missing").unwrap();
        assert_eq!(snap_missing.status, "failed");
        assert!(snap_missing.error.as_deref().unwrap().contains("missing declared bytes_total"));
        assert_eq!(out_missing.relay_status.unwrap().status, "failed");

        // 3. Auto-accepted chunked offer with explicit `bytes_total: 0` fails with non-zero error.
        let out_zero = store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-chunk-zero",
            "is_own_device": true,
            "kind": "file",
            "file_name": "zero.bin",
            "bytes_total": 0,
            "sha256": valid_sha,
            "chunked": true,
            "total_chunks": 2,
            "chunk_size": 1024,
        }));
        let snap_zero = store.get_transfer("tx-chunk-zero").unwrap();
        assert_eq!(snap_zero.status, "failed");
        assert!(snap_zero.error.as_deref().unwrap().contains("non-zero bytes_total"));
        assert_eq!(out_zero.relay_status.unwrap().status, "failed");

        // 4. Consent-gated chunked offer with missing `bytes_total` fails on `accept_incoming`.
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-consent-chunk-missing",
            "is_own_device": false,
            "kind": "file",
            "file_name": "consent_missing.bin",
            "sha256": valid_sha,
            "chunked": true,
            "total_chunks": 2,
            "chunk_size": 1024,
        }));
        match store.accept_incoming("tx-consent-chunk-missing") {
            AcceptIncomingOutcome::Failed(snap) => {
                assert!(snap.error.as_deref().unwrap().contains("missing declared bytes_total"));
            }
            other => panic!("expected Failed on missing bytes_total, got {other:?}"),
        }

        // 5. Bare offer (no `chunked: true`, missing `bytes_total`) later receiving a chunk fails!
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-bare-then-chunk-missing",
            "is_own_device": true,
            "kind": "file",
            "file_name": "late.bin",
            "sha256": valid_sha,
        }));
        let chunk_payload = b"late-chunk";
        let late_out = store.ingest_signal(&json!({
            "action": "chunk",
            "transfer_id": "tx-bare-then-chunk-missing",
            "chunk_index": 0,
            "total_chunks": 1,
            "offset": 0,
            "chunk_sha256": sha256_hex(chunk_payload),
            "chunk_b64": B64.encode(chunk_payload),
        }));
        let snap_late = store.get_transfer("tx-bare-then-chunk-missing").unwrap();
        assert_eq!(snap_late.status, "failed");
        assert!(snap_late.error.as_deref().unwrap().contains("missing declared bytes_total"));
        assert_eq!(late_out.relay_status.unwrap().status, "failed");

        // Zero leftover `.part` files in download_dir!
        let leftover_parts: Vec<_> = fs::read_dir(&dl)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftover_parts.is_empty());
    }

    #[test]
    fn r4_p1_09_untracked_transfer_never_propagates_relay_completed() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        // 1. Untracked `tid` (neither outgoing nor incoming): WS `status: completed` MUST NOT emit!
        let ws_out = store.ingest_signal(&json!({
            "action": "status",
            "transfer_id": "tx-completely-untracked",
            "status": "completed",
            "bytes_sent": 4096,
            "bytes_total": 4096,
        }));
        assert!(
            ws_out.event.is_none(),
            "untracked transfer MUST NOT emit synthetic completed event"
        );
        assert!(store.get_transfer("tx-completely-untracked").is_none());

        // 2. Untracked `tid` in `update_transfer`: relay `completed` MUST be clamped to `sending`!
        assert_eq!(
            store.update_transfer("tx-completely-untracked", "completed", 4096, 4096, None),
            "sending"
        );

        // 3. Tracked outgoing transfer STILL propagates `completed` normally!
        store.register_transfer(
            "tx-known-outgoing",
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            4096,
            None,
        );
        let out_ok = store.ingest_signal(&json!({
            "action": "status",
            "transfer_id": "tx-known-outgoing",
            "status": "completed",
            "bytes_sent": 4096,
            "bytes_total": 4096,
        }));
        assert_eq!(out_ok.event.unwrap()["status"], "completed");
        assert_eq!(
            store.get_transfer("tx-known-outgoing").unwrap().status,
            "completed"
        );
    }

    // ─── Phase-3A Mobile Core R5 Final Closure Regression Tests ─────────────

    #[test]
    fn r5_p1_07_bind_transfer_alias_preserves_existing_terminal_record() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        // 1. Pre-existing terminal record at `effective_tid` MUST NEVER be overwritten!
        for (idx, terminal) in ["failed", "completed", "rejected", "cancelled"]
            .iter()
            .enumerate()
        {
            let orig_tid = format!("tx-alias-orig-{idx}");
            let eff_tid = format!("tx-alias-eff-{idx}");
            store.register_transfer(
                &orig_tid,
                "65f100000000000000000088",
                "file",
                "queued",
                0,
                4096,
                None,
            );
            store.register_transfer(
                &eff_tid,
                "65f100000000000000000088",
                "file",
                "sending",
                512,
                4096,
                None,
            );
            let err_opt = (*terminal == "failed").then(|| "unexpected EOF".to_string());
            assert_eq!(
                store.update_transfer(&eff_tid, terminal, 512, 4096, err_opt),
                *terminal
            );

            // Attempt alias bind with non-terminal `"sending"` and inflated `bytes_sent: 4096`.
            let tok = store.bind_transfer_alias(
                &orig_tid,
                &eff_tid,
                "65f100000000000000000088",
                "file",
                "sending",
                4096,
                4096,
            );
            if *terminal == "cancelled" {
                assert!(tok.is_cancelled());
            }
            let snap = store.get_transfer(&eff_tid).unwrap();
            assert_eq!(
                snap.status, *terminal,
                "bind_transfer_alias MUST preserve existing terminal `{terminal}` at effective_tid"
            );
            assert_eq!(snap.bytes_sent, 512);
            if *terminal == "failed" {
                assert_eq!(snap.error.as_deref(), Some("unexpected EOF"));
            }

            // Same-ID bind (`register_transfer`) MUST ALSO preserve terminal fields verbatim!
            store.bind_transfer_alias(
                &eff_tid,
                &eff_tid,
                "65f100000000000000000088",
                "file",
                "sending",
                4096,
                8192,
            );
            let snap2 = store.get_transfer(&eff_tid).unwrap();
            assert_eq!(snap2.status, *terminal);
            assert_eq!(snap2.bytes_sent, 512);
            assert_eq!(snap2.bytes_total, 4096);
            if *terminal == "failed" {
                assert_eq!(snap2.error.as_deref(), Some("unexpected EOF"));
            }
        }

        // 2. If `original_tid` is already terminal (`failed`), binding a new alias inherits it!
        store.register_transfer(
            "tx-orig-failed",
            "65f100000000000000000088",
            "file",
            "failed",
            128,
            4096,
            Some("local read error".into()),
        );
        store.bind_transfer_alias(
            "tx-orig-failed",
            "tx-new-alias-from-failed",
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            4096,
        );
        let inherited = store.get_transfer("tx-new-alias-from-failed").unwrap();
        assert_eq!(inherited.status, "failed");
        assert_eq!(inherited.bytes_sent, 128);
        assert_eq!(inherited.error.as_deref(), Some("local read error"));
    }

    #[test]
    fn r5_p1_07_ws_accept_never_emits_sending_for_incoming_terminal_transfer() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("dl");
        fs::create_dir_all(&dl).unwrap();
        let store = MobileQuickDropStore::open(tmp.path());
        store
            .update_config(Some(dl.to_str().unwrap()), Some(false), None)
            .unwrap();

        let payload = b"hello-terminal-incoming";
        let sha = sha256_hex(payload);
        let b64 = B64.encode(payload);

        // Build incoming-only records in ALL 4 terminal states.
        // 1. rejected
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-inc-term-rejected",
            "is_own_device": false,
            "kind": "file",
            "file_name": "r.bin",
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": b64,
        }));
        store.reject_incoming("tx-inc-term-rejected");

        // 2. cancelled
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-inc-term-cancelled",
            "is_own_device": false,
            "kind": "file",
            "file_name": "c.bin",
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": b64,
        }));
        store.mark_cancelled("tx-inc-term-cancelled");

        // 3. failed
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-inc-term-failed",
            "is_own_device": false,
            "kind": "file",
            "file_name": "f.bin",
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": b64,
        }));
        assert_eq!(
            store.update_transfer(
                "tx-inc-term-failed",
                "failed",
                0,
                payload.len() as u64,
                Some("disk error".into()),
            ),
            "failed"
        );

        // 4. completed
        store.ingest_signal(&json!({
            "action": "offer",
            "transfer_id": "tx-inc-term-completed",
            "is_own_device": false,
            "kind": "file",
            "file_name": "ok.bin",
            "bytes_total": payload.len(),
            "sha256": sha,
            "inline_content_b64": b64,
        }));
        assert!(matches!(
            store.accept_incoming("tx-inc-term-completed"),
            AcceptIncomingOutcome::Materialized(_)
        ));

        for (tid, expected) in [
            ("tx-inc-term-rejected", "rejected"),
            ("tx-inc-term-cancelled", "cancelled"),
            ("tx-inc-term-failed", "failed"),
            ("tx-inc-term-completed", "completed"),
        ] {
            let out = store.ingest_signal(&json!({
                "action": "accept",
                "transfer_id": tid,
            }));
            assert!(
                out.event.is_none(),
                "late WS accept for incoming-only terminal `{expected}` MUST NOT emit sending; got {:?}",
                out.event
            );
            assert!(out.relay_status.is_none());
            assert!(out.resume_outgoing_transfer_id.is_none());
            assert_eq!(store.get_transfer(tid).unwrap().status, expected);
        }
    }

    #[test]
    fn r5_p1_07_auto_accept_inline_and_chunked_staging_preserve_concurrent_terminal_states() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("dl");
        fs::create_dir_all(&dl).unwrap();
        let store = Arc::new(MobileQuickDropStore::open(tmp.path()));
        store
            .update_config(Some(dl.to_str().unwrap()), Some(true), None)
            .unwrap();

        let payload = b"auto-accept-race-bytes";
        let valid_sha = sha256_hex(payload);
        let bad_sha = "0".repeat(64);
        let b64 = B64.encode(payload);

        // Site 3A & 3B: Auto-accept inline materialization (BOTH Ok and Err mat results)
        // racing against concurrent `rejected`, `failed`, `cancelled`, and `completed`.
        for (case_name, use_bad_sha, inject_terminal) in [
            ("inline-ok-vs-rejected", false, "rejected"),
            ("inline-ok-vs-failed", false, "failed"),
            ("inline-ok-vs-cancelled", false, "cancelled"),
            ("inline-ok-vs-completed", false, "completed"),
            ("inline-err-vs-rejected", true, "rejected"),
            ("inline-err-vs-failed", true, "failed"),
            ("inline-err-vs-cancelled", true, "cancelled"),
            ("inline-err-vs-completed", true, "completed"),
        ] {
            let tid = format!("tx-r5-{case_name}");
            let s_hook = Arc::clone(&store);
            let target_term = inject_terminal.to_string();
            let _guard = TestAfterUnlockedIoHookGuard::install(move |stage, hook_tid| {
                if stage == "inline" && hook_tid == tid {
                    match target_term.as_str() {
                        "rejected" => s_hook.reject_incoming(hook_tid),
                        "cancelled" => s_hook.mark_cancelled(hook_tid),
                        "failed" => {
                            s_hook.update_transfer(
                                hook_tid,
                                "failed",
                                0,
                                payload.len() as u64,
                                Some("concurrent failure".into()),
                            );
                        }
                        "completed" => {
                            let mut g = s_hook.inner.lock();
                            if let Some(inc) = g.incoming.get_mut(hook_tid) {
                                inc.request.status = "completed".to_string();
                                inc.bytes_received = payload.len() as u64;
                                inc.received_text = Some("already done".into());
                            }
                        }
                        _ => {}
                    }
                }
            });

            let out = store.ingest_signal(&json!({
                "action": "offer",
                "transfer_id": format!("tx-r5-{case_name}"),
                "is_own_device": true,
                "kind": "file",
                "file_name": format!("{case_name}.bin"),
                "bytes_total": payload.len(),
                "sha256": if use_bad_sha { &bad_sha } else { &valid_sha },
                "inline_content_b64": b64,
            }));
            let snap = store.get_transfer(&format!("tx-r5-{case_name}")).unwrap();
            assert_eq!(
                snap.status, inject_terminal,
                "{case_name}: concurrent terminal `{inject_terminal}` MUST NOT be overwritten"
            );
            assert!(
                out.relay_status.is_none(),
                "{case_name}: MUST NOT emit relay_status after concurrent terminal transition"
            );
            assert_eq!(out.event.unwrap()["status"], inject_terminal);
            if inject_terminal == "failed" {
                assert_eq!(snap.error.as_deref(), Some("concurrent failure"));
            }
            // Any materialized file from the losing race must have been cleaned up.
            assert!(
                !dl.join(format!("{case_name}.bin")).exists(),
                "{case_name}: losing race file MUST be removed"
            );
        }

        // Site 4A & 4B: Auto-accept chunked staging (BOTH Ok staging and Err invalid metadata)
        // racing against concurrent `rejected`, `failed`, `cancelled`, and `completed`.
        for (case_name, invalid_meta, inject_terminal) in [
            ("chunked-ok-vs-rejected", false, "rejected"),
            ("chunked-ok-vs-failed", false, "failed"),
            ("chunked-ok-vs-cancelled", false, "cancelled"),
            ("chunked-ok-vs-completed", false, "completed"),
            ("chunked-err-vs-rejected", true, "rejected"),
            ("chunked-err-vs-failed", true, "failed"),
            ("chunked-err-vs-cancelled", true, "cancelled"),
            ("chunked-err-vs-completed", true, "completed"),
        ] {
            let tid = format!("tx-r5-{case_name}");
            let s_hook = Arc::clone(&store);
            let target_term = inject_terminal.to_string();
            let _guard = TestAfterUnlockedIoHookGuard::install(move |stage, hook_tid| {
                if stage == "chunked_staging" && hook_tid == tid {
                    match target_term.as_str() {
                        "rejected" => s_hook.reject_incoming(hook_tid),
                        "cancelled" => s_hook.mark_cancelled(hook_tid),
                        "failed" => {
                            s_hook.update_transfer(
                                hook_tid,
                                "failed",
                                0,
                                2048,
                                Some("prior terminal failure".into()),
                            );
                        }
                        "completed" => {
                            let mut g = s_hook.inner.lock();
                            if let Some(inc) = g.incoming.get_mut(hook_tid) {
                                inc.request.status = "completed".to_string();
                                inc.bytes_received = 2048;
                                inc.received_text = Some("done".into());
                            }
                        }
                        _ => {}
                    }
                }
            });

            let mut offer = json!({
                "action": "offer",
                "transfer_id": format!("tx-r5-{case_name}"),
                "is_own_device": true,
                "kind": "file",
                "file_name": format!("{case_name}.bin"),
                "sha256": valid_sha,
                "chunked": true,
                "total_chunks": 2,
                "chunk_size": 1024,
            });
            if !invalid_meta {
                offer["bytes_total"] = json!(2048);
            }
            let out = store.ingest_signal(&offer);
            let snap = store.get_transfer(&format!("tx-r5-{case_name}")).unwrap();
            assert_eq!(
                snap.status, inject_terminal,
                "{case_name}: concurrent terminal `{inject_terminal}` MUST NOT be overwritten"
            );
            assert!(
                out.relay_status.is_none(),
                "{case_name}: MUST NOT emit relay_status after concurrent terminal transition"
            );
            assert_eq!(out.event.unwrap()["status"], inject_terminal);
            if inject_terminal == "failed" {
                assert_eq!(snap.error.as_deref(), Some("prior terminal failure"));
            }
        }

        // Zero leftover `.part` files!
        let leftover_parts: Vec<_> = fs::read_dir(&dl)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftover_parts.is_empty());
    }

    #[test]
    fn r5_p1_07_chunk_processing_preserves_concurrent_failed_and_completed_terminal_states() {
        let tmp = TempDir::new().unwrap();
        let dl = tmp.path().join("dl");
        fs::create_dir_all(&dl).unwrap();
        let store = Arc::new(MobileQuickDropStore::open(tmp.path()));
        store
            .update_config(Some(dl.to_str().unwrap()), Some(true), None)
            .unwrap();

        let c0 = vec![0x11u8; 512];
        let c1 = vec![0x22u8; 512];
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        let full_len = full.len() as u64;
        let c0_len = c0.len() as u64;
        let full_sha = sha256_hex(&full);

        // 1. InProgress chunk (chunk 0 of 2) racing against concurrent `failed` and `completed`.
        for (case_name, inject_terminal) in [
            ("chunk-inprog-vs-failed", "failed"),
            ("chunk-inprog-vs-completed", "completed"),
        ] {
            let tid = format!("tx-r5-{case_name}");
            store.ingest_signal(&json!({
                "action": "offer",
                "transfer_id": tid,
                "is_own_device": true,
                "kind": "file",
                "file_name": format!("{case_name}.bin"),
                "bytes_total": full_len,
                "sha256": full_sha,
                "chunked": true,
                "total_chunks": 2,
                "chunk_size": 512,
            }));

            let s_hook = Arc::clone(&store);
            let tid_c = tid.clone();
            let term = inject_terminal.to_string();
            let _guard = TestAfterUnlockedIoHookGuard::install(move |stage, hook_tid| {
                if stage == "chunk_after_io" && hook_tid == tid_c {
                    if term == "failed" {
                        s_hook.update_transfer(
                            hook_tid,
                            "failed",
                            0,
                            full_len,
                            Some("concurrent chunk failure".into()),
                        );
                    } else {
                        let mut g = s_hook.inner.lock();
                        if let Some(inc) = g.incoming.get_mut(hook_tid) {
                            inc.request.status = "completed".to_string();
                            inc.bytes_received = full_len;
                            inc.received_text = Some("done".into());
                        }
                    }
                }
            });

            let out = store.ingest_signal(&json!({
                "action": "chunk",
                "transfer_id": tid,
                "chunk_index": 0,
                "total_chunks": 2,
                "offset": 0,
                "chunk_sha256": sha256_hex(&c0),
                "chunk_b64": B64.encode(&c0),
            }));
            let snap = store.get_transfer(&tid).unwrap();
            assert_eq!(snap.status, inject_terminal);
            assert!(out.relay_status.is_none());
            assert_eq!(out.event.unwrap()["status"], inject_terminal);
            if inject_terminal == "failed" {
                assert_eq!(snap.error.as_deref(), Some("concurrent chunk failure"));
            }
        }

        // 2. Final completing chunk racing against concurrent `failed` (both before finalize
        //    and after finalize) and bad-chunk Err racing against concurrent `completed`!
        for (case_name, hook_stage, bad_chunk_sha, inject_terminal) in [
            ("chunk-final-pre-vs-failed", "chunk_before_finalize", false, "failed"),
            ("chunk-final-post-vs-failed", "chunk_after_io", false, "failed"),
            ("chunk-err-vs-completed", "chunk_after_io", true, "completed"),
            ("chunk-err-vs-failed", "chunk_after_io", true, "failed"),
        ] {
            let tid = format!("tx-r5-{case_name}");
            store.ingest_signal(&json!({
                "action": "offer",
                "transfer_id": tid,
                "is_own_device": true,
                "kind": "file",
                "file_name": format!("{case_name}.bin"),
                "bytes_total": c0_len,
                "sha256": sha256_hex(&c0),
                "chunked": true,
                "total_chunks": 1,
                "chunk_size": 512,
            }));

            let s_hook = Arc::clone(&store);
            let tid_c = tid.clone();
            let stage_c = hook_stage.to_string();
            let term = inject_terminal.to_string();
            let _guard = TestAfterUnlockedIoHookGuard::install(move |stage, hook_tid| {
                if stage == stage_c && hook_tid == tid_c {
                    if term == "failed" {
                        s_hook.update_transfer(
                            hook_tid,
                            "failed",
                            0,
                            c0_len,
                            Some("concurrent terminal failure".into()),
                        );
                    } else {
                        let mut g = s_hook.inner.lock();
                        if let Some(inc) = g.incoming.get_mut(hook_tid) {
                            inc.request.status = "completed".to_string();
                            inc.bytes_received = c0_len;
                            inc.received_text = Some("already completed".into());
                        }
                    }
                }
            });

            let out = store.ingest_signal(&json!({
                "action": "chunk",
                "transfer_id": tid,
                "chunk_index": 0,
                "total_chunks": 1,
                "offset": 0,
                "chunk_sha256": if bad_chunk_sha { "0".repeat(64) } else { sha256_hex(&c0) },
                "chunk_b64": B64.encode(&c0),
            }));
            let snap = store.get_transfer(&tid).unwrap();
            assert_eq!(
                snap.status, inject_terminal,
                "{case_name}: concurrent terminal `{inject_terminal}` MUST NOT be overwritten"
            );
            assert!(out.relay_status.is_none());
            assert_eq!(out.event.unwrap()["status"], inject_terminal);
            if inject_terminal == "failed" {
                assert_eq!(snap.error.as_deref(), Some("concurrent terminal failure"));
                assert!(
                    !dl.join(format!("{case_name}.bin")).exists(),
                    "{case_name}: failed transfer MUST NOT leave promoted file on disk"
                );
            }
        }

        let leftover_parts: Vec<_> = fs::read_dir(&dl)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftover_parts.is_empty());
    }

    #[test]
    fn r7_p1_07_bind_alias_terminal_and_capacity_eviction_signal_terminal_token() {
        let tmp = TempDir::new().unwrap();
        let store = MobileQuickDropStore::open(tmp.path());

        // 1. Binding original_tid onto an existing NON-TERMINAL effective_tid with a terminal
        //    status MUST signal BOTH effective's and original's terminal_token (and cancel_token
        //    when status == "cancelled").
        let orig_cancel = store.register_transfer("tx-orig-a", "dev-1", "file", "queued", 0, 100, None);
        let orig_term = store.terminal_token("tx-orig-a");
        store.register_transfer("tx-eff-a", "dev-1", "file", "queued", 0, 100, None);
        let eff_term = store.terminal_token("tx-eff-a");
        assert!(!orig_term.is_cancelled());
        assert!(!eff_term.is_cancelled());

        store.bind_transfer_alias("tx-orig-a", "tx-eff-a", "dev-1", "file", "rejected", 0, 100);
        assert!(eff_term.is_cancelled(), "effective terminal_token must fire");
        assert!(
            orig_term.is_cancelled(),
            "original terminal_token must also fire when binding onto existing non-terminal alias with terminal status"
        );
        assert!(!orig_cancel.is_cancelled());

        // Same check for `cancelled`: BOTH cancel_token and terminal_token on original must fire.
        let orig_cancel_b = store.register_transfer("tx-orig-b", "dev-1", "file", "queued", 0, 100, None);
        let orig_term_b = store.terminal_token("tx-orig-b");
        store.register_transfer("tx-eff-b", "dev-1", "file", "queued", 0, 100, None);
        store.bind_transfer_alias("tx-orig-b", "tx-eff-b", "dev-1", "file", "cancelled", 0, 100);
        assert!(orig_cancel_b.is_cancelled());
        assert!(orig_term_b.is_cancelled());

        // 2. Capacity eviction (`MAX_TRACKED_TRANSFERS = 128`) prefers evicting terminal entries
        //    first, and if all 128 entries are active, fires the evicted entry's `terminal_token`
        //    so no concurrent watcher can remain orphaned.
        let store2 = MobileQuickDropStore::open(tmp.path());
        store2.register_transfer("tx-active-oldest", "dev-1", "file", "queued", 0, 100, None);
        let active_oldest_term = store2.terminal_token("tx-active-oldest");
        store2.register_transfer("tx-term-victim", "dev-1", "file", "completed", 100, 100, None);
        for i in 0..(MAX_TRACKED_TRANSFERS - 2) {
            store2.register_transfer(&format!("tx-fill-{i}"), "dev-1", "file", "queued", 0, 100, None);
        }
        // Adding 1 more must evict `tx-term-victim`, NOT `tx-active-oldest`.
        store2.register_transfer("tx-overflow-1", "dev-1", "file", "queued", 0, 100, None);
        assert!(store2.get_transfer("tx-term-victim").is_none());
        assert!(store2.get_transfer("tx-active-oldest").is_some());
        assert!(!active_oldest_term.is_cancelled());

        // Now all 128 entries are active; inserting one more must evict an active entry and
        // fire its `terminal_token` immediately!
        let mut active_tokens: Vec<(String, TransferCancelToken)> = Vec::new();
        active_tokens.push(("tx-active-oldest".to_string(), active_oldest_term));
        for i in 0..(MAX_TRACKED_TRANSFERS - 2) {
            let id = format!("tx-fill-{i}");
            active_tokens.push((id.clone(), store2.terminal_token(&id)));
        }
        active_tokens.push(("tx-overflow-1".to_string(), store2.terminal_token("tx-overflow-1")));
        store2.register_transfer("tx-overflow-2", "dev-1", "file", "queued", 0, 100, None);
        let evicted_signalled = active_tokens
            .iter()
            .filter(|(id, tok)| store2.get_transfer(id).is_none() && tok.is_cancelled())
            .count();
        assert_eq!(
            evicted_signalled, 1,
            "evicting an active entry at capacity MUST signal its terminal_token"
        );

        // 3. `terminal_token()` fails closed (pre-signalled) for an absent/evicted ID, and
        //    `bind_transfer_alias` at capacity never evicts `original_tid` or terminates a
        //    surviving alias sharing the same watch channel (P1-07.2-B, P1-07.2-C).
        assert!(
            store2.terminal_token("tx-evicted-or-unknown").is_cancelled(),
            "terminal_token for an absent/evicted transfer MUST fail closed (pre-signalled)"
        );
        let store3 = MobileQuickDropStore::open(tmp.path());
        let (_orig_c, orig_t) =
            store3.register_transfer_tokens("tx-cap-orig", "dev-1", "file", "queued", 0, 100, None);
        for i in 0..(MAX_TRACKED_TRANSFERS - 1) {
            store3.register_transfer(&format!("tx-cap-fill-{i}"), "dev-1", "file", "queued", 0, 100, None);
        }
        store3.bind_transfer_alias("tx-cap-orig", "tx-cap-alias", "dev-1", "file", "sending", 0, 100);
        assert!(store3.get_transfer("tx-cap-alias").is_some());
        assert!(
            !orig_t.is_cancelled(),
            "binding an alias at capacity MUST NOT terminate the surviving alias's shared terminal_token"
        );
        assert!(
            !store3.terminal_token("tx-cap-alias").is_cancelled(),
            "surviving alias terminal_token MUST remain live while non-terminal"
        );
    }
}
