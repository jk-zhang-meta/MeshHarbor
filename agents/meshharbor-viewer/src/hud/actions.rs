// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! HUD control action dispatch, native OS file picker (`IFileOpenDialog` on Windows,
//! `NSOpenPanel` on macOS, `zenity`/`kdialog` on Linux), strict file-drop path safety
//! validation, and chunked file transfer progress state machine.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshharbor_rc_viewer_core::ScalingMode;
use meshharbor_rc_viewer_core::datachannels::{
    ControlOutMsg, FilesControlMsg, FilesInMsg, InputMsg, QualityPreset, ResolutionMode,
};
use meshharbor_rc_viewer_core::session::ViewerSessionHandle;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::hotkey_grab::HotkeyGrabController;
use crate::hud::layout::HudFileTransferBanner;

/// Hard file-size ceiling for drag-and-drop / picker transfers (2 GiB).
pub const MAX_TRANSFER_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Streaming read chunk size (64 KiB).
pub const FILE_TRANSFER_CHUNK_BYTES: usize = 64 * 1024;
/// Bounded wait for remote host `files:accepted` / `files:error` after `files:begin`.
const FILE_TRANSFER_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
/// Base wait for remote host `files:complete` / `files:error` after `files:end`
/// (extended dynamically by [`file_transfer_commit_timeout`] for large files).
const FILE_TRANSFER_COMMIT_BASE_TIMEOUT: Duration = Duration::from_secs(15);
/// Conservative disk-flush + SHA-256 verification rate assumed when computing commit deadline (20 MiB/s).
const FILE_TRANSFER_VERIFY_BYTES_PER_SEC: u64 = 20 * 1024 * 1024;
/// Upper bound on post-`files:end` finalization wait (10 minutes).
const FILE_TRANSFER_COMMIT_MAX_TIMEOUT: Duration = Duration::from_secs(600);
/// Duration to display completed/failed file transfer banner before auto-clearing.
pub const TRANSFER_DONE_TTL: Duration = Duration::from_secs(4);

/// Compute a size-aware post-`files:end` finalization deadline so multi-gigabyte uploads
/// do not falsely report failure while the host flushes and re-hashes staged data (P1-06).
pub fn file_transfer_commit_timeout(file_size_bytes: u64) -> Duration {
    let extra_secs = file_size_bytes / FILE_TRANSFER_VERIFY_BYTES_PER_SEC;
    FILE_TRANSFER_COMMIT_BASE_TIMEOUT
        .saturating_add(Duration::from_secs(extra_secs))
        .min(FILE_TRANSFER_COMMIT_MAX_TIMEOUT)
}

/// Generate a restart-unique, wire-safe (`[a-z0-9-]`) transfer ID so interrupted uploads
/// never collide with stale host `.meshharbor-partial/<id>` state after viewer restart (P1-02).
pub fn generate_transfer_id(seq: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u128(nanos);
    h1.write_u32(pid);
    h1.write_u64(seq);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h2.write_u128(nanos ^ 0xA5A5_5A5A_F0F0_0F0F);
    h2.write_u32(pid);
    format!("ft-{:016x}{:016x}", h1.finish(), h2.finish())
}

/// High-level actions emitted by [`crate::hud::HudController`] for the window loop to execute.
#[derive(Debug, Clone, PartialEq)]
pub enum HudAction {
    SelectMonitor(u8),
    SetQuality(QualityPreset),
    SetFps(u32),
    SetChroma444(bool),
    SetScaling(ScalingMode),
    SendSas,
    SetPrivacy { id: String, on: bool },
    SetHotkeyGrab(bool),
    SetAudioMuted(bool),
    SetAudioVolume(f32),
    OpenFilePicker,
    CancelFileTransfer,
    RetrySession,
    Disconnect,
}

/// Validated, symlink-safe regular local file ready for upload over `"files"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTransferFile {
    pub path: PathBuf,
    pub safe_name: String,
    pub size_bytes: u64,
    #[cfg(unix)]
    pub unix_dev_ino: (u64, u64),
}

/// Validate a dropped or picked file path fail-closed before reading or transmitting:
/// - Rejects empty paths and NUL bytes;
/// - Rejects symlinks (`symlink_metadata().file_type().is_symlink()`) to block symlink-redirect attacks;
/// - Rejects directories, FIFOs, sockets, and device nodes (regular files ONLY);
/// - Rejects files exceeding [`MAX_TRANSFER_FILE_BYTES`] (2 GiB);
/// - Sanitizes the filename stripping path separators, `..`, and control characters.
pub fn validate_transfer_file_path(path: &Path) -> Result<ValidatedTransferFile, String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err("invalid file path".to_string());
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot inspect file: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("symbolic links are not allowed for remote file transfer".to_string());
    }
    if !meta.file_type().is_file() {
        return Err("only regular files can be transferred".to_string());
    }
    let size_bytes = meta.len();
    if size_bytes > MAX_TRANSFER_FILE_BYTES {
        return Err(format!(
            "file exceeds {} MiB limit",
            MAX_TRANSFER_FILE_BYTES / (1024 * 1024)
        ));
    }

    let raw_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "file name must be valid UTF-8".to_string())?;
    let safe_name = sanitize_transfer_filename(raw_name)?;

    #[cfg(unix)]
    let unix_dev_ino = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };

    Ok(ValidatedTransferFile {
        path: path.to_path_buf(),
        safe_name,
        size_bytes,
        #[cfg(unix)]
        unix_dev_ino,
    })
}

/// Strip directory traversal segments, path separators, and ASCII control characters
/// from an uploaded file's display/wire basename.
pub fn sanitize_transfer_filename(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && c != '/' && c != '\\' && c != '\0')
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err("file name is empty or unsafe".to_string());
    }
    // Truncate cleanly on UTF-8 boundary to <= 255 bytes.
    let mut end = trimmed.len().min(255);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let out = trimmed[..end].to_string();
    if out.is_empty() {
        return Err("file name is empty after sanitization".to_string());
    }
    Ok(out)
}

/// Pluggable sink receiving framed [`FilesControlMsg`] JSON headers and 64 KiB binary chunks.
pub trait FileTransferSink: Send + Sync {
    /// Pre-begin hook subscribing to host `"files"` replies and pinning the active transport
    /// epoch BEFORE `files:begin` hits the wire (preventing missed errors or mid-upload transport swap).
    fn prepare_transfer(&self, _transfer_id: &str) -> Result<(), String> {
        Ok(())
    }
    fn send_control_json(&self, json: &str) -> Result<(), String>;
    fn send_control_json_with_cancel(
        &self,
        json: &str,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        self.send_control_json(json)
    }
    /// Wait for host `files:accepted` (or fail immediately on `files:error`) BEFORE streaming
    /// binary chunks so rejected uploads never waste bandwidth (P1-04).
    fn await_accepted(
        &self,
        _transfer_id: &str,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Non-blocking poll for asynchronous host `files:error` during chunk transmission (P1-04).
    fn poll_remote_error(&self, _transfer_id: &str) -> Result<(), String> {
        Ok(())
    }
    fn send_chunk(&self, transfer_id: &str, bytes: &[u8]) -> Result<(), String>;
    fn send_chunk_with_cancel(
        &self,
        transfer_id: &str,
        bytes: &[u8],
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        self.send_chunk(transfer_id, bytes)
    }
    /// Post-`files:end` confirmation hook waiting for host `files:complete`/`files:error`
    /// using a size-aware commit deadline (P1-06).
    fn await_completion(
        &self,
        _transfer_id: &str,
        _file_size_bytes: u64,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        Ok(())
    }
    /// Clear any per-transfer listener state on abort/cancel.
    fn finish_transfer(&self, _transfer_id: &str) {}
}

struct PendingSessionTransfer {
    id: String,
    pinned_epoch: (u64, u64),
    rx: Arc<tokio::sync::Mutex<tokio::sync::broadcast::Receiver<FilesInMsg>>>,
}

/// Real `rc-viewer-core` backed `"files"` WebRTC DataChannel / QUIC stream sink.
/// Enforces live `Permissions::FILES`, transport-epoch pinning (P1-03), pre-stream
/// `files:accepted` & mid-stream `files:error` monitoring (P1-04), immediate per-upload
/// cancellation propagation (P1-05), and size-aware `files:complete` confirmation (P1-06).
pub struct SessionFileTransferSink {
    session: Arc<ViewerSessionHandle>,
    rt_handle: tokio::runtime::Handle,
    cancel: CancellationToken,
    pending: Mutex<Option<PendingSessionTransfer>>,
}

impl SessionFileTransferSink {
    pub fn new(
        session: Arc<ViewerSessionHandle>,
        rt_handle: tokio::runtime::Handle,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            session,
            rt_handle,
            cancel,
            pending: Mutex::new(None),
        }
    }

    fn active_pinned_epoch(&self) -> Option<(u64, u64)> {
        self.pending.lock().as_ref().map(|p| p.pinned_epoch)
    }
}

impl FileTransferSink for SessionFileTransferSink {
    fn prepare_transfer(&self, transfer_id: &str) -> Result<(), String> {
        let Some(pinned_epoch) = self.session.active_transport_epoch() else {
            return Err("File transfer stream is not yet connected in this session".to_string());
        };
        let rx = Arc::new(tokio::sync::Mutex::new(
            self.session.subscribe_files_events(),
        ));
        *self.pending.lock() = Some(PendingSessionTransfer {
            id: transfer_id.to_string(),
            pinned_epoch,
            rx,
        });
        Ok(())
    }

    fn send_control_json(&self, json: &str) -> Result<(), String> {
        self.send_control_json_with_cancel(json, &self.cancel)
    }

    fn send_control_json_with_cancel(
        &self,
        json: &str,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if self.cancel.is_cancelled() || cancel.is_cancelled() {
            return Err("Cancelled".to_string());
        }
        let pinned_epoch = self.active_pinned_epoch();
        self.rt_handle
            .block_on(
                self.session
                    .send_files_control_pinned(pinned_epoch, json, cancel),
            )
            .map_err(|e| e.to_string())
    }

    fn await_accepted(
        &self,
        transfer_id: &str,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        let maybe_rx = {
            let guard = self.pending.lock();
            match guard.as_ref() {
                Some(p) if p.id == transfer_id => Some(p.rx.clone()),
                _ => None,
            }
        };
        let Some(rx_arc) = maybe_rx else {
            return Ok(());
        };
        let tid = transfer_id.to_string();
        let session_cancel = self.cancel.clone();
        let call_cancel = cancel.clone();
        self.rt_handle.block_on(async move {
            let mut rx = rx_arc.lock().await;
            let deadline = tokio::time::Instant::now() + FILE_TRANSFER_ACCEPT_TIMEOUT;
            loop {
                tokio::select! {
                    biased;
                    _ = session_cancel.cancelled() => return Err("Cancelled".to_string()),
                    _ = call_cancel.cancelled() => return Err("Cancelled".to_string()),
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err("Remote host did not accept file transfer in time".to_string());
                    }
                    recv = rx.recv() => match recv {
                        Ok(FilesInMsg::Accepted { id, .. }) if id == tid => return Ok(()),
                        Ok(FilesInMsg::Complete { id, .. }) if id == tid => return Ok(()),
                        Ok(FilesInMsg::Error { id, message })
                            if id.is_none() || id.as_deref() == Some(tid.as_str()) =>
                        {
                            return Err(message);
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            return Err("Remote file stream closed before transfer was accepted".to_string());
                        }
                    }
                }
            }
        })
    }

    fn poll_remote_error(&self, transfer_id: &str) -> Result<(), String> {
        let maybe_rx = {
            let guard = self.pending.lock();
            match guard.as_ref() {
                Some(p) if p.id == transfer_id => Some(p.rx.clone()),
                _ => None,
            }
        };
        let Some(rx_arc) = maybe_rx else {
            return Ok(());
        };
        let Ok(mut rx) = rx_arc.try_lock() else {
            return Ok(());
        };
        loop {
            match rx.try_recv() {
                Ok(FilesInMsg::Error { id, message })
                    if id.is_none() || id.as_deref() == Some(transfer_id) =>
                {
                    return Err(message);
                }
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => return Ok(()),
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                    return Err("Remote file stream closed during transfer".to_string());
                }
            }
        }
    }

    fn send_chunk(&self, transfer_id: &str, bytes: &[u8]) -> Result<(), String> {
        self.send_chunk_with_cancel(transfer_id, bytes, &self.cancel)
    }

    fn send_chunk_with_cancel(
        &self,
        _transfer_id: &str,
        bytes: &[u8],
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        if self.cancel.is_cancelled() || cancel.is_cancelled() {
            return Err("Cancelled".to_string());
        }
        let pinned_epoch = self.active_pinned_epoch();
        self.rt_handle
            .block_on(
                self.session
                    .send_files_chunk_pinned(pinned_epoch, bytes, cancel),
            )
            .map_err(|e| e.to_string())
    }

    fn await_completion(
        &self,
        transfer_id: &str,
        file_size_bytes: u64,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        let maybe_rx = {
            let mut guard = self.pending.lock();
            match guard.take() {
                Some(p) if p.id == transfer_id => Some(p.rx),
                other => {
                    *guard = other;
                    None
                }
            }
        };
        let Some(rx_arc) = maybe_rx else {
            return Ok(());
        };
        let tid = transfer_id.to_string();
        let session_cancel = self.cancel.clone();
        let call_cancel = cancel.clone();
        let commit_timeout = file_transfer_commit_timeout(file_size_bytes);
        self.rt_handle.block_on(async move {
            let mut rx = rx_arc.lock().await;
            let deadline = tokio::time::Instant::now() + commit_timeout;
            loop {
                tokio::select! {
                    biased;
                    _ = session_cancel.cancelled() => return Err("Cancelled".to_string()),
                    _ = call_cancel.cancelled() => {
                        return Err(
                            "Cancelled locally while host was finalizing upload".to_string(),
                        );
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        return Err(
                            "Upload transmitted; host finalization confirmation timed out (verify target folder before retrying)"
                                .to_string(),
                        );
                    }
                    recv = rx.recv() => match recv {
                        Ok(FilesInMsg::Complete { id, .. }) if id == tid => return Ok(()),
                        Ok(FilesInMsg::Error { id, message })
                            if id.is_none() || id.as_deref() == Some(tid.as_str()) =>
                        {
                            return Err(message);
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            return Err("Remote file stream closed before completion".to_string());
                        }
                    }
                }
            }
        })
    }

    fn finish_transfer(&self, transfer_id: &str) {
        let mut guard = self.pending.lock();
        if guard.as_ref().is_some_and(|p| p.id == transfer_id) {
            *guard = None;
        }
    }
}

/// Offline/test default sink used when no live [`ViewerSessionHandle`] is attached.
#[derive(Default)]
pub struct UnavailableSessionFileSink;

impl FileTransferSink for UnavailableSessionFileSink {
    fn send_control_json(&self, _json: &str) -> Result<(), String> {
        Err("File transfer stream is not yet connected in this session".to_string())
    }

    fn send_chunk(&self, _transfer_id: &str, _bytes: &[u8]) -> Result<(), String> {
        Err("File transfer stream is not yet connected in this session".to_string())
    }
}

type FilePickerRx = std_mpsc::Receiver<Result<Vec<PathBuf>, String>>;

/// Non-blocking native OS file picker wrapper polled from the UI event loop so launching
/// `IFileOpenDialog` (Windows), `NSOpenPanel` `NSModalSession` (macOS), or
/// `zenity`/`kdialog` (Linux) NEVER freezes video rendering or parent-death exit!
#[derive(Default)]
pub struct AsyncFilePicker {
    in_progress: AtomicBool,
    #[cfg(not(target_os = "macos"))]
    pending: Mutex<Option<FilePickerRx>>,
    #[cfg(target_os = "macos")]
    macos_session: Mutex<Option<macos_file_dialog::ActiveMacOsFilePicker>>,
}

impl AsyncFilePicker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Launch the platform file picker asynchronously (no-op error if one is already open).
    pub fn open(&self, cancel: CancellationToken) -> Result<(), String> {
        if cancel.is_cancelled() {
            return Ok(());
        }
        if self
            .in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("File picker is already open".to_string());
        }

        #[cfg(target_os = "macos")]
        {
            match macos_file_dialog::ActiveMacOsFilePicker::start(cancel) {
                Ok(session) => {
                    *self.macos_session.lock() = Some(session);
                    return Ok(());
                }
                Err(err) => {
                    self.in_progress.store(false, Ordering::Release);
                    return Err(err);
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let (tx, rx) = std_mpsc::sync_channel(1);
            match std::thread::Builder::new()
                .name("mh-viewer-file-picker".to_string())
                .spawn(move || {
                    let res = pick_native_files_cancelable(cancel);
                    let _ = tx.try_send(res);
                }) {
                Ok(_) => {
                    *self.pending.lock() = Some(rx);
                    Ok(())
                }
                Err(e) => {
                    self.in_progress.store(false, Ordering::Release);
                    Err(format!("failed to open file picker: {e}"))
                }
            }
        }
    }

    /// Non-blocking poll invoked each UI tick to retrieve picked file paths when ready
    /// (and immediately dismiss any open macOS modal panel on parent-death cancellation!).
    pub fn try_poll(&self) -> Option<Result<Vec<PathBuf>, String>> {
        #[cfg(target_os = "macos")]
        {
            let mut active = self.macos_session.lock().take()?;
            match active.poll_step() {
                macos_file_dialog::MacOsPickerStep::StillOpen => {
                    *self.macos_session.lock() = Some(active);
                    return None;
                }
                macos_file_dialog::MacOsPickerStep::Finished(res) => {
                    self.in_progress.store(false, Ordering::Release);
                    return Some(res);
                }
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let mut guard = self.pending.lock();
            let rx = guard.as_ref()?;
            match rx.try_recv() {
                Ok(res) => {
                    *guard = None;
                    self.in_progress.store(false, Ordering::Release);
                    Some(res)
                }
                Err(std_mpsc::TryRecvError::Empty) => None,
                Err(std_mpsc::TryRecvError::Disconnected) => {
                    *guard = None;
                    self.in_progress.store(false, Ordering::Release);
                    None
                }
            }
        }
    }
}

struct ActiveTransferState {
    filename: String,
    total_bytes: AtomicU64,
    bytes_sent: AtomicU64,
    done: AtomicBool,
    cancelled: AtomicBool,
    finalizing: AtomicBool,
    transfer_cancel: CancellationToken,
    finished_at: Mutex<Option<Instant>>,
    error: Mutex<Option<String>>,
}

impl ActiveTransferState {
    fn finish(&self, err: Option<String>) {
        if let Some(e) = err {
            *self.error.lock() = Some(e);
        }
        *self.finished_at.lock() = Some(Instant::now());
        self.done.store(true, Ordering::Release);
    }
}

/// Manages validated drag-and-drop & file-picker uploads with inline HUD progress tracking.
pub struct FileTransferManager {
    sink: Arc<dyn FileTransferSink>,
    active: Arc<Mutex<Option<Arc<ActiveTransferState>>>>,
    next_id: AtomicU64,
}

impl Default for FileTransferManager {
    fn default() -> Self {
        Self::new(Arc::new(UnavailableSessionFileSink))
    }
}

impl FileTransferManager {
    pub fn new(sink: Arc<dyn FileTransferSink>) -> Self {
        Self {
            sink,
            active: Arc::new(Mutex::new(None)),
            next_id: AtomicU64::new(1),
        }
    }

    /// Enqueue a local file for validated streaming upload (rejecting unsafe/non-regular
    /// paths and refusing to clobber an active in-progress transfer).
    pub fn start_upload(
        &self,
        path: &Path,
        cancel: CancellationToken,
        rt_handle: &tokio::runtime::Handle,
    ) -> Result<(), String> {
        let validated = validate_transfer_file_path(path)?;
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let transfer_id = generate_transfer_id(seq);
        let transfer_cancel = cancel.child_token();
        let state = Arc::new(ActiveTransferState {
            filename: validated.safe_name.clone(),
            total_bytes: AtomicU64::new(validated.size_bytes),
            bytes_sent: AtomicU64::new(0),
            done: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            finalizing: AtomicBool::new(false),
            transfer_cancel: transfer_cancel.clone(),
            finished_at: Mutex::new(None),
            error: Mutex::new(None),
        });
        {
            let mut active = self.active.lock();
            if active
                .as_ref()
                .is_some_and(|st| !st.done.load(Ordering::Acquire))
            {
                return Err("A file transfer is already in progress".to_string());
            }
            *active = Some(state.clone());
        }

        let sink = self.sink.clone();
        rt_handle.spawn_blocking(move || {
            let emit_best_effort_cancel = |sink: &Arc<dyn FileTransferSink>, tid: &str| {
                if let Ok(cancel_json) = serde_json::to_string(&FilesControlMsg::Cancel {
                    id: tid.to_string(),
                }) {
                    // Use the parent session token (NOT the cancelled per-upload token!)
                    // so `files:cancel` still gets delivered on user-triggered Cancel.
                    let _ = sink.send_control_json_with_cancel(&cancel_json, &cancel);
                }
            };

            if state.cancelled.load(Ordering::Acquire) || transfer_cancel.is_cancelled() {
                state.finish(Some("Cancelled".to_string()));
                return;
            }
            // Open & perform post-open TOCTOU verification BEFORE sending any remote header
            // so a failed open or symlink swap NEVER sends an orphan `files:begin` header!
            let mut file = match fs::File::open(&validated.path) {
                Ok(f) => f,
                Err(e) => {
                    state.finish(Some(format!("open failed: {e}")));
                    return;
                }
            };
            let opened_meta = match file.metadata() {
                Ok(m) => m,
                Err(e) => {
                    state.finish(Some(format!("stat failed: {e}")));
                    return;
                }
            };
            if !opened_meta.file_type().is_file() || opened_meta.len() > MAX_TRANSFER_FILE_BYTES {
                state.finish(Some("file changed unsafely before open".to_string()));
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (opened_meta.dev(), opened_meta.ino()) != validated.unix_dev_ino {
                    state.finish(Some(
                        "file identity changed before open (TOCTOU guard)".to_string(),
                    ));
                    return;
                }
            }
            let expected_bytes = opened_meta.len().min(MAX_TRANSFER_FILE_BYTES);
            state.total_bytes.store(expected_bytes, Ordering::Release);

            if let Err(e) = sink.prepare_transfer(&transfer_id) {
                state.finish(Some(e));
                return;
            }
            let header = FilesControlMsg::Begin {
                id: transfer_id.clone(),
                name: validated.safe_name.clone(),
                size: expected_bytes,
                mime: None,
            };
            let json = match serde_json::to_string(&header) {
                Ok(j) => j,
                Err(e) => {
                    sink.finish_transfer(&transfer_id);
                    state.finish(Some(format!("encode header failed: {e}")));
                    return;
                }
            };
            if let Err(e) = sink.send_control_json_with_cancel(&json, &transfer_cancel) {
                sink.finish_transfer(&transfer_id);
                state.finish(Some(if state.cancelled.load(Ordering::Acquire) {
                    "Cancelled".to_string()
                } else {
                    e
                }));
                return;
            }
            // P1-04: Wait for host `files:accepted` (or immediate `files:error`) BEFORE
            // streaming binary chunks so rejected uploads abort immediately.
            if let Err(e) = sink.await_accepted(&transfer_id, &transfer_cancel) {
                if state.cancelled.load(Ordering::Acquire) || transfer_cancel.is_cancelled() {
                    emit_best_effort_cancel(&sink, &transfer_id);
                }
                sink.finish_transfer(&transfer_id);
                state.finish(Some(if state.cancelled.load(Ordering::Acquire) {
                    "Cancelled".to_string()
                } else {
                    e
                }));
                return;
            }

            let mut hasher = Sha256::new();
            let mut total_read = 0u64;
            let mut buf = vec![0u8; FILE_TRANSFER_CHUNK_BYTES];
            loop {
                if state.cancelled.load(Ordering::Acquire) || transfer_cancel.is_cancelled() {
                    emit_best_effort_cancel(&sink, &transfer_id);
                    sink.finish_transfer(&transfer_id);
                    state.finish(Some("Cancelled".to_string()));
                    return;
                }
                if let Err(e) = sink.poll_remote_error(&transfer_id) {
                    sink.finish_transfer(&transfer_id);
                    state.finish(Some(e));
                    return;
                }
                let remaining = expected_bytes.saturating_sub(total_read);
                if remaining == 0 {
                    break;
                }
                let read_cap = (remaining as usize).min(buf.len());
                match file.read(&mut buf[..read_cap]) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) =
                            sink.send_chunk_with_cancel(&transfer_id, &buf[..n], &transfer_cancel)
                        {
                            emit_best_effort_cancel(&sink, &transfer_id);
                            sink.finish_transfer(&transfer_id);
                            state.finish(Some(if state.cancelled.load(Ordering::Acquire) {
                                "Cancelled".to_string()
                            } else {
                                e
                            }));
                            return;
                        }
                        hasher.update(&buf[..n]);
                        total_read = total_read.saturating_add(n as u64);
                        state.bytes_sent.fetch_add(n as u64, Ordering::Release);
                    }
                    Err(e) => {
                        emit_best_effort_cancel(&sink, &transfer_id);
                        sink.finish_transfer(&transfer_id);
                        state.finish(Some(format!("read error: {e}")));
                        return;
                    }
                }
            }
            if total_read != expected_bytes {
                emit_best_effort_cancel(&sink, &transfer_id);
                sink.finish_transfer(&transfer_id);
                state.finish(Some("file truncated during transfer".to_string()));
                return;
            }
            if state.cancelled.load(Ordering::Acquire) || transfer_cancel.is_cancelled() {
                emit_best_effort_cancel(&sink, &transfer_id);
                sink.finish_transfer(&transfer_id);
                state.finish(Some("Cancelled".to_string()));
                return;
            }
            let sha256_hex: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let end_json = match serde_json::to_string(&FilesControlMsg::End {
                id: transfer_id.clone(),
                sha256: Some(sha256_hex),
            }) {
                Ok(j) => j,
                Err(e) => {
                    sink.finish_transfer(&transfer_id);
                    state.finish(Some(format!("encode end failed: {e}")));
                    return;
                }
            };
            // Transition explicitly into finalizing state once `files:end` is transmitted (P1-05).
            state.finalizing.store(true, Ordering::Release);
            if let Err(e) = sink.send_control_json_with_cancel(&end_json, &transfer_cancel) {
                sink.finish_transfer(&transfer_id);
                state.finish(Some(e));
                return;
            }
            if let Err(e) = sink.await_completion(&transfer_id, expected_bytes, &transfer_cancel) {
                sink.finish_transfer(&transfer_id);
                state.finish(Some(e));
                return;
            }
            sink.finish_transfer(&transfer_id);
            state.finish(None);
        });
        Ok(())
    }

    pub fn cancel_active(&self) {
        if let Some(st) = self.active.lock().as_ref() {
            st.cancelled.store(true, Ordering::Release);
            st.transfer_cancel.cancel();
        }
    }

    /// Snapshot current inline transfer progress banner, automatically clearing finished
    /// transfers once [`TRANSFER_DONE_TTL`] elapses so HUD auto-hide resumes cleanly.
    pub fn snapshot_banner(&self, now: Instant) -> Option<HudFileTransferBanner> {
        let mut guard = self.active.lock();
        let st = guard.as_ref()?.clone();
        let done = st.done.load(Ordering::Acquire);
        let finished_at = *st.finished_at.lock();
        if done
            && let Some(fin) = finished_at
            && now.saturating_duration_since(fin) >= TRANSFER_DONE_TTL
        {
            *guard = None;
            return None;
        }
        Some(HudFileTransferBanner {
            filename: st.filename.clone(),
            bytes_sent: st.bytes_sent.load(Ordering::Acquire),
            total_bytes: st.total_bytes.load(Ordering::Acquire),
            done,
            error: st.error.lock().clone(),
        })
    }
}

/// Apply one [`HudAction`] to the active session, presenter scaling mode, hotkey grabber,
/// audio controller, file transfer manager, or cancellation token.
#[allow(clippy::too_many_arguments)]
pub fn apply_hud_action(
    action: HudAction,
    session_handle: &Arc<ViewerSessionHandle>,
    hotkey_grab: &mut HotkeyGrabController,
    file_transfers: &FileTransferManager,
    file_picker: &AsyncFilePicker,
    window_size: (u32, u32),
    on_scaling_changed: impl FnOnce(ScalingMode),
    on_hint: impl FnOnce(String),
    cancel: &CancellationToken,
    rt_handle: &tokio::runtime::Handle,
) {
    match action {
        HudAction::SelectMonitor(mon) => {
            session_handle.set_monitor(mon);
        }
        HudAction::SetQuality(q) => {
            session_handle.enqueue_control(ControlOutMsg::Quality(q));
        }
        HudAction::SetFps(fps) => {
            session_handle.enqueue_control(ControlOutMsg::Fps(fps));
        }
        HudAction::SetChroma444(enable) => {
            if enable {
                session_handle.set_codec_pref("vp9", Some("444".to_string()));
            } else {
                session_handle.set_codec_pref("h264", Some("420".to_string()));
            }
        }
        HudAction::SetScaling(mode) => {
            on_scaling_changed(mode);
            match mode {
                ScalingMode::MatchDisplay => {
                    session_handle.enqueue_control(ControlOutMsg::DisplayMatch {
                        enable: true,
                        width: Some(window_size.0),
                        height: Some(window_size.1),
                    });
                }
                ScalingMode::Fit => {
                    session_handle.enqueue_control(ControlOutMsg::DisplayMatch {
                        enable: false,
                        width: None,
                        height: None,
                    });
                    session_handle.enqueue_control(ControlOutMsg::Resolution {
                        mode: ResolutionMode::Fit,
                        width: Some(window_size.0),
                        height: Some(window_size.1),
                    });
                }
                ScalingMode::OneToOne => {
                    session_handle.enqueue_control(ControlOutMsg::DisplayMatch {
                        enable: false,
                        width: None,
                        height: None,
                    });
                    session_handle.enqueue_control(ControlOutMsg::Resolution {
                        mode: ResolutionMode::Original,
                        width: None,
                        height: None,
                    });
                }
            }
        }
        HudAction::SendSas => {
            let h = session_handle.clone();
            rt_handle.spawn(async move {
                let _ = h.send_input(&InputMsg::Sas).await;
            });
        }
        HudAction::SetPrivacy { id, on } => {
            session_handle.set_privacy(id, on);
        }
        HudAction::SetHotkeyGrab(enable) => {
            let active = hotkey_grab.set_enabled(enable);
            if active {
                on_hint(format!(
                    "System shortcuts captured · Press {} to release",
                    hotkey_grab.escape_label()
                ));
            }
        }
        HudAction::SetAudioMuted(muted) => {
            session_handle.audio_controller().set_muted(muted);
            session_handle.set_audio_enabled(!muted);
        }
        HudAction::SetAudioVolume(vol) => {
            let ctrl = session_handle.audio_controller();
            ctrl.set_volume(vol);
            if vol > 0.0 && ctrl.is_muted() {
                ctrl.set_muted(false);
                session_handle.set_audio_enabled(true);
            }
        }
        HudAction::OpenFilePicker => {
            if let Err(err) = file_picker.open(cancel.clone()) {
                on_hint(err);
            }
        }
        HudAction::CancelFileTransfer => {
            file_transfers.cancel_active();
        }
        HudAction::RetrySession => {}
        HudAction::Disconnect => {
            session_handle.notify_focus_lost();
            cancel.cancel();
        }
    }
}

/// Open the platform-native OS file dialog (`IFileOpenDialog` on Windows, cancel-aware
/// `zenity`/`kdialog` on Linux; macOS uses non-blocking [`AsyncFilePicker`] `NSModalSession`).
#[cfg(not(target_os = "macos"))]
pub fn pick_native_files_cancelable(cancel: CancellationToken) -> Result<Vec<PathBuf>, String> {
    #[cfg(target_os = "windows")]
    {
        if cancel.is_cancelled() {
            return Ok(Vec::new());
        }
        win32_file_dialog::pick_files()
    }
    #[cfg(target_os = "linux")]
    {
        linux_file_dialog::pick_files(cancel)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = cancel;
        Err("File picker not available on this platform".to_string())
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Windows `IFileOpenDialog` COM Implementation (`ole32.dll`, zero extra crates)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
mod win32_file_dialog {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const CLSID_FILE_OPEN_DIALOG: Guid = Guid {
        data1: 0xDC1C_5A9C,
        data2: 0xE88A,
        data3: 0x4DDE,
        data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
    };
    const IID_IFILE_OPEN_DIALOG: Guid = Guid {
        data1: 0xD57C_7288,
        data2: 0xD4AD,
        data3: 0x4768,
        data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
    };
    const CLSCTX_INPROC_SERVER: u32 = 1;
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
    const FOS_FILEMUSTEXIST: u32 = 0x0000_1000;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    type FnCoInitEx = unsafe extern "system" fn(*const c_void, u32) -> i32;
    type FnCoUninit = unsafe extern "system" fn();
    type FnCoCreateInstance =
        unsafe extern "system" fn(*const Guid, *mut c_void, u32, *const Guid, *mut *mut c_void) -> i32;
    type FnCoTaskMemFree = unsafe extern "system" fn(*mut c_void);

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface: *const c_void,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IFileDialogVtbl {
        base: IUnknownVtbl,
        show: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
        set_file_types: *const c_void,
        set_file_type_index: *const c_void,
        get_file_type_index: *const c_void,
        advise: *const c_void,
        unadvise: *const c_void,
        set_options: unsafe extern "system" fn(*mut c_void, u32) -> i32,
        get_options: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
        set_default_folder: *const c_void,
        set_folder: *const c_void,
        get_folder: *const c_void,
        get_current_selection: *const c_void,
        set_file_name: *const c_void,
        get_file_name: *const c_void,
        set_title: *const c_void,
        set_ok_button_label: *const c_void,
        set_file_name_label: *const c_void,
        get_result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    }

    #[repr(C)]
    struct IShellItemVtbl {
        base: IUnknownVtbl,
        bind_to_handler: *const c_void,
        get_parent: *const c_void,
        get_display_name: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32,
    }

    pub fn pick_files() -> Result<Vec<PathBuf>, String> {
        unsafe {
            let ole32 = LoadLibraryA(c"ole32.dll".as_ptr() as *const u8);
            if ole32.is_null() {
                return Err("Failed to load ole32.dll for Windows file dialog".into());
            }
            let co_init: FnCoInitEx = std::mem::transmute(
                GetProcAddress(ole32, c"CoInitializeEx".as_ptr() as *const u8)
                    .ok_or_else(|| "CoInitializeEx missing".to_string())?,
            );
            let co_uninit: FnCoUninit = std::mem::transmute(
                GetProcAddress(ole32, c"CoUninitialize".as_ptr() as *const u8)
                    .ok_or_else(|| "CoUninitialize missing".to_string())?,
            );
            let co_create: FnCoCreateInstance = std::mem::transmute(
                GetProcAddress(ole32, c"CoCreateInstance".as_ptr() as *const u8)
                    .ok_or_else(|| "CoCreateInstance missing".to_string())?,
            );
            let co_free: FnCoTaskMemFree = std::mem::transmute(
                GetProcAddress(ole32, c"CoTaskMemFree".as_ptr() as *const u8)
                    .ok_or_else(|| "CoTaskMemFree missing".to_string())?,
            );

            let hr_init = co_init(std::ptr::null(), COINIT_APARTMENTTHREADED);
            let need_uninit = hr_init >= 0;

            let mut dialog: *mut c_void = std::ptr::null_mut();
            let hr = co_create(
                &CLSID_FILE_OPEN_DIALOG,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IFILE_OPEN_DIALOG,
                &mut dialog,
            );
            if hr < 0 || dialog.is_null() {
                if need_uninit {
                    co_uninit();
                }
                return Err(format!("IFileOpenDialog creation failed (0x{:08x})", hr as u32));
            }

            let vtbl = *(dialog as *const *const IFileDialogVtbl);
            let mut opts = 0u32;
            let _ = ((*vtbl).get_options)(dialog, &mut opts);
            let _ = ((*vtbl).set_options)(dialog, opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST);

            let mut out = Vec::new();
            let hr_show = ((*vtbl).show)(dialog, std::ptr::null_mut());
            if hr_show >= 0 {
                let mut item: *mut c_void = std::ptr::null_mut();
                if ((*vtbl).get_result)(dialog, &mut item) >= 0 && !item.is_null() {
                    let item_vtbl = *(item as *const *const IShellItemVtbl);
                    let mut wide_ptr: *mut u16 = std::ptr::null_mut();
                    if ((*item_vtbl).get_display_name)(item, SIGDN_FILESYSPATH, &mut wide_ptr) >= 0
                        && !wide_ptr.is_null()
                    {
                        let mut len = 0usize;
                        while *wide_ptr.add(len) != 0 {
                            len += 1;
                        }
                        let slice = std::slice::from_raw_parts(wide_ptr, len);
                        let s = String::from_utf16_lossy(slice);
                        if !s.is_empty() {
                            out.push(PathBuf::from(s));
                        }
                        co_free(wide_ptr as *mut c_void);
                    }
                    ((*item_vtbl).base.release)(item);
                }
            }

            ((*vtbl).base.release)(dialog);
            if need_uninit {
                co_uninit();
            }
            Ok(out)
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// macOS Non-Blocking `NSOpenPanel` (`NSModalSession`, cancelable within 1 tick!)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
mod macos_file_dialog {
    use std::ffi::c_void;
    use std::path::PathBuf;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{MainThreadMarker, msg_send};
    use objc2_app_kit::NSApplication;
    use objc2_foundation::{NSArray, NSURL};
    use tokio_util::sync::CancellationToken;

    /// AppKit `NSModalResponseContinue` (-1002) and `NSModalResponseOK` (1).
    const NS_MODAL_RESPONSE_CONTINUE: isize = -1002;
    const NS_MODAL_RESPONSE_OK: isize = 1;

    pub enum MacOsPickerStep {
        StillOpen,
        Finished(Result<Vec<PathBuf>, String>),
    }

    /// Non-blocking AppKit `NSOpenPanel` modal session driven from the main-thread UI loop:
    /// - Never blocks video presentation or parent-death shutdown;
    /// - Calling `poll_step()` checks `cancel.is_cancelled()` FIRST and immediately ends
    ///   the modal session & closes the panel on parent EOF!
    pub struct ActiveMacOsFilePicker {
        app: Retained<NSApplication>,
        panel: Retained<AnyObject>,
        session: *mut c_void,
        cancel: CancellationToken,
    }

    impl ActiveMacOsFilePicker {
        pub fn start(cancel: CancellationToken) -> Result<Self, String> {
            let Some(mtm) = MainThreadMarker::new() else {
                return Err("NSOpenPanel must run on the main thread".to_string());
            };
            let Some(cls) = AnyClass::get(c"NSOpenPanel") else {
                return Err("AppKit NSOpenPanel class unavailable".to_string());
            };
            unsafe {
                let panel: Option<Retained<AnyObject>> = msg_send![cls, openPanel];
                let Some(panel) = panel else {
                    return Err("Failed to create NSOpenPanel".to_string());
                };
                let _: () = msg_send![&*panel, setCanChooseFiles: true];
                let _: () = msg_send![&*panel, setCanChooseDirectories: false];
                let _: () = msg_send![&*panel, setAllowsMultipleSelection: false];
                let app = NSApplication::sharedApplication(mtm);
                let session: *mut c_void =
                    msg_send![&*app, beginModalSessionForWindow: &*panel];
                if session.is_null() {
                    let _: () = msg_send![&*panel, close];
                    return Err("Failed to begin NSOpenPanel modal session".to_string());
                }
                Ok(Self {
                    app,
                    panel,
                    session,
                    cancel,
                })
            }
        }

        pub fn poll_step(&mut self) -> MacOsPickerStep {
            if self.session.is_null() {
                return MacOsPickerStep::Finished(Ok(Vec::new()));
            }
            if self.cancel.is_cancelled() {
                self.teardown_session();
                return MacOsPickerStep::Finished(Ok(Vec::new()));
            }
            let resp: isize = unsafe { msg_send![&*self.app, runModalSession: self.session] };
            if resp == NS_MODAL_RESPONSE_CONTINUE {
                return MacOsPickerStep::StillOpen;
            }
            let mut out = Vec::new();
            if resp == NS_MODAL_RESPONSE_OK {
                let urls: Retained<NSArray<NSURL>> = unsafe { msg_send![&*self.panel, URLs] };
                for url in urls.iter() {
                    if let Some(path) = url.path() {
                        let s = path.to_string();
                        if !s.is_empty() {
                            out.push(PathBuf::from(s));
                        }
                    }
                }
            }
            self.teardown_session();
            MacOsPickerStep::Finished(Ok(out))
        }

        fn teardown_session(&mut self) {
            if !self.session.is_null() {
                let sess = self.session;
                self.session = std::ptr::null_mut();
                unsafe {
                    let _: () = msg_send![&*self.app, endModalSession: sess];
                    let _: () = msg_send![&*self.panel, orderOut: std::ptr::null::<AnyObject>()];
                    let _: () = msg_send![&*self.panel, close];
                }
            }
        }
    }

    impl Drop for ActiveMacOsFilePicker {
        fn drop(&mut self) {
            self.teardown_session();
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Linux Fallback File Picker (`zenity` / `kdialog`)
// ────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod linux_file_dialog {
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    fn run_cancelable_picker(
        program: &str,
        args: &[&str],
        cancel: &CancellationToken,
    ) -> std::io::Result<Vec<PathBuf>> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdout = child.stdout.take();
        loop {
            if cancel.is_cancelled() {
                let _ = child.kill();
                let _ = child.wait();
                return Ok(Vec::new());
            }
            match child.try_wait()? {
                Some(status) => {
                    if !status.success() {
                        return Ok(Vec::new());
                    }
                    let mut buf = String::new();
                    if let Some(ref mut out) = stdout {
                        let _ = out.read_to_string(&mut buf);
                    }
                    // Strip ONLY the single trailing newline emitted by zenity/kdialog,
                    // preserving any literal trailing whitespace or characters in the path!
                    let s = buf.strip_suffix('\n').unwrap_or(&buf).to_string();
                    if s.is_empty() {
                        return Ok(Vec::new());
                    }
                    return Ok(vec![PathBuf::from(s)]);
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    pub fn pick_files(cancel: CancellationToken) -> Result<Vec<PathBuf>, String> {
        match run_cancelable_picker(
            "zenity",
            &["--file-selection", "--title=Send File to Remote Host"],
            &cancel,
        ) {
            Ok(paths) => return Ok(paths),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("zenity failed: {e}")),
        }
        match run_cancelable_picker("kdialog", &["--getopenfilename"], &cancel) {
            Ok(paths) => return Ok(paths),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("kdialog failed: {e}")),
        }
        Err("Drag and drop a file onto the window to transfer".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn file_drop_path_validation_rejects_symlinks_dirs_and_traversal_and_sanitizes_name() {
        assert!(sanitize_transfer_filename("..").is_err());
        assert!(sanitize_transfer_filename("   ").is_err());
        assert_eq!(
            sanitize_transfer_filename("foo/bar\\baz\n.txt").unwrap(),
            "foobarbaz.txt"
        );

        let dir = std::env::temp_dir().join(format!("mh-ft-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Directory MUST be rejected!
        assert!(validate_transfer_file_path(&dir).is_err());

        // Regular file MUST pass!
        let file = dir.join("report.txt");
        fs::write(&file, b"hello meshharbor").unwrap();
        let validated = validate_transfer_file_path(&file).expect("valid regular file");
        assert_eq!(validated.safe_name, "report.txt");
        assert_eq!(validated.size_bytes, 16);

        // Symlink MUST be rejected fail-closed!
        #[cfg(unix)]
        {
            let link = dir.join("evil-link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(
                validate_transfer_file_path(&link).is_err(),
                "symlinks must be rejected for drag-and-drop transfer"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_transfer_manager_streams_chunks_and_updates_hud_progress_banner() {
        struct CountingSink {
            headers: Mutex<Vec<String>>,
            bytes: AtomicUsize,
        }
        impl FileTransferSink for CountingSink {
            fn send_control_json(&self, json: &str) -> Result<(), String> {
                self.headers.lock().push(json.to_string());
                Ok(())
            }
            fn send_chunk(&self, _transfer_id: &str, bytes: &[u8]) -> Result<(), String> {
                self.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("mh-ft-mgr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.bin");
        let data = vec![0x5Au8; 150_000];
        fs::write(&file, &data).unwrap();

        let sink = Arc::new(CountingSink {
            headers: Mutex::new(Vec::new()),
            bytes: AtomicUsize::new(0),
        });
        let mgr = FileTransferManager::new(sink.clone());
        let cancel = CancellationToken::new();
        mgr.start_upload(&file, cancel.clone(), &tokio::runtime::Handle::current())
            .expect("start upload");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Some(b) = mgr.snapshot_banner(Instant::now())
                && b.done
            {
                assert_eq!(b.filename, "payload.bin");
                assert_eq!(b.bytes_sent, 150_000);
                assert_eq!(b.total_bytes, 150_000);
                assert!((b.progress_ratio() - 1.0).abs() < 0.001);
                assert!(b.error.is_none());
                break;
            }
            assert!(std::time::Instant::now() < deadline, "upload timed out");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(sink.bytes.load(Ordering::Relaxed), 150_000);
        let controls = sink.headers.lock();
        assert_eq!(controls.len(), 2, "must emit files:begin then files:end");
        let begin: serde_json::Value = serde_json::from_str(&controls[0]).unwrap();
        assert_eq!(begin["t"], "files:begin");
        assert_eq!(begin["name"], "payload.bin");
        assert_eq!(begin["size"], 150_000);
        let end: serde_json::Value = serde_json::from_str(&controls[1]).unwrap();
        assert_eq!(end["t"], "files:end");
        assert_eq!(end["id"], begin["id"]);
        let sha = end["sha256"].as_str().expect("files:end must carry sha256");
        assert_eq!(sha.len(), 64);
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
        drop(controls);
        // Completed banner MUST expire cleanly after TRANSFER_DONE_TTL!
        assert!(
            mgr.snapshot_banner(Instant::now() + TRANSFER_DONE_TTL + Duration::from_millis(10))
                .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn default_file_transfer_manager_reports_unavailable_instead_of_faking_sent() {
        let dir = std::env::temp_dir().join(format!("mh-ft-unavail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("doc.txt");
        fs::write(&file, b"hello").unwrap();

        let mgr = FileTransferManager::default();
        mgr.start_upload(
            &file,
            CancellationToken::new(),
            &tokio::runtime::Handle::current(),
        )
        .expect("enqueue upload");

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(b) = mgr.snapshot_banner(Instant::now())
                && b.done
            {
                assert!(
                    b.error
                        .as_deref()
                        .is_some_and(|e| e.contains("not yet connected")),
                    "default sink must surface explicit error instead of fake Sent: {b:?}"
                );
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn overlapping_upload_is_rejected_and_cancel_token_stops_active_upload() {
        struct SlowSink {
            started: Arc<AtomicBool>,
            cancels: Mutex<usize>,
        }
        impl FileTransferSink for SlowSink {
            fn send_control_json(&self, json: &str) -> Result<(), String> {
                if json.contains("\"files:cancel\"") {
                    *self.cancels.lock() += 1;
                }
                Ok(())
            }
            fn send_chunk(&self, _transfer_id: &str, _bytes: &[u8]) -> Result<(), String> {
                self.started.store(true, Ordering::Release);
                std::thread::sleep(Duration::from_millis(30));
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("mh-ft-overlap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("big.bin");
        fs::write(&file, vec![0xABu8; 256 * 1024]).unwrap();

        let started = Arc::new(AtomicBool::new(false));
        let sink = Arc::new(SlowSink {
            started: started.clone(),
            cancels: Mutex::new(0),
        });
        let mgr = FileTransferManager::new(sink.clone());
        let cancel = CancellationToken::new();
        mgr.start_upload(&file, cancel.clone(), &tokio::runtime::Handle::current())
            .expect("first upload starts");

        // Second overlapping upload MUST be rejected while first is in progress!
        assert!(
            mgr.start_upload(&file, cancel.clone(), &tokio::runtime::Handle::current())
                .is_err()
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::Acquire) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Cancelling the session token MUST abort the transfer cleanly and emit Cancel!
        cancel.cancel();
        let deadline2 = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(b) = mgr.snapshot_banner(Instant::now())
                && b.done
            {
                assert_eq!(b.error.as_deref(), Some("Cancelled"));
                break;
            }
            assert!(Instant::now() < deadline2);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*sink.cancels.lock(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn send_chunk_failure_emits_cancel_control_message() {
        struct FailChunkSink {
            cancels: Mutex<usize>,
        }
        impl FileTransferSink for FailChunkSink {
            fn send_control_json(&self, json: &str) -> Result<(), String> {
                if json.contains("\"files:cancel\"") {
                    *self.cancels.lock() += 1;
                }
                Ok(())
            }
            fn send_chunk(&self, _transfer_id: &str, _bytes: &[u8]) -> Result<(), String> {
                Err("transport write failed".into())
            }
        }

        let dir = std::env::temp_dir().join(format!("mh-ft-chunk-err-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("chunk.bin");
        fs::write(&file, b"payload").unwrap();

        let sink = Arc::new(FailChunkSink {
            cancels: Mutex::new(0),
        });
        let mgr = FileTransferManager::new(sink.clone());
        mgr.start_upload(
            &file,
            CancellationToken::new(),
            &tokio::runtime::Handle::current(),
        )
        .expect("start upload");

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(b) = mgr.snapshot_banner(Instant::now())
                && b.done
            {
                assert_eq!(b.error.as_deref(), Some("transport write failed"));
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*sink.cancels.lock(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transfer_ids_are_unique_across_restarts_and_commit_timeout_scales_with_file_size() {
        let id1 = generate_transfer_id(1);
        let id2 = generate_transfer_id(1);
        assert_ne!(id1, id2, "P1-02: fresh manager restarts must never collide on ft-1");
        assert!(id1.starts_with("ft-") && id1.len() >= 19);
        assert!(id1.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));

        // P1-06: Size-aware commit deadline scales cleanly for multi-GiB files.
        assert_eq!(file_transfer_commit_timeout(0), Duration::from_secs(15));
        assert!(
            file_transfer_commit_timeout(2 * 1024 * 1024 * 1024) >= Duration::from_secs(100),
            "2 GiB upload must grant ample host re-hash/flush time"
        );
        assert_eq!(
            file_transfer_commit_timeout(u64::MAX),
            FILE_TRANSFER_COMMIT_MAX_TIMEOUT
        );
    }

    #[tokio::test]
    async fn host_begin_rejection_stops_before_streaming_any_chunks_and_cancel_active_interrupts_wait() {
        // Part A (P1-04): Immediate host rejection on files:begin MUST send zero chunks.
        struct RejectBeginSink {
            chunks_sent: AtomicUsize,
        }
        impl FileTransferSink for RejectBeginSink {
            fn send_control_json(&self, _json: &str) -> Result<(), String> {
                Ok(())
            }
            fn await_accepted(
                &self,
                _transfer_id: &str,
                _cancel: &CancellationToken,
            ) -> Result<(), String> {
                Err("id already has partial state; send files:resume".into())
            }
            fn send_chunk(&self, _transfer_id: &str, _bytes: &[u8]) -> Result<(), String> {
                self.chunks_sent.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("mh-ft-p104-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("reject.bin");
        fs::write(&file, vec![0x42u8; 128 * 1024]).unwrap();

        let reject_sink = Arc::new(RejectBeginSink {
            chunks_sent: AtomicUsize::new(0),
        });
        let mgr = FileTransferManager::new(reject_sink.clone());
        mgr.start_upload(
            &file,
            CancellationToken::new(),
            &tokio::runtime::Handle::current(),
        )
        .expect("enqueue upload");

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(b) = mgr.snapshot_banner(Instant::now())
                && b.done
            {
                assert!(
                    b.error
                        .as_deref()
                        .is_some_and(|e| e.contains("partial state")),
                    "must surface immediate host rejection: {b:?}"
                );
                break;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            reject_sink.chunks_sent.load(Ordering::Relaxed),
            0,
            "P1-04: zero binary chunks may be transmitted after host rejects files:begin"
        );

        // Part B (P1-05): cancel_active() MUST interrupt an active chunk wait via child token!
        struct BlockingChunkSink {
            entered: Arc<AtomicBool>,
            cancels: Mutex<usize>,
            rt: tokio::runtime::Handle,
        }
        impl FileTransferSink for BlockingChunkSink {
            fn send_control_json(&self, json: &str) -> Result<(), String> {
                if json.contains("\"files:cancel\"") {
                    *self.cancels.lock() += 1;
                }
                Ok(())
            }
            fn send_chunk(&self, _transfer_id: &str, _bytes: &[u8]) -> Result<(), String> {
                Ok(())
            }
            fn send_chunk_with_cancel(
                &self,
                _transfer_id: &str,
                _bytes: &[u8],
                cancel: &CancellationToken,
            ) -> Result<(), String> {
                self.entered.store(true, Ordering::Release);
                self.rt.block_on(async {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => Err("Cancelled".to_string()),
                        _ = tokio::time::sleep(Duration::from_secs(10)) => Ok(()),
                    }
                })
            }
        }

        let entered = Arc::new(AtomicBool::new(false));
        let blocking_sink = Arc::new(BlockingChunkSink {
            entered: entered.clone(),
            cancels: Mutex::new(0),
            rt: tokio::runtime::Handle::current(),
        });
        let mgr2 = FileTransferManager::new(blocking_sink.clone());
        mgr2.start_upload(
            &file,
            CancellationToken::new(),
            &tokio::runtime::Handle::current(),
        )
        .expect("enqueue blocking upload");

        let wait_enter = Instant::now() + Duration::from_secs(2);
        while !entered.load(Ordering::Acquire) && Instant::now() < wait_enter {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(entered.load(Ordering::Acquire));

        let cancel_at = Instant::now();
        mgr2.cancel_active();
        let wait_done = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(b) = mgr2.snapshot_banner(Instant::now())
                && b.done
            {
                assert_eq!(b.error.as_deref(), Some("Cancelled"));
                break;
            }
            assert!(Instant::now() < wait_done);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            cancel_at.elapsed() < Duration::from_millis(500),
            "P1-05: cancel_active must interrupt blocked write promptly"
        );
        assert_eq!(*blocking_sink.cancels.lock(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
