// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 9.1.0 Apple-Style Universal Encrypted Clipboard Sync Manager.
//!
//! Supports Text, Multi-Format Raster Images (up to 20 MiB desktop / 5 MiB inline relay),
//! and Single/Multiple Files (up to 512 MiB total per clipboard copy) with:
//! - **P2P Overlay `:19092` (`MHCB1`) direct binary pull fast-path** multiplexed onto the
//!   existing Quick Drop overlay TCP listener (zero new public ports; traverses LAN/WAN P2P ->
//!   Peer Relay -> DERP automatically with 0% Base64 overhead).
//! - **Central Relay chunked fallback** (`PUT/GET /api/account/clipboard/blobs/{id}/{idx}`)
//!   when direct overlay pull is unavailable.
//! - **Auto-fetch <= `auto_fetch_max_bytes` (default 20 MiB)** directly into `<data_dir>/clipboard-cache/<id>/`
//!   and immediately onto the OS clipboard (`CF_HDROP` / `NSPasteboard` / `text/uri-list`) so
//!   `Ctrl+V` / `Cmd+V` pastes files natively like Apple Universal Clipboard.
//! - **On-demand pull > `auto_fetch_max_bytes`**: records instant metadata card with 0 wasted
//!   bandwidth until user clicks Fetch/Apply.
//! - **Zero annoying guardrails by default** (`ignore_concealed: false`, `excluded_apps: []`,
//!   no symlink/path rejections), keeping ONLY stability invariants: SHA-256 loop-echo
//!   suppression, authenticated single-account scoping, bounded 20-item ring, and TTL cache cleanup.

use std::collections::HashMap;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::clipboard_sync::{
    CLIPBOARD_CACHE_TTL_MS, CLIPBOARD_FILES_MAX_BYTES, CLIPBOARD_IMAGE_MAX_BYTES,
    CLIPBOARD_INLINE_RELAY_MAX_BYTES, CLIPBOARD_MAX_BYTES, CLIPBOARD_MAX_FILES_PER_ITEM,
    ClipboardApplyRequest, ClipboardFileDescriptor, ClipboardHistoryResponse, ClipboardItem,
    ClipboardItemKind, ClipboardPushRequest, ClipboardSyncConfig, ClipboardSyncEnvelope,
    ClipboardSyncError, ClipboardSyncRing, ClipboardTransferSource, build_preview,
    check_concealed_or_excluded, decode_and_validate_payload,
    detect_raster_image_mime, guess_mime_from_filename, normalize_raster_image_mime, sha256_hex,
    validate_file_descriptors, validate_raw_payload,
};
use rand::RngCore;
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::quick_drop_mgr::{CLIPBOARD_PULL_MAGIC, DEFAULT_DIRECT_PORT, is_allowed_direct_peer_ip};

const CONFIG_FILE: &str = "clipboard-sync-config.json";
const CACHE_DIR_NAME: &str = "clipboard-cache";
const INLINE_HISTORY_IMAGE_PREVIEW_MAX_BYTES: usize = 2 * 1024 * 1024;
const INLINE_HISTORY_TEXT_MAX_BYTES: usize = 64 * 1024;
const MHCB1_HEADER_MAX_BYTES: usize = 16 * 1024;
const MHCB1_IO_CHUNK_BYTES: usize = 64 * 1024;
const MHCB1_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const MHCB1_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MHCB1_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_BLOB_CHUNK_BYTES: usize = 2 * 1024 * 1024;
const RELAY_FALLBACK_RETRY_DELAYS_MS: &[u64] = &[150, 300, 500, 750, 1000, 1500, 2000];
const OUTBOUND_LEASE_TTL_MS: u64 = 10 * 60 * 1000;

/// Typed domain errors so `local_http_api.rs` maps 400 / 404 / 413 / 500 / 503 cleanly.
#[derive(Debug, thiserror::Error)]
pub enum ClipboardMgrError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    PayloadTooLarge(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Persistence(String),
    #[error("{0}")]
    OsClipboardUnavailable(String),
}

impl From<ClipboardSyncError> for ClipboardMgrError {
    fn from(err: ClipboardSyncError) -> Self {
        match err {
            ClipboardSyncError::PayloadTooLarge { .. } => Self::PayloadTooLarge(err.to_string()),
            ClipboardSyncError::NotFound => Self::NotFound(err.to_string()),
            ClipboardSyncError::Disabled
            | ClipboardSyncError::InvalidBase64(_)
            | ClipboardSyncError::InvalidUtf8
            | ClipboardSyncError::InvalidPng
            | ClipboardSyncError::InvalidFiles(_)
            | ClipboardSyncError::SkippedSensitive(_) => Self::Validation(err.to_string()),
        }
    }
}

/// Structured result of `POST /api/local/clipboard/apply` (supports instant OS paste,
/// optional Save-to-Downloads, and macOS root LaunchDaemon -> Aqua desktop bridge handoff).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardApplyOutcome {
    pub item: ClipboardItem,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub saved_paths: Vec<String>,
    #[serde(default)]
    pub deferred_to_desktop_bridge: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct DirectPullRequestHeader {
    item_id: String,
    file_index: u32,
    auth_token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DirectPullResponseHeader {
    ok: bool,
    item_id: String,
    file_index: u32,
    name: String,
    size_bytes: u64,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Clone)]
enum OutboundDataSource {
    DiskPath(PathBuf),
    Memory(Arc<Vec<u8>>),
}

#[derive(Clone)]
struct OutboundFileEntry {
    descriptor: ClipboardFileDescriptor,
    data: OutboundDataSource,
}

#[derive(Clone)]
struct OutboundClipboardSource {
    files: Vec<OutboundFileEntry>,
    fetch_token: String,
    expires_at_ms: u64,
}

/// Compute authenticated HMAC-SHA256 token binding `MHCB1` direct clipboard pull fields.
pub fn compute_clipboard_pull_token(
    secret: &str,
    item_id: &str,
    sha256: &str,
    size_bytes: u64,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let msg = format!(
        "MHCB1:{}:{}:{}",
        item_id.trim(),
        sha256.trim().to_ascii_lowercase(),
        size_bytes
    );
    hex::encode(hmac::sign(&key, msg.as_bytes()).as_ref())
}

fn verify_token_ct(expected: &str, presented: &str) -> bool {
    let a = expected.trim().to_ascii_lowercase();
    let b = presented.trim().to_ascii_lowercase();
    !a.is_empty() && a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

struct ActiveStagingCopy {
    cancel: tokio_util::sync::CancellationToken,
    tmp_paths: Arc<Mutex<Vec<PathBuf>>>,
    done_rx: watch::Receiver<bool>,
}

struct SyncInner {
    config: ClipboardSyncConfig,
    ring: ClipboardSyncRing,
    last_seen_sha: Option<String>,
    last_seen_files_fp: Option<String>,
    overlay_view: Option<watch::Receiver<tunnel_core::localapi::OverlayView>>,
    direct_port: Option<u16>,
    direct_secret: Option<String>,
    advertised_addr_override: Option<SocketAddr>,
    outbound_sources: HashMap<String, OutboundClipboardSource>,
    /// Items whose initial auto-fetch failed while sender relay upload was still in flight;
    /// auto-resumed upon receiving the sender's `transport = "relay_ready"` notification (`Board B P2 #1`).
    pending_relay_items: HashMap<String, u64>,
    /// Active waiters currently inside relay backoff retry loop, woken immediately on `"relay_ready"`.
    relay_ready_waiters: HashMap<String, Arc<tokio::sync::Notify>>,
    /// Single fetch owner enforcement per `(account_generation, item_id)` so overlapping
    /// `relay_ready` notifications or concurrent applies NEVER spawn a competing writer
    /// to the same `.part` path (`Board B #7`). Uses retained `watch::Sender<bool>` state
    /// (`false` -> `true` on completion) so waiters cloning a receiver under this lock
    /// NEVER miss completion notifications regardless of scheduling order (`Board B #5`)!
    in_flight_downloads: HashMap<(u64, String), Arc<watch::Sender<bool>>>,
}

#[derive(Debug)]
struct StagingCleanupState {
    pending_paths: Vec<PathBuf>,
    active_drains: usize,
    reaper_owner_gen: Option<u64>,
    next_reaper_gen: u64,
}

impl Default for StagingCleanupState {
    fn default() -> Self {
        Self {
            pending_paths: Vec::new(),
            active_drains: 0,
            reaper_owner_gen: None,
            next_reaper_gen: 1,
        }
    }
}

struct StagingCleanupReaperGuard {
    weak: std::sync::Weak<ClipboardSyncManager>,
    owner_gen: u64,
}

impl StagingCleanupReaperGuard {
    fn new(weak: std::sync::Weak<ClipboardSyncManager>, owner_gen: u64) -> Self {
        Self { weak, owner_gen }
    }
}

impl Drop for StagingCleanupReaperGuard {
    fn drop(&mut self) {
        if let Some(mgr) = self.weak.upgrade() {
            let mut state = mgr
                .staging_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.reaper_owner_gen == Some(self.owner_gen) {
                state.reaper_owner_gen = None;
            }
        }
    }
}

pub struct ClipboardSyncManager {
    data_dir: PathBuf,
    cache_dir: PathBuf,
    device_id: String,
    device_name: String,
    server_url: String,
    agent_token: String,
    inner: Mutex<SyncInner>,
    /// Serializes ALL OS clipboard reads/writes and loop-guard stamp updates so
    /// observer ticks never race remote writes or stamp failed writes.
    os_clipboard_lock: tokio::sync::Mutex<()>,
    /// Shared logout/commit fence lock serializing `clear_on_logout` against outbound
    /// source publication and staged Downloads commits (`Board B #4`).
    logout_commit_lock: tokio::sync::Mutex<()>,
    /// Active Downloads staging copies tracked from BEFORE temp-file creation through
    /// final rename so `clear_on_logout` cancels, joins, and deletes all temp files
    /// synchronously before returning (`Board B #2`).
    active_staging_copies: Mutex<HashMap<u64, ActiveStagingCopy>>,
    /// Unified staging-cleanup queue, in-flight drain counter, and generation-owned
    /// reaper supervision state (`Board B #2`, `Board B P2 #1`).
    ///
    /// Lock ordering invariant: whenever both `active_staging_copies` and
    /// `staging_cleanup` are needed together, ALWAYS acquire `active_staging_copies`
    /// first and `staging_cleanup` second.
    staging_cleanup: Mutex<StagingCleanupState>,
    next_staging_copy_id: AtomicU64,
    /// Cancellable desktop monitor lifecycle.
    monitor_cancel_tx: watch::Sender<bool>,
    monitor_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Monotonic account/session generation bumped on every logout/re-login so delayed
    /// background downloads, availability cards, and OS clipboard commits from an earlier
    /// account generation can NEVER restore state after logout (`P1 #15`).
    account_generation: AtomicU64,
    transfer_cancel_tx: watch::Sender<u64>,
    logged_out: AtomicBool,
    p2p_pulls_completed: AtomicU64,
    relay_pulls_completed: AtomicU64,
    /// Optional test override for the native 3-OS concealed clipboard probe.
    #[cfg(test)]
    native_concealed_probe: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
    /// Optional test override injecting transient staging file deletion errors (`Board B #2`).
    #[cfg(test)]
    staging_remove_hook:
        Mutex<Option<Arc<dyn Fn(&Path) -> std::io::Result<()> + Send + Sync>>>,
    /// Optional test override shrinking the logout staging join timeout (`Board B #2`).
    #[cfg(test)]
    logout_staging_join_timeout: Mutex<Option<Duration>>,
    /// Optional test override shrinking the independent cleanup reaper retry interval (`Board B #2`).
    #[cfg(test)]
    cleanup_reaper_base_interval: Mutex<Option<Duration>>,
}

impl ClipboardSyncManager {
    pub fn new(
        data_dir: PathBuf,
        device_id: String,
        device_name: String,
        server_url: String,
        agent_token: String,
    ) -> Arc<Self> {
        let is_headless_router =
            cfg!(feature = "router") || crate::vpn::openwrt_mix::is_openwrt_host();
        let config = load_config(&data_dir, is_headless_router);
        let cache_dir = data_dir.join(CACHE_DIR_NAME);
        sweep_expired_cache_dirs(&cache_dir, CLIPBOARD_CACHE_TTL_MS);
        let (monitor_cancel_tx, _) = watch::channel(false);
        let (transfer_cancel_tx, _) = watch::channel(1u64);
        Arc::new(Self {
            data_dir,
            cache_dir,
            device_id,
            device_name,
            server_url: server_url.trim().trim_end_matches('/').to_string(),
            agent_token: agent_token.trim().to_string(),
            inner: Mutex::new(SyncInner {
                config,
                ring: ClipboardSyncRing::new(),
                last_seen_sha: None,
                last_seen_files_fp: None,
                overlay_view: None,
                direct_port: None,
                direct_secret: None,
                advertised_addr_override: None,
                outbound_sources: HashMap::new(),
                pending_relay_items: HashMap::new(),
                relay_ready_waiters: HashMap::new(),
                in_flight_downloads: HashMap::new(),
            }),
            os_clipboard_lock: tokio::sync::Mutex::new(()),
            logout_commit_lock: tokio::sync::Mutex::new(()),
            active_staging_copies: Mutex::new(HashMap::new()),
            staging_cleanup: Mutex::new(StagingCleanupState::default()),
            next_staging_copy_id: AtomicU64::new(1),
            monitor_cancel_tx,
            monitor_task: tokio::sync::Mutex::new(None),
            account_generation: AtomicU64::new(1),
            transfer_cancel_tx,
            logged_out: AtomicBool::new(false),
            p2p_pulls_completed: AtomicU64::new(0),
            relay_pulls_completed: AtomicU64::new(0),
            #[cfg(test)]
            native_concealed_probe: Mutex::new(None),
            #[cfg(test)]
            staging_remove_hook: Mutex::new(None),
            #[cfg(test)]
            logout_staging_join_timeout: Mutex::new(None),
            #[cfg(test)]
            cleanup_reaper_base_interval: Mutex::new(None),
        })
    }

    fn try_unlink_staging_path(&self, path: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(hook) = self
            .staging_remove_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return hook(path);
        }
        std::fs::remove_file(path)
    }

    fn enqueue_pending_staging_cleanup(&self, path: PathBuf) {
        let mut state = self
            .staging_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !state.pending_paths.contains(&path) {
            state.pending_paths.push(path);
        }
    }

    /// Attempt to delete one staging file; on any error other than `NotFound`, retain
    /// cleanup ownership in `staging_cleanup.pending_paths` for future retries (`Board B #2`).
    fn remove_staging_file_or_retain(&self, path: PathBuf) -> bool {
        match self.try_unlink_staging_path(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    %e,
                    "clipboard-sync: staging file removal failed; retaining cleanup ownership for retry"
                );
                self.enqueue_pending_staging_cleanup(path);
                false
            }
        }
    }

    /// Retry removing every staging path retained in `staging_cleanup.pending_paths`,
    /// tracking `active_drains` across the lock-free unlink section so a concurrent
    /// reaper can NEVER observe an empty queue and exit prematurely while paths are
    /// temporarily held outside the queue (`Board B #2`).
    ///
    /// Restores any failed paths under the unified mutex and rearms the independent
    /// reaper before returning the remaining pending count.
    pub fn drain_pending_staging_cleanup(self: &Arc<Self>) -> usize {
        let paths: Vec<PathBuf> = {
            let mut state = self
                .staging_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.pending_paths.is_empty() {
                return 0;
            }
            state.active_drains = state.active_drains.saturating_add(1);
            std::mem::take(&mut state.pending_paths)
        };

        struct ActiveDrainGuard<'a> {
            mgr: &'a Arc<ClipboardSyncManager>,
            remaining_to_try: Vec<PathBuf>,
            current: Option<PathBuf>,
            still_pending: Vec<PathBuf>,
            finished: bool,
        }
        impl Drop for ActiveDrainGuard<'_> {
            fn drop(&mut self) {
                if !self.finished {
                    let mut restore = std::mem::take(&mut self.still_pending);
                    if let Some(cur) = self.current.take() {
                        restore.push(cur);
                    }
                    restore.extend(self.remaining_to_try.drain(..));
                    let restored_any = !restore.is_empty();
                    {
                        let mut state = self
                            .mgr
                            .staging_cleanup
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        for p in restore {
                            if !state.pending_paths.contains(&p) {
                                state.pending_paths.push(p);
                            }
                        }
                        state.active_drains = state.active_drains.saturating_sub(1);
                    }
                    if restored_any {
                        self.mgr.ensure_staging_cleanup_reaper();
                    }
                }
            }
        }

        let mut guard = ActiveDrainGuard {
            mgr: self,
            remaining_to_try: paths,
            current: None,
            still_pending: Vec::new(),
            finished: false,
        };
        guard.remaining_to_try.reverse();
        while let Some(p) = guard.remaining_to_try.pop() {
            guard.current = Some(p);
            let cur_ref = guard.current.as_ref().unwrap();
            let unlink_res = self.try_unlink_staging_path(cur_ref);
            let cur = guard.current.take().unwrap();
            match unlink_res {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(
                        path = %cur.display(),
                        %e,
                        "clipboard-sync: retry removal of staging file failed; retaining for next tick"
                    );
                    guard.still_pending.push(cur);
                }
            }
        }

        let still_pending = std::mem::take(&mut guard.still_pending);
        let restored_any = !still_pending.is_empty();
        let remaining = {
            let mut state = self
                .staging_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for p in still_pending {
                if !state.pending_paths.contains(&p) {
                    state.pending_paths.push(p);
                }
            }
            state.active_drains = state.active_drains.saturating_sub(1);
            state.pending_paths.len()
        };
        guard.finished = true;

        if restored_any {
            self.ensure_staging_cleanup_reaper();
        }
        remaining
    }

    pub fn pending_staging_cleanup_count(&self) -> usize {
        self.staging_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_paths
            .len()
    }

    fn reaper_base_interval(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = *self
            .cleanup_reaper_base_interval
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return d;
        }
        Duration::from_secs(1)
    }

    /// Spawn an independent, self-supervised background cleanup reaper task coordinated
    /// via generation-owned `staging_cleanup.reaper_owner_gen` (`Board B #2`, `Board B P2 #1`).
    ///
    /// Runs completely independently of the desktop monitor and continues retrying every 1s
    /// (backing off up to 5s) EVEN WHILE LOGGED OUT until `pending_paths.is_empty()`,
    /// `active_drains == 0`, AND `active_staging_copies.is_empty()` hold simultaneously
    /// inside the unified lock!
    pub fn ensure_staging_cleanup_reaper(self: &Arc<Self>) {
        let my_gen = {
            let copies = self
                .active_staging_copies
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut state = self
                .staging_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.pending_paths.is_empty() && state.active_drains == 0 && copies.is_empty() {
                return;
            }
            if state.reaper_owner_gen.is_some() {
                return;
            }
            let allocated = state.next_reaper_gen;
            state.next_reaper_gen = state.next_reaper_gen.wrapping_add(1).max(1);
            state.reaper_owner_gen = Some(allocated);
            allocated
        };

        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            let mut state = self
                .staging_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.reaper_owner_gen == Some(my_gen) {
                state.reaper_owner_gen = None;
            }
            return;
        };

        let weak = Arc::downgrade(self);
        rt.spawn(async move {
            let _ownership_guard = StagingCleanupReaperGuard::new(weak.clone(), my_gen);
            let base = weak
                .upgrade()
                .map(|m| m.reaper_base_interval())
                .unwrap_or(Duration::from_secs(1));
            let max_backoff = base.saturating_mul(5);
            let mut delay = base;
            loop {
                tokio::time::sleep(delay).await;
                let Some(mgr) = weak.upgrade() else {
                    break;
                };
                if mgr.logged_out.load(Ordering::Acquire) {
                    let active_paths: Vec<PathBuf> = {
                        let copies = mgr
                            .active_staging_copies
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        copies
                            .values()
                            .flat_map(|c| {
                                c.tmp_paths
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clone()
                            })
                            .collect()
                    };
                    for p in active_paths {
                        mgr.enqueue_pending_staging_cleanup(p);
                    }
                }
                let _ = mgr.drain_pending_staging_cleanup();
                let should_exit = {
                    let copies = mgr
                        .active_staging_copies
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let mut state = mgr
                        .staging_cleanup
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if copies.is_empty()
                        && state.pending_paths.is_empty()
                        && state.active_drains == 0
                    {
                        if state.reaper_owner_gen == Some(my_gen) {
                            state.reaper_owner_gen = None;
                        }
                        true
                    } else {
                        false
                    }
                };
                if should_exit {
                    break;
                }
                delay = (delay.saturating_mul(2)).min(max_backoff);
            }
        });
    }

    pub fn current_generation(&self) -> u64 {
        self.account_generation.load(Ordering::Acquire)
    }

    fn is_generation_current(&self, expected_gen: u64) -> bool {
        !self.logged_out.load(Ordering::Acquire)
            && self.account_generation.load(Ordering::Acquire) == expected_gen
    }
}

async fn wait_for_generation_change(rx: &mut watch::Receiver<u64>, expected_gen: u64) {
    loop {
        if *rx.borrow_and_update() != expected_gen {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

impl ClipboardSyncManager {

    /// Wire HarborFabric overlay view, bound `:19092` direct port, and shared overlay secret
    /// so outgoing Files / large Image broadcasts advertise direct P2P `MHCB1` pull coordinates.
    pub fn set_direct_p2p(
        &self,
        overlay_view: watch::Receiver<tunnel_core::localapi::OverlayView>,
        direct_port: Option<u16>,
        direct_secret: Option<String>,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.overlay_view = Some(overlay_view);
        g.direct_port = direct_port;
        g.direct_secret = direct_secret.filter(|s| !s.trim().is_empty());
    }

    /// Explicit advertised direct pull endpoint (useful in loopback tests & custom bindings).
    pub fn set_direct_pull_endpoint_override(
        &self,
        addr: Option<SocketAddr>,
        direct_secret: Option<String>,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.advertised_addr_override = addr;
        g.direct_port = addr.map(|a| a.port());
        if let Some(sec) = direct_secret.filter(|s| !s.trim().is_empty()) {
            g.direct_secret = Some(sec);
        }
    }

    pub fn p2p_pulls_completed(&self) -> u64 {
        self.p2p_pulls_completed.load(Ordering::Acquire)
    }

    pub fn relay_pulls_completed(&self) -> u64 {
        self.relay_pulls_completed.load(Ordering::Acquire)
    }

    fn advertised_direct_addr(&self) -> Option<SocketAddr> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(explicit) = g.advertised_addr_override {
            return is_allowed_direct_peer_ip(explicit.ip()).then_some(explicit);
        }
        let port = g.direct_port.unwrap_or(DEFAULT_DIRECT_PORT);
        let rx = g.overlay_view.as_ref()?;
        let view = rx.borrow();
        let ip: IpAddr = view
            .self_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                view.self_ip6
                    .as_deref()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })?;
        is_allowed_direct_peer_ip(ip).then(|| SocketAddr::new(ip, port))
    }

    /// Invoke the native 3-OS concealed clipboard probe ONLY when `ignore_concealed == true`.
    async fn check_native_os_clipboard_concealed(&self) -> bool {
        #[cfg(test)]
        {
            let probe = self
                .native_concealed_probe
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(f) = probe {
                return f();
            }
        }
        #[cfg(feature = "clipboard")]
        {
            #[cfg(target_os = "macos")]
            if unsafe { libc::geteuid() } == 0 {
                return false;
            }
            tokio::task::spawn_blocking(crate::clipboard::is_os_clipboard_concealed)
                .await
                .unwrap_or(false)
        }
        #[cfg(not(feature = "clipboard"))]
        {
            false
        }
    }

    #[cfg(test)]
    fn set_native_concealed_probe_for_test(
        &self,
        probe: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) {
        *self
            .native_concealed_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = probe;
    }

    pub fn get_config(&self) -> ClipboardSyncConfig {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .clone()
    }

    pub fn update_config(
        &self,
        incoming: ClipboardSyncConfig,
    ) -> Result<ClipboardSyncConfig, ClipboardMgrError> {
        incoming
            .validate()
            .map_err(ClipboardMgrError::Validation)?;
        let normalized = incoming.normalize();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        save_config_atomic(&self.data_dir, &normalized)
            .map_err(|e| ClipboardMgrError::Persistence(format!("{e:#}")))?;
        g.config = normalized.clone();
        Ok(normalized)
    }

    pub fn history(&self) -> ClipboardHistoryResponse {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ClipboardHistoryResponse {
            items: g.ring.history(),
        }
    }

    pub fn get_item_payload(&self, item_id: &str) -> Option<(ClipboardItem, Vec<u8>)> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.ring.get_payload(item_id.trim())
    }

    /// Stop and join the background desktop monitor BEFORE clearing in-memory history,
    /// outbound P2P sources, loop-guard state, and temp clipboard cache on logout.
    ///
    /// Atomically bumps `account_generation`, closes staging registration, and collects
    /// all in-flight staging workers INSIDE `logout_commit_lock`, retaining persistent
    /// cleanup ownership in `pending_staging_cleanup` for any timed-out worker or failed
    /// file removal (`P1 #15`, `Board B #2`).
    ///
    /// Returns the exact count of staging paths still pending cleanup (`0` means complete).
    /// Whenever `> 0` or any staging worker timed out, logs a loud `warn!` and spawns the
    /// independent logged-out background cleanup reaper (`ensure_staging_cleanup_reaper`).
    pub async fn clear_on_logout(self: &Arc<Self>) -> usize {
        // Phase 1 (ATOMIC FENCE inside `logout_commit_lock`):
        // Bump generation + mark logged out + close staging registration + collect & cancel
        // every in-flight staging worker atomically so zero new staging files can be created!
        let mut active_copies: Vec<(
            tokio_util::sync::CancellationToken,
            watch::Receiver<bool>,
            Arc<Mutex<Vec<PathBuf>>>,
        )> = {
            let _commit_guard = self.logout_commit_lock.lock().await;
            let next_gen = self
                .account_generation
                .fetch_add(1, Ordering::SeqCst)
                .wrapping_add(1);
            self.logged_out.store(true, Ordering::SeqCst);
            self.monitor_cancel_tx.send_replace(true);
            self.transfer_cancel_tx.send_replace(next_gen);

            let g = self
                .active_staging_copies
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let list: Vec<_> = g
                .values()
                .map(|c| {
                    c.cancel.cancel();
                    (
                        c.cancel.clone(),
                        c.done_rx.clone(),
                        Arc::clone(&c.tmp_paths),
                    )
                })
                .collect();
            list
        };

        let handle = {
            let mut task_guard = self.monitor_task.lock().await;
            task_guard.take()
        };
        if let Some(h) = handle {
            if tokio::time::timeout(Duration::from_secs(3), h).await.is_err() {
                tracing::warn!("clipboard-sync: monitor task did not exit within 3s during logout");
            }
        }

        let join_timeout = {
            #[cfg(test)]
            {
                self.logout_staging_join_timeout
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .unwrap_or(Duration::from_secs(5))
            }
            #[cfg(not(test))]
            {
                Duration::from_secs(5)
            }
        };

        let mut any_worker_timed_out = false;
        for (_, done_rx, tmp_paths) in &mut active_copies {
            let joined = tokio::time::timeout(join_timeout, async {
                while !*done_rx.borrow_and_update() {
                    if done_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .is_ok();
            if joined {
                let leftover: Vec<PathBuf> = tmp_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .drain(..)
                    .collect();
                for p in leftover {
                    let _ = self.remove_staging_file_or_retain(p);
                }
            } else {
                // Worker still blocked in filesystem syscall past timeout:
                // RETAIN every staging path in `pending_staging_cleanup` WITHOUT draining
                // `tmp_paths`, so BOTH the worker's own RAII `StagingFileCleanupGuard` on
                // unwind AND the independent logged-out background reaper delete it cleanly (`Board B #2`)!
                any_worker_timed_out = true;
                tracing::warn!(
                    timeout_ms = join_timeout.as_millis() as u64,
                    "clipboard-sync: staging worker exceeded logout join timeout; retaining persistent cleanup ownership"
                );
                let snapshot: Vec<PathBuf> = tmp_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                for p in snapshot {
                    self.enqueue_pending_staging_cleanup(p);
                }
            }
        }

        let _commit_guard = self.logout_commit_lock.lock().await;
        // Defensive sweep under `logout_commit_lock`: retain any path whose worker is still
        // running or whose unlink fails — NEVER discard cleanup ownership!
        let active_workers_remaining = {
            let copies = self
                .active_staging_copies
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for c in copies.values() {
                c.cancel.cancel();
                let snapshot: Vec<PathBuf> = c
                    .tmp_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                for p in snapshot {
                    self.enqueue_pending_staging_cleanup(p);
                }
            }
            copies.len()
        };
        let remaining_pending_cleanup = self.drain_pending_staging_cleanup();
        if remaining_pending_cleanup > 0 || any_worker_timed_out || active_workers_remaining > 0 {
            tracing::warn!(
                remaining_pending_cleanup,
                any_worker_timed_out,
                active_workers_remaining,
                "clipboard-sync: logout staging cleanup incomplete; arming independent logged-out cleanup reaper"
            );
            self.ensure_staging_cleanup_reaper();
        }

        let _os_guard = self.os_clipboard_lock.lock().await;
        let (waiters, dl_waiters): (
            Vec<Arc<tokio::sync::Notify>>,
            Vec<Arc<watch::Sender<bool>>>,
        ) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.ring.clear_on_logout();
            g.outbound_sources.clear();
            g.pending_relay_items.clear();
            g.last_seen_sha = None;
            g.last_seen_files_fp = None;
            let rw = g.relay_ready_waiters.drain().map(|(_, n)| n).collect();
            let dw = g.in_flight_downloads.drain().map(|(_, tx)| tx).collect();
            (rw, dw)
        };
        for n in waiters {
            n.notify_waiters();
        }
        for tx in dl_waiters {
            let _ = tx.send(true);
        }
        let _ = std::fs::remove_dir_all(&self.cache_dir);
        remaining_pending_cleanup
    }

    /// Serve an inbound `MHCB1` direct P2P binary pull stream multiplexed from `:19092`.
    pub async fn handle_direct_pull_stream(
        self: &Arc<Self>,
        mut stream: TcpStream,
        auth_secret: &str,
    ) -> Result<(), ClipboardMgrError> {
        let _ = stream.set_nodelay(true);
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(MHCB1_HANDSHAKE_TIMEOUT, stream.read_exact(&mut len_buf))
            .await
            .map_err(|_| ClipboardMgrError::OsClipboardUnavailable("MHCB1 header timeout".into()))?
            .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 header len: {e}")))?;
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        if hdr_len == 0 || hdr_len > MHCB1_HEADER_MAX_BYTES {
            let _ = write_pull_response_hdr(
                &mut stream,
                &DirectPullResponseHeader {
                    ok: false,
                    item_id: String::new(),
                    file_index: 0,
                    name: String::new(),
                    size_bytes: 0,
                    sha256: String::new(),
                    error: Some("invalid MHCB1 header length".into()),
                },
            )
            .await;
            return Err(ClipboardMgrError::Validation("invalid MHCB1 header length".into()));
        }
        let mut hdr_bytes = vec![0u8; hdr_len];
        tokio::time::timeout(MHCB1_HANDSHAKE_TIMEOUT, stream.read_exact(&mut hdr_bytes))
            .await
            .map_err(|_| ClipboardMgrError::OsClipboardUnavailable("MHCB1 header body timeout".into()))?
            .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 header body: {e}")))?;
        let req: DirectPullRequestHeader = serde_json::from_slice(&hdr_bytes)
            .map_err(|e| ClipboardMgrError::Validation(format!("invalid MHCB1 request JSON: {e}")))?;

        if self.logged_out.load(Ordering::Acquire) {
            let _ = write_pull_response_hdr(
                &mut stream,
                &DirectPullResponseHeader {
                    ok: false,
                    item_id: req.item_id,
                    file_index: req.file_index,
                    name: String::new(),
                    size_bytes: 0,
                    sha256: String::new(),
                    error: Some("clipboard source unavailable".into()),
                },
            )
            .await;
            return Err(ClipboardMgrError::NotFound("clipboard source logged out".into()));
        }

        let now = now_unix_ms();
        let entry_opt = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.outbound_sources.retain(|_, s| s.expires_at_ms > now);
            g.outbound_sources.get(req.item_id.trim()).and_then(|src| {
                let file = src.files.get(req.file_index as usize)?.clone();
                let token_ok = verify_token_ct(&src.fetch_token, &req.auth_token)
                    || (!auth_secret.is_empty()
                        && verify_token_ct(
                            &compute_clipboard_pull_token(
                                auth_secret,
                                req.item_id.trim(),
                                &file.descriptor.sha256,
                                file.descriptor.size_bytes,
                            ),
                            &req.auth_token,
                        ));
                Some((file, token_ok))
            })
        };

        let Some((file_entry, token_ok)) = entry_opt else {
            let _ = write_pull_response_hdr(
                &mut stream,
                &DirectPullResponseHeader {
                    ok: false,
                    item_id: req.item_id.clone(),
                    file_index: req.file_index,
                    name: String::new(),
                    size_bytes: 0,
                    sha256: String::new(),
                    error: Some("clipboard item or file index not found".into()),
                },
            )
            .await;
            return Err(ClipboardMgrError::NotFound("clipboard pull item not found".into()));
        };

        if !token_ok {
            let _ = write_pull_response_hdr(
                &mut stream,
                &DirectPullResponseHeader {
                    ok: false,
                    item_id: req.item_id.clone(),
                    file_index: req.file_index,
                    name: String::new(),
                    size_bytes: 0,
                    sha256: String::new(),
                    error: Some("unauthorized MHCB1 fetch token".into()),
                },
            )
            .await;
            return Err(ClipboardMgrError::Validation("unauthorized MHCB1 fetch token".into()));
        }

        match file_entry.data {
            OutboundDataSource::Memory(bytes) => {
                let resp = DirectPullResponseHeader {
                    ok: true,
                    item_id: req.item_id,
                    file_index: req.file_index,
                    name: file_entry.descriptor.name,
                    size_bytes: bytes.len() as u64,
                    sha256: file_entry.descriptor.sha256,
                    error: None,
                };
                write_pull_response_hdr(&mut stream, &resp).await?;
                stream
                    .write_all(&bytes)
                    .await
                    .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 write: {e}")))?;
                let _ = stream.flush().await;
            }
            OutboundDataSource::DiskPath(path) => {
                let mut f = tokio::fs::File::open(&path).await.map_err(|e| {
                    ClipboardMgrError::NotFound(format!("source file unreadable: {e}"))
                })?;
                let meta = f.metadata().await.map_err(|e| {
                    ClipboardMgrError::Persistence(format!("source file stat failed: {e}"))
                })?;
                let size_bytes = meta.len();
                let resp = DirectPullResponseHeader {
                    ok: true,
                    item_id: req.item_id,
                    file_index: req.file_index,
                    name: file_entry.descriptor.name,
                    size_bytes,
                    sha256: file_entry.descriptor.sha256,
                    error: None,
                };
                write_pull_response_hdr(&mut stream, &resp).await?;
                let mut buf = vec![0u8; MHCB1_IO_CHUNK_BYTES];
                let mut remaining = size_bytes;
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = f.read(&mut buf[..want]).await.map_err(|e| {
                        ClipboardMgrError::Persistence(format!("source file read failed: {e}"))
                    })?;
                    if n == 0 {
                        return Err(ClipboardMgrError::Persistence(
                            "source file truncated mid-stream".into(),
                        ));
                    }
                    stream.write_all(&buf[..n]).await.map_err(|e| {
                        ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 stream write: {e}"))
                    })?;
                    remaining -= n as u64;
                }
                let _ = stream.flush().await;
            }
        }
        Ok(())
    }

    /// Push a local clipboard update (Text, Multi-Format Image, or Single/Multi Files) to
    /// ALL own online devices. Files and large images (> 5 MiB) broadcast lightweight P2P
    /// `:19092` metadata envelopes without shoving big payloads into central relay RAM.
    pub async fn push(
        &self,
        req: ClipboardPushRequest,
        source_app: Option<&str>,
        markers: &[String],
    ) -> Result<ClipboardItem, ClipboardMgrError> {
        if self.logged_out.load(Ordering::Acquire) {
            return Err(ClipboardMgrError::Validation(
                "clipboard sync unavailable while logged out".into(),
            ));
        }
        let cfg = self.get_config();
        if !cfg.enabled {
            return Err(ClipboardMgrError::Validation(
                "universal clipboard sync is disabled".into(),
            ));
        }
        if let Some(reason) = check_concealed_or_excluded(&cfg, source_app, markers) {
            return Err(ClipboardMgrError::Validation(format!(
                "clipboard item skipped ({reason})"
            )));
        }
        if cfg.ignore_concealed {
            if markers.iter().any(|m| is_os_concealed_marker(m)) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard item skipped (os_concealed_marker)".into(),
                ));
            }
            if self.check_native_os_clipboard_concealed().await {
                return Err(ClipboardMgrError::Validation(
                    "clipboard item skipped (os_native_concealed)".into(),
                ));
            }
        }

        match req.kind {
            ClipboardItemKind::Files => self.push_files_internal(req).await,
            ClipboardItemKind::Text | ClipboardItemKind::ImagePng => {
                self.push_text_or_image_internal(req, &cfg).await
            }
        }
    }

    async fn push_text_or_image_internal(
        &self,
        req: ClipboardPushRequest,
        cfg: &ClipboardSyncConfig,
    ) -> Result<ClipboardItem, ClipboardMgrError> {
        let start_gen = self.current_generation();
        if !self.is_generation_current(start_gen) {
            return Err(ClipboardMgrError::Validation(
                "clipboard sync stopped during logout".into(),
            ));
        }
        let cap = match req.kind {
            ClipboardItemKind::ImagePng => cfg.max_bytes.min(CLIPBOARD_IMAGE_MAX_BYTES),
            ClipboardItemKind::Text => cfg.max_bytes.min(CLIPBOARD_INLINE_RELAY_MAX_BYTES),
            ClipboardItemKind::Files => CLIPBOARD_MAX_BYTES,
        };
        let (raw, sha256, preview) =
            decode_and_validate_payload(req.kind, &req.content_b64, cap)?;
        let image_mime = if req.kind == ClipboardItemKind::ImagePng {
            Some(
                normalize_raster_image_mime(req.image_mime.as_deref(), &raw)?
                    .to_string(),
            )
        } else {
            None
        };
        let now = now_unix_ms();

        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.ring.is_loop_echo(&sha256, now)
                && let Some(existing) = g.ring.history().into_iter().find(|i| i.sha256 == sha256)
            {
                return Ok(existing);
            }
        }

        let item_id = new_uuid_v4();
        let is_large_p2p_image =
            req.kind == ClipboardItemKind::ImagePng && raw.len() > CLIPBOARD_INLINE_RELAY_MAX_BYTES;
        let inline_history_b64 = match req.kind {
            ClipboardItemKind::Text if raw.len() <= INLINE_HISTORY_TEXT_MAX_BYTES => {
                Some(req.content_b64.trim().to_string())
            }
            ClipboardItemKind::ImagePng if raw.len() <= INLINE_HISTORY_IMAGE_PREVIEW_MAX_BYTES => {
                Some(req.content_b64.trim().to_string())
            }
            _ => None,
        };

        let (item, transfer_source) = {
            let _commit_guard = self.logout_commit_lock.lock().await;
            let overlay_addr = if is_large_p2p_image {
                self.advertised_direct_addr().map(|a| a.to_string())
            } else {
                None
            };
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_generation_current(start_gen) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard sync stopped during logout".into(),
                ));
            }
            let transfer_source = if is_large_p2p_image {
                let token = random_hex_token();
                let expires_at_ms = now.saturating_add(OUTBOUND_LEASE_TTL_MS);
                let ext = match image_mime.as_deref() {
                    Some("image/jpeg") => "jpg",
                    Some("image/webp") => "webp",
                    Some("image/gif") => "gif",
                    Some("image/bmp") => "bmp",
                    _ => "png",
                };
                let desc = ClipboardFileDescriptor {
                    name: format!("clipboard-image.{ext}"),
                    size_bytes: raw.len() as u64,
                    sha256: sha256.clone(),
                    mime: image_mime.clone(),
                    relative_path: None,
                };
                g.outbound_sources.retain(|_, s| s.expires_at_ms > now);
                g.outbound_sources.insert(
                    item_id.clone(),
                    OutboundClipboardSource {
                        files: vec![OutboundFileEntry {
                            descriptor: desc,
                            data: OutboundDataSource::Memory(Arc::new(raw.clone())),
                        }],
                        fetch_token: token.clone(),
                        expires_at_ms,
                    },
                );
                let relay_configured = !self.server_url.is_empty() && !self.agent_token.is_empty();
                Some(ClipboardTransferSource {
                    source_overlay_addr: overlay_addr,
                    fetch_token: Some(token),
                    expires_at_ms: Some(expires_at_ms),
                    relay_blob_id: relay_configured.then(|| item_id.clone()),
                })
            } else {
                None
            };

            let item = ClipboardItem {
                id: item_id.clone(),
                source_device_id: self.device_id.clone(),
                source_device_name: self.device_name.clone(),
                kind: req.kind,
                preview,
                size_bytes: raw.len(),
                sha256: sha256.clone(),
                created_at_ms: now,
                image_mime: image_mime.clone(),
                content_b64: inline_history_b64,
                thumbnail_b64: None,
                files: Vec::new(),
                transfer_source: transfer_source.clone(),
                fetch_state: Some("ready".to_string()),
                transport: Some(if is_large_p2p_image { "p2p" } else { "local" }.to_string()),
                local_paths: Vec::new(),
            };
            g.ring.record(item.clone(), raw.clone());
            (item, transfer_source)
        };

        if !self.server_url.is_empty() && !self.agent_token.is_empty() {
            let has_p2p = transfer_source
                .as_ref()
                .and_then(|s| s.source_overlay_addr.as_ref())
                .is_some();
            // When no P2P overlay address is advertised, finish relay upload BEFORE
            // broadcasting so fallback recipients immediately find the blob (`P2 #8`).
            if is_large_p2p_image && !has_p2p {
                let mut cancel_rx = self.transfer_cancel_tx.subscribe();
                let _ = upload_relay_blob_from_source(
                    &self.server_url,
                    &self.agent_token,
                    &item.id,
                    0,
                    &OutboundDataSource::Memory(Arc::new(raw.clone())),
                    start_gen,
                    &mut cancel_rx,
                )
                .await;
                if !self.is_generation_current(start_gen) {
                    return Err(ClipboardMgrError::Validation(
                        "clipboard sync stopped during logout".into(),
                    ));
                }
            }
            let envelope = ClipboardSyncEnvelope {
                id: item.id.clone(),
                source_device_id: self.device_id.clone(),
                source_device_name: self.device_name.clone(),
                kind: req.kind,
                content_b64: if is_large_p2p_image {
                    String::new()
                } else {
                    req.content_b64
                },
                size_bytes: item.size_bytes,
                sha256: sha256.clone(),
                created_at_ms: now,
                image_mime: image_mime.clone(),
                thumbnail_b64: None,
                files: Vec::new(),
                transfer_source: transfer_source.clone(),
                transport: Some(
                    if is_large_p2p_image {
                        if has_p2p { "p2p" } else { "relay" }
                    } else {
                        "inline"
                    }
                    .to_string(),
                ),
            };
            self.broadcast_envelope_best_effort(&envelope).await?;
            if is_large_p2p_image && has_p2p {
                let server = self.server_url.clone();
                let token = self.agent_token.clone();
                let id_c = item.id.clone();
                let ready_env = ClipboardSyncEnvelope {
                    id: item.id.clone(),
                    source_device_id: self.device_id.clone(),
                    source_device_name: self.device_name.clone(),
                    kind: req.kind,
                    content_b64: String::new(),
                    size_bytes: item.size_bytes,
                    sha256,
                    created_at_ms: now,
                    image_mime,
                    thumbnail_b64: None,
                    files: Vec::new(),
                    transfer_source: transfer_source.map(|mut ts| {
                        ts.source_overlay_addr = None;
                        ts
                    }),
                    transport: Some("relay_ready".to_string()),
                };
                let mut cancel_rx = self.transfer_cancel_tx.subscribe();
                tokio::spawn(async move {
                    if upload_relay_blob_from_source(
                        &server,
                        &token,
                        &id_c,
                        0,
                        &OutboundDataSource::Memory(Arc::new(raw)),
                        start_gen,
                        &mut cancel_rx,
                    )
                    .await
                    .is_ok()
                        && *cancel_rx.borrow() == start_gen
                    {
                        post_envelope_best_effort(&server, &token, &ready_env).await;
                    }
                });
            }
        }

        Ok(item)
    }

    async fn push_files_internal(
        &self,
        req: ClipboardPushRequest,
    ) -> Result<ClipboardItem, ClipboardMgrError> {
        let start_gen = self.current_generation();
        if !self.is_generation_current(start_gen) {
            return Err(ClipboardMgrError::Validation(
                "clipboard sync stopped during logout".into(),
            ));
        }
        let now = now_unix_ms();
        let mut outbound_entries: Vec<OutboundFileEntry> = Vec::new();
        let mut local_paths: Vec<String> = Vec::new();
        let mut total_bytes: u64 = 0;

        if !req.file_paths.is_empty() {
            if req.file_paths.len() > CLIPBOARD_MAX_FILES_PER_ITEM {
                return Err(ClipboardMgrError::Validation(format!(
                    "file count {} exceeds maximum {CLIPBOARD_MAX_FILES_PER_ITEM}",
                    req.file_paths.len()
                )));
            }
            let raw_paths = req.file_paths.clone();
            let inspected = tokio::task::spawn_blocking(move || inspect_local_files(&raw_paths))
                .await
                .map_err(|e| ClipboardMgrError::Persistence(format!("file inspect join: {e}")))??;
            for (path, desc) in inspected {
                total_bytes = total_bytes
                    .checked_add(desc.size_bytes)
                    .ok_or_else(|| ClipboardMgrError::Validation("total size overflow".into()))?;
                if total_bytes > CLIPBOARD_FILES_MAX_BYTES {
                    return Err(ClipboardMgrError::PayloadTooLarge(format!(
                        "total files size {total_bytes} exceeds 512 MiB clipboard ceiling"
                    )));
                }
                local_paths.push(path.to_string_lossy().into_owned());
                outbound_entries.push(OutboundFileEntry {
                    descriptor: desc,
                    data: OutboundDataSource::DiskPath(path),
                });
            }
        } else if !req.files.is_empty() && req.files.len() == req.inline_files_b64.len() {
            if req.files.len() > CLIPBOARD_MAX_FILES_PER_ITEM {
                return Err(ClipboardMgrError::Validation(format!(
                    "file count {} exceeds maximum {CLIPBOARD_MAX_FILES_PER_ITEM}",
                    req.files.len()
                )));
            }
            for (mut desc, b64) in req.files.into_iter().zip(req.inline_files_b64.into_iter()) {
                let bytes = B64
                    .decode(b64.trim())
                    .map_err(|e| ClipboardMgrError::Validation(format!("invalid file base64: {e}")))?;
                total_bytes = total_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| ClipboardMgrError::Validation("total size overflow".into()))?;
                if total_bytes > CLIPBOARD_FILES_MAX_BYTES {
                    return Err(ClipboardMgrError::PayloadTooLarge(format!(
                        "total files size {total_bytes} exceeds 512 MiB clipboard ceiling"
                    )));
                }
                desc.size_bytes = bytes.len() as u64;
                desc.sha256 = sha256_hex(&bytes);
                if desc.mime.is_none() {
                    desc.mime = Some(guess_mime_from_filename(&desc.name));
                }
                outbound_entries.push(OutboundFileEntry {
                    descriptor: desc,
                    data: OutboundDataSource::Memory(Arc::new(bytes)),
                });
            }
        } else {
            return Err(ClipboardMgrError::Validation(
                "files clipboard push requires `file_paths` or matching `files` + `inline_files_b64`".into(),
            ));
        }

        let descriptors: Vec<ClipboardFileDescriptor> = outbound_entries
            .iter()
            .map(|e| e.descriptor.clone())
            .collect();
        let (validated_total, manifest_sha, preview) = validate_file_descriptors(&descriptors)?;

        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.ring.is_loop_echo(&manifest_sha, now)
                && let Some(existing) = g
                    .ring
                    .history()
                    .into_iter()
                    .find(|i| i.sha256 == manifest_sha)
            {
                return Ok(existing);
            }
        }

        let item_id = new_uuid_v4();
        let fetch_token = random_hex_token();
        let expires_at_ms = now.saturating_add(OUTBOUND_LEASE_TTL_MS);
        let overlay_addr = self.advertised_direct_addr().map(|a| a.to_string());
        let has_p2p = overlay_addr.is_some();
        let relay_configured = !self.server_url.is_empty() && !self.agent_token.is_empty();

        // For browser/inline files without disk paths, materialize each file inside its own
        // index-specific subdirectory `<item_id>/<idx>/<sanitized_filename>` so equal basenames
        // (e.g. two `report.pdf` files) NEVER overwrite each other while keeping exact names (`P1 #14`).
        if local_paths.is_empty() {
            let item_cache = self.cache_dir.join(sanitize_cache_segment(&item_id));
            for (idx, entry) in outbound_entries.iter().enumerate() {
                if let OutboundDataSource::Memory(ref bytes) = entry.data {
                    let (slot_dir, dest) =
                        allocate_indexed_file_path(&item_cache, idx, &entry.descriptor.name);
                    if std::fs::create_dir_all(&slot_dir).is_ok()
                        && std::fs::write(&dest, bytes.as_slice()).is_ok()
                    {
                        local_paths.push(dest.to_string_lossy().into_owned());
                    }
                }
            }
        }

        let transfer_source = ClipboardTransferSource {
            source_overlay_addr: overlay_addr,
            fetch_token: Some(fetch_token.clone()),
            expires_at_ms: Some(expires_at_ms),
            relay_blob_id: relay_configured.then(|| item_id.clone()),
        };

        let item = ClipboardItem {
            id: item_id.clone(),
            source_device_id: self.device_id.clone(),
            source_device_name: self.device_name.clone(),
            kind: ClipboardItemKind::Files,
            preview,
            size_bytes: validated_total as usize,
            sha256: manifest_sha.clone(),
            created_at_ms: now,
            image_mime: None,
            content_b64: None,
            thumbnail_b64: None,
            files: descriptors.clone(),
            transfer_source: Some(transfer_source.clone()),
            fetch_state: Some("ready".to_string()),
            transport: Some(if has_p2p { "p2p" } else { "relay" }.to_string()),
            local_paths,
        };

        {
            let _commit_guard = self.logout_commit_lock.lock().await;
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_generation_current(start_gen) {
                let _ = std::fs::remove_dir_all(self.cache_dir.join(sanitize_cache_segment(&item_id)));
                return Err(ClipboardMgrError::Validation(
                    "clipboard sync stopped during logout".into(),
                ));
            }
            g.outbound_sources.retain(|_, s| s.expires_at_ms > now);
            g.outbound_sources.insert(
                item_id.clone(),
                OutboundClipboardSource {
                    files: outbound_entries.clone(),
                    fetch_token,
                    expires_at_ms,
                },
            );
            g.ring.record(item.clone(), Vec::new());
        }

        if relay_configured {
            let sync_upload_before_broadcast =
                !has_p2p && validated_total <= CLIPBOARD_IMAGE_MAX_BYTES as u64;
            if sync_upload_before_broadcast {
                let mut cancel_rx = self.transfer_cancel_tx.subscribe();
                for (idx, entry) in outbound_entries.iter().enumerate() {
                    if upload_relay_blob_from_source(
                        &self.server_url,
                        &self.agent_token,
                        &item.id,
                        idx as u32,
                        &entry.data,
                        start_gen,
                        &mut cancel_rx,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                if !self.is_generation_current(start_gen) {
                    return Err(ClipboardMgrError::Validation(
                        "clipboard sync stopped during logout".into(),
                    ));
                }
            }

            let envelope = ClipboardSyncEnvelope {
                id: item.id.clone(),
                source_device_id: self.device_id.clone(),
                source_device_name: self.device_name.clone(),
                kind: ClipboardItemKind::Files,
                content_b64: String::new(),
                size_bytes: validated_total as usize,
                sha256: manifest_sha.clone(),
                created_at_ms: now,
                image_mime: None,
                thumbnail_b64: None,
                files: descriptors.clone(),
                transfer_source: Some(transfer_source.clone()),
                transport: Some(if has_p2p { "p2p" } else { "relay" }.to_string()),
            };
            self.broadcast_envelope_best_effort(&envelope).await?;

            // Bounded streaming chunked relay fallback upload across the FULL supported
            // <= 512 MiB file range (2 MiB chunks, zero full-file RAM buffering, cancelled
            // immediately on logout). On completion, broadcast lightweight `transport = "relay_ready"`
            // so receivers whose initial P2P/retry window timed out auto-resume (`Board B P2 #1`).
            if !sync_upload_before_broadcast {
                let server = self.server_url.clone();
                let token = self.agent_token.clone();
                let id_c = item.id.clone();
                let mut ready_source = transfer_source;
                ready_source.source_overlay_addr = None;
                let ready_env = ClipboardSyncEnvelope {
                    id: item.id.clone(),
                    source_device_id: self.device_id.clone(),
                    source_device_name: self.device_name.clone(),
                    kind: ClipboardItemKind::Files,
                    content_b64: String::new(),
                    size_bytes: validated_total as usize,
                    sha256: manifest_sha,
                    created_at_ms: now,
                    image_mime: None,
                    thumbnail_b64: None,
                    files: descriptors,
                    transfer_source: Some(ready_source),
                    transport: Some("relay_ready".to_string()),
                };
                let mut cancel_rx = self.transfer_cancel_tx.subscribe();
                tokio::spawn(async move {
                    let mut all_ok = true;
                    for (idx, entry) in outbound_entries.into_iter().enumerate() {
                        if upload_relay_blob_from_source(
                            &server,
                            &token,
                            &id_c,
                            idx as u32,
                            &entry.data,
                            start_gen,
                            &mut cancel_rx,
                        )
                        .await
                        .is_err()
                        {
                            all_ok = false;
                            break;
                        }
                    }
                    if all_ok && *cancel_rx.borrow() == start_gen {
                        post_envelope_best_effort(&server, &token, &ready_env).await;
                    }
                });
            }
        }

        Ok(item)
    }

    async fn broadcast_envelope_best_effort(
        &self,
        envelope: &ClipboardSyncEnvelope,
    ) -> Result<(), ClipboardMgrError> {
        post_envelope_best_effort(&self.server_url, &self.agent_token, envelope).await;
        Ok(())
    }

    fn notify_relay_ready_waiter(&self, item_id: &str) {
        let waiter = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.relay_ready_waiters.get(item_id).cloned()
        };
        if let Some(n) = waiter {
            n.notify_waiters();
        }
    }

    fn register_relay_ready_waiter(&self, item_id: &str) -> Arc<tokio::sync::Notify> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            g.relay_ready_waiters
                .entry(item_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Notify::new())),
        )
    }

    fn unregister_relay_ready_waiter(&self, item_id: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.relay_ready_waiters.remove(item_id);
    }

    /// Receive an incoming encrypted Universal Clipboard sync broadcast from another own device.
    ///
    /// - `Text` & inline `ImagePng` (<= 5 MiB): verify `size_bytes` + `sha256`, write to OS
    ///   clipboard immediately, and stamp SHA-256 loop guard.
    /// - `Files` & large `ImagePng` (> 5 MiB with `transfer_source`):
    ///   - If total size <= `auto_fetch_max_bytes` (default 20 MiB): automatically pull over
    ///     P2P `:19092` `MHCB1` FIRST (falling back to chunked central relay on failure),
    ///     verify SHA-256, and immediately place the files/image on the receiver's OS clipboard!
    ///   - If total size > `auto_fetch_max_bytes`: record instant metadata card with
    ///     `fetch_state = "available"` (0 wasted bandwidth!) ready for 1-click on-demand pull.
    pub async fn handle_remote_sync(
        &self,
        value: serde_json::Value,
    ) -> Result<Option<ClipboardItem>, ClipboardMgrError> {
        let start_gen = self.current_generation();
        if self.logged_out.load(Ordering::Acquire) {
            return Ok(None);
        }
        let cfg = self.get_config();
        if !cfg.enabled {
            return Ok(None);
        }
        let is_cross_account = value
            .get("cross_account")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let superadmin_override = value
            .get("superadmin_override")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && value
                .get("auth_basis")
                .and_then(|v| v.as_str())
                .is_some_and(|b| b.eq_ignore_ascii_case("superadmin"));
        if is_cross_account && !superadmin_override {
            return Err(ClipboardMgrError::Validation(
                "universal clipboard sync is strictly single-account-only".into(),
            ));
        }

        let env: ClipboardSyncEnvelope = serde_json::from_value(value).map_err(|e| {
            ClipboardMgrError::Validation(format!("decode ClipboardSyncEnvelope: {e}"))
        })?;
        if !self.device_id.is_empty()
            && env.source_device_id.eq_ignore_ascii_case(&self.device_id)
        {
            return Ok(None);
        }

        if env.kind == ClipboardItemKind::Files {
            return self.handle_remote_files_sync(env, &cfg).await;
        }
        if env.kind == ClipboardItemKind::ImagePng
            && env.content_b64.trim().is_empty()
            && env.transfer_source.is_some()
        {
            return self.handle_remote_large_image_sync(env, &cfg).await;
        }

        let (raw, sha256, preview) =
            decode_and_validate_payload(env.kind, &env.content_b64, cfg.max_bytes)?;

        if env.size_bytes != raw.len() {
            return Err(ClipboardMgrError::Validation(format!(
                "clipboard envelope size_bytes ({}) does not match decoded length ({})",
                env.size_bytes,
                raw.len()
            )));
        }
        let expected_sha = env.sha256.trim();
        if expected_sha.len() != 64
            || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit())
            || !expected_sha.eq_ignore_ascii_case(&sha256)
        {
            return Err(ClipboardMgrError::Validation(format!(
                "clipboard envelope sha256 mismatch (declared {:?}, actual {sha256})",
                env.sha256
            )));
        }

        let image_mime = if env.kind == ClipboardItemKind::ImagePng {
            detect_raster_image_mime(&raw)
                .map(str::to_string)
                .or(env.image_mime)
        } else {
            None
        };
        let inline_history_b64 = match env.kind {
            ClipboardItemKind::Text if raw.len() <= INLINE_HISTORY_TEXT_MAX_BYTES => {
                Some(env.content_b64.trim().to_string())
            }
            ClipboardItemKind::ImagePng if raw.len() <= INLINE_HISTORY_IMAGE_PREVIEW_MAX_BYTES => {
                Some(env.content_b64.trim().to_string())
            }
            _ => None,
        };

        let item = ClipboardItem {
            id: env.id,
            source_device_id: env.source_device_id,
            source_device_name: env.source_device_name,
            kind: env.kind,
            preview,
            size_bytes: raw.len(),
            sha256: sha256.clone(),
            created_at_ms: env.created_at_ms,
            image_mime,
            content_b64: inline_history_b64,
            thumbnail_b64: env.thumbnail_b64,
            files: Vec::new(),
            transfer_source: env.transfer_source,
            fetch_state: Some("ready".to_string()),
            transport: env.transport.or_else(|| Some("inline".to_string())),
            local_paths: Vec::new(),
        };

        let _os_guard = self.os_clipboard_lock.lock().await;
        if !self.is_generation_current(start_gen) {
            return Ok(None);
        }

        match write_os_clipboard(env.kind, &raw).await {
            Ok(reencoded_sha) => {
                let now = now_unix_ms();
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !self.is_generation_current(start_gen) {
                    return Ok(None);
                }
                g.ring.mark_applied_to_os(sha256.clone(), now);
                if let Some(re_sha) = reencoded_sha {
                    g.ring.mark_applied_to_os(re_sha.clone(), now);
                    g.last_seen_sha = Some(re_sha);
                } else {
                    g.last_seen_sha = Some(sha256);
                }
                g.ring.record(item.clone(), raw);
            }
            Err(e) => {
                tracing::debug!(%e, "clipboard-sync: local OS clipboard write unavailable; recording in history without loop-guard stamp");
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !self.is_generation_current(start_gen) {
                    return Ok(None);
                }
                g.ring.record(item.clone(), raw);
            }
        }
        Ok(Some(item))
    }

    async fn handle_remote_files_sync(
        &self,
        env: ClipboardSyncEnvelope,
        cfg: &ClipboardSyncConfig,
    ) -> Result<Option<ClipboardItem>, ClipboardMgrError> {
        let start_gen = self.current_generation();
        if !self.is_generation_current(start_gen) {
            return Ok(None);
        }
        let (total_bytes, manifest_sha, preview) = validate_file_descriptors(&env.files)?;
        if env.size_bytes as u64 != total_bytes {
            return Err(ClipboardMgrError::Validation(format!(
                "files clipboard size_bytes ({}) does not match sum ({total_bytes})",
                env.size_bytes
            )));
        }
        if !env.sha256.trim().eq_ignore_ascii_case(&manifest_sha) {
            return Err(ClipboardMgrError::Validation(format!(
                "files clipboard manifest sha256 mismatch (declared {:?}, actual {manifest_sha})",
                env.sha256
            )));
        }

        let is_relay_ready = env.transport.as_deref() == Some("relay_ready");
        if is_relay_ready {
            self.notify_relay_ready_waiter(&env.id);
            let (already_ready, already_in_flight) = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let ready = g
                    .ring
                    .get_payload(&env.id)
                    .is_some_and(|(it, _)| it.fetch_state.as_deref() == Some("ready"));
                let in_flight = g
                    .in_flight_downloads
                    .contains_key(&(start_gen, env.id.clone()));
                (ready, in_flight)
            };
            // Single-owner fetch dedup (`Board B #7`): if an active fetch owner is already
            // downloading this item for the current generation, `notify_relay_ready_waiter`
            // already woke it — NEVER start a competing writer to the same `.part` file!
            if already_ready || already_in_flight {
                return Ok(None);
            }
        }

        let was_pending_relay = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.pending_relay_items.get(&env.id).copied() == Some(start_gen)
        };
        let should_auto_fetch = (total_bytes <= cfg.auto_fetch_max_bytes || (is_relay_ready && was_pending_relay))
            && env.transfer_source.is_some();

        if !should_auto_fetch {
            let item = ClipboardItem {
                id: env.id,
                source_device_id: env.source_device_id,
                source_device_name: env.source_device_name,
                kind: ClipboardItemKind::Files,
                preview,
                size_bytes: total_bytes as usize,
                sha256: manifest_sha,
                created_at_ms: env.created_at_ms,
                image_mime: None,
                content_b64: None,
                thumbnail_b64: env.thumbnail_b64,
                files: env.files,
                transfer_source: env.transfer_source,
                fetch_state: Some("available".to_string()),
                transport: env.transport.or_else(|| Some("p2p".to_string())),
                local_paths: Vec::new(),
            };
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_generation_current(start_gen) {
                return Ok(None);
            }
            g.ring.record(item.clone(), Vec::new());
            return Ok(Some(item));
        }

        // Auto-fetch <= auto_fetch_max_bytes: pull over P2P `:19092` FIRST, fallback to Relay!
        let src = env.transfer_source.as_ref().unwrap();
        match self
            .fetch_all_files_p2p_or_relay(&env.id, &env.files, src, start_gen)
            .await
        {
            Ok((paths, transport)) => {
                {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.pending_relay_items.remove(&env.id);
                }
                let local_paths: Vec<String> = paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                let item = ClipboardItem {
                    id: env.id,
                    source_device_id: env.source_device_id,
                    source_device_name: env.source_device_name,
                    kind: ClipboardItemKind::Files,
                    preview,
                    size_bytes: total_bytes as usize,
                    sha256: manifest_sha.clone(),
                    created_at_ms: env.created_at_ms,
                    image_mime: None,
                    content_b64: None,
                    thumbnail_b64: env.thumbnail_b64,
                    files: env.files,
                    transfer_source: env.transfer_source,
                    fetch_state: Some("ready".to_string()),
                    transport: Some(transport.to_string()),
                    local_paths,
                };
                let _os_guard = self.os_clipboard_lock.lock().await;
                if !self.is_generation_current(start_gen) {
                    let _ = std::fs::remove_dir_all(
                        self.cache_dir.join(sanitize_cache_segment(&item.id)),
                    );
                    return Ok(None);
                }
                let now = now_unix_ms();
                let fp = compute_paths_quick_fingerprint(&paths);
                match write_os_clipboard_files(&paths).await {
                    Ok(()) => {
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if !self.is_generation_current(start_gen) {
                            return Ok(None);
                        }
                        g.ring.mark_applied_to_os(manifest_sha.clone(), now);
                        g.last_seen_sha = Some(manifest_sha);
                        g.last_seen_files_fp = fp;
                        g.ring.record(item.clone(), Vec::new());
                    }
                    Err(e) => {
                        tracing::debug!(%e, "clipboard-sync: OS file clipboard write unavailable; kept cached files ready in history");
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if !self.is_generation_current(start_gen) {
                            return Ok(None);
                        }
                        // Stamp manifest SHA even when headless so re-pushing the same cached files won't echo.
                        g.ring.mark_applied_to_os(manifest_sha, now);
                        g.ring.record(item.clone(), Vec::new());
                    }
                }
                Ok(Some(item))
            }
            Err(e) => {
                if !self.is_generation_current(start_gen) {
                    return Ok(None);
                }
                tracing::warn!(error = %e, item_id = %env.id, "clipboard-sync: auto-fetch failed; tracking for relay_ready auto-resume");
                let item = ClipboardItem {
                    id: env.id.clone(),
                    source_device_id: env.source_device_id,
                    source_device_name: env.source_device_name,
                    kind: ClipboardItemKind::Files,
                    preview,
                    size_bytes: total_bytes as usize,
                    sha256: manifest_sha,
                    created_at_ms: env.created_at_ms,
                    image_mime: None,
                    content_b64: None,
                    thumbnail_b64: env.thumbnail_b64,
                    files: env.files,
                    transfer_source: env.transfer_source,
                    fetch_state: Some("available".to_string()),
                    transport: env.transport.or_else(|| Some("p2p".to_string())),
                    local_paths: Vec::new(),
                };
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !self.is_generation_current(start_gen) {
                    return Ok(None);
                }
                if !is_relay_ready {
                    g.pending_relay_items.insert(env.id, start_gen);
                }
                g.ring.record(item.clone(), Vec::new());
                Ok(Some(item))
            }
        }
    }

    async fn handle_remote_large_image_sync(
        &self,
        env: ClipboardSyncEnvelope,
        cfg: &ClipboardSyncConfig,
    ) -> Result<Option<ClipboardItem>, ClipboardMgrError> {
        let start_gen = self.current_generation();
        if !self.is_generation_current(start_gen) {
            return Ok(None);
        }
        if env.size_bytes == 0 || env.size_bytes > CLIPBOARD_IMAGE_MAX_BYTES {
            return Err(ClipboardMgrError::PayloadTooLarge(format!(
                "large image size {} exceeds 20 MiB limit",
                env.size_bytes
            )));
        }
        let expected_sha = env.sha256.trim().to_ascii_lowercase();
        if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ClipboardMgrError::Validation(
                "large image promise missing valid 64-hex sha256".into(),
            ));
        }
        let desc = ClipboardFileDescriptor {
            name: "clipboard-image.png".into(),
            size_bytes: env.size_bytes as u64,
            sha256: expected_sha.clone(),
            mime: env.image_mime.clone(),
            relative_path: None,
        };

        let is_relay_ready = env.transport.as_deref() == Some("relay_ready");
        if is_relay_ready {
            self.notify_relay_ready_waiter(&env.id);
            let (already_ready, already_in_flight) = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let ready = g
                    .ring
                    .get_payload(&env.id)
                    .is_some_and(|(it, _)| it.fetch_state.as_deref() == Some("ready"));
                let in_flight = g
                    .in_flight_downloads
                    .contains_key(&(start_gen, env.id.clone()));
                (ready, in_flight)
            };
            // Single-owner fetch dedup (`Board B #7`): if an active fetch owner is already
            // downloading this item for the current generation, `notify_relay_ready_waiter`
            // already woke it — NEVER start a competing writer to the same `.part` file!
            if already_ready || already_in_flight {
                return Ok(None);
            }
        }

        let was_pending_relay = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.pending_relay_items.get(&env.id).copied() == Some(start_gen)
        };
        let should_auto_fetch = ((env.size_bytes as u64) <= cfg.auto_fetch_max_bytes
            || (is_relay_ready && was_pending_relay))
            && env.transfer_source.is_some();
        if should_auto_fetch {
            let src = env.transfer_source.as_ref().unwrap();
            if let Ok((paths, transport)) = self
                .fetch_all_files_p2p_or_relay(&env.id, std::slice::from_ref(&desc), src, start_gen)
                .await
                && let Some(path) = paths.first()
                && let Ok(raw) = tokio::fs::read(path).await
            {
                {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    g.pending_relay_items.remove(&env.id);
                }
                let preview = build_preview(ClipboardItemKind::ImagePng, &raw);
                let item = ClipboardItem {
                    id: env.id,
                    source_device_id: env.source_device_id,
                    source_device_name: env.source_device_name,
                    kind: ClipboardItemKind::ImagePng,
                    preview,
                    size_bytes: raw.len(),
                    sha256: expected_sha.clone(),
                    created_at_ms: env.created_at_ms,
                    image_mime: detect_raster_image_mime(&raw)
                        .map(str::to_string)
                        .or(env.image_mime),
                    content_b64: None,
                    thumbnail_b64: env.thumbnail_b64,
                    files: Vec::new(),
                    transfer_source: env.transfer_source,
                    fetch_state: Some("ready".to_string()),
                    transport: Some(transport.to_string()),
                    local_paths: vec![path.to_string_lossy().into_owned()],
                };
                let _os_guard = self.os_clipboard_lock.lock().await;
                if !self.is_generation_current(start_gen) {
                    let _ = std::fs::remove_dir_all(
                        self.cache_dir.join(sanitize_cache_segment(&item.id)),
                    );
                    return Ok(None);
                }
                let now = now_unix_ms();
                if let Ok(re_sha) = write_os_clipboard(ClipboardItemKind::ImagePng, &raw).await {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !self.is_generation_current(start_gen) {
                        return Ok(None);
                    }
                    g.ring.mark_applied_to_os(expected_sha.clone(), now);
                    if let Some(rs) = re_sha {
                        g.ring.mark_applied_to_os(rs.clone(), now);
                        g.last_seen_sha = Some(rs);
                    } else {
                        g.last_seen_sha = Some(expected_sha);
                    }
                    g.ring.record(item.clone(), raw);
                } else {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !self.is_generation_current(start_gen) {
                        return Ok(None);
                    }
                    g.ring.record(item.clone(), raw);
                }
                return Ok(Some(item));
            }
            if !self.is_generation_current(start_gen) {
                return Ok(None);
            }
        }

        let item = ClipboardItem {
            id: env.id.clone(),
            source_device_id: env.source_device_id,
            source_device_name: env.source_device_name,
            kind: ClipboardItemKind::ImagePng,
            preview: format!(
                "Image ({:.1} MiB)",
                (env.size_bytes as f64) / (1024.0 * 1024.0)
            ),
            size_bytes: env.size_bytes,
            sha256: expected_sha,
            created_at_ms: env.created_at_ms,
            image_mime: env.image_mime,
            content_b64: None,
            thumbnail_b64: env.thumbnail_b64,
            files: Vec::new(),
            transfer_source: env.transfer_source,
            fetch_state: Some("available".to_string()),
            transport: env.transport.or_else(|| Some("p2p".to_string())),
            local_paths: Vec::new(),
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_generation_current(start_gen) {
            return Ok(None);
        }
        if should_auto_fetch && !is_relay_ready {
            g.pending_relay_items.insert(env.id, start_gen);
        }
        g.ring.record(item.clone(), Vec::new());
        Ok(Some(item))
    }

    async fn fetch_all_files_p2p_or_relay(
        &self,
        item_id: &str,
        files: &[ClipboardFileDescriptor],
        source: &ClipboardTransferSource,
        expected_gen: u64,
    ) -> Result<(Vec<PathBuf>, &'static str), ClipboardMgrError> {
        if !self.is_generation_current(expected_gen) {
            return Err(ClipboardMgrError::Validation(
                "clipboard transfer cancelled by logout".into(),
            ));
        }

        // Enforce strictly ONE fetch owner per `(expected_gen, item_id)` (`Board B #7`, `#5`):
        // concurrent callers clone a retained-state `watch::Receiver<bool>` WHILE holding the
        // `in_flight_downloads` lock so owner completion BEFORE waiter awaits `wait_for` NEVER hangs!
        struct FetchOwnerGuard<'a> {
            mgr: &'a ClipboardSyncManager,
            key: (u64, String),
            done_tx: Arc<watch::Sender<bool>>,
        }
        impl Drop for FetchOwnerGuard<'_> {
            fn drop(&mut self) {
                {
                    let mut g = self.mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(cur) = g.in_flight_downloads.get(&self.key)
                        && Arc::ptr_eq(cur, &self.done_tx)
                    {
                        g.in_flight_downloads.remove(&self.key);
                    }
                }
                let _ = self.done_tx.send(true);
            }
        }

        let owner_key = (expected_gen, item_id.to_string());
        let mut owner_cancel_rx = self.transfer_cancel_tx.subscribe();
        let _owner_guard = loop {
            if !self.is_generation_current(expected_gen) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard transfer cancelled by logout".into(),
                ));
            }
            let existing = {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(tx) = g.in_flight_downloads.get(&owner_key) {
                    Err(tx.subscribe())
                } else {
                    let (tx, _rx) = watch::channel(false);
                    let tx = Arc::new(tx);
                    g.in_flight_downloads
                        .insert(owner_key.clone(), Arc::clone(&tx));
                    Ok(tx)
                }
            };
            match existing {
                Ok(done_tx) => {
                    break FetchOwnerGuard {
                        mgr: self,
                        key: owner_key,
                        done_tx,
                    };
                }
                Err(mut existing_done_rx) => {
                    tokio::select! {
                        biased;
                        _ = wait_for_generation_change(&mut owner_cancel_rx, expected_gen) => {
                            return Err(ClipboardMgrError::Validation(
                                "clipboard transfer cancelled by logout".into(),
                            ));
                        }
                        _ = existing_done_rx.wait_for(|done| *done) => {}
                    }
                    // After the previous owner finishes, check if the item is already materialized & ready!
                    let already_materialized: Option<(Vec<PathBuf>, &'static str)> = {
                        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        g.ring.get_payload(item_id).and_then(|(it, _)| {
                            if it.fetch_state.as_deref() == Some("ready")
                                && it.local_paths.len() == files.len()
                                && it.local_paths.iter().all(|p| Path::new(p).is_file())
                            {
                                let tr = if it.transport.as_deref() == Some("relay") {
                                    "relay"
                                } else {
                                    "p2p"
                                };
                                Some((it.local_paths.iter().map(PathBuf::from).collect(), tr))
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(ready) = already_materialized {
                        return Ok(ready);
                    }
                }
            }
        };

        let item_dir = self.cache_dir.join(sanitize_cache_segment(item_id));
        tokio::fs::create_dir_all(&item_dir).await.map_err(|e| {
            ClipboardMgrError::Persistence(format!("create clipboard cache dir failed: {e}"))
        })?;
        // Ensure cache dir is readable by console user on macOS when daemon runs as root.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&self.cache_dir, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::set_permissions(&item_dir, std::fs::Permissions::from_mode(0o755));
        }

        let direct_secret = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .direct_secret
            .clone();

        let mut cancel_rx = self.transfer_cancel_tx.subscribe();
        let mut out_paths = Vec::with_capacity(files.len());
        let mut used_transport: &'static str = "p2p";

        for (idx, desc) in files.iter().enumerate() {
            if !self.is_generation_current(expected_gen) {
                let _ = tokio::fs::remove_dir_all(&item_dir).await;
                return Err(ClipboardMgrError::Validation(
                    "clipboard transfer cancelled by logout".into(),
                ));
            }
            // Allocate unique per-file index subdirectory `<item_id>/<idx>/<sanitized_filename>`
            // so equal basenames (e.g. two `report.pdf` files) NEVER collide (`P1 #14`).
            let (slot_dir, final_path) = allocate_indexed_file_path(&item_dir, idx, &desc.name);
            tokio::fs::create_dir_all(&slot_dir).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("create clipboard file slot dir failed: {e}"))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(&slot_dir, std::fs::Permissions::from_mode(0o755));
            }
            let safe_name = sanitize_cache_filename(&desc.name, idx);
            let part_path = slot_dir.join(format!(".{safe_name}.part"));

            let mut fetched_via: Option<&'static str> = None;

            // 1. P2P Overlay `:19092` (`MHCB1`) direct binary fast-path FIRST!
            if let Some(addr_str) = source.source_overlay_addr.as_deref()
                && let Ok(addr) = addr_str.trim().parse::<SocketAddr>()
                && is_allowed_direct_peer_ip(addr.ip())
            {
                let token = source
                    .fetch_token
                    .clone()
                    .or_else(|| {
                        direct_secret.as_deref().map(|s| {
                            compute_clipboard_pull_token(s, item_id, &desc.sha256, desc.size_bytes)
                        })
                    })
                    .unwrap_or_default();
                if !token.is_empty() {
                    let pull_res = tokio::select! {
                        biased;
                        _ = wait_for_generation_change(&mut cancel_rx, expected_gen) => {
                            let _ = tokio::fs::remove_file(&part_path).await;
                            let _ = tokio::fs::remove_dir_all(&item_dir).await;
                            return Err(ClipboardMgrError::Validation(
                                "clipboard transfer cancelled by logout".into(),
                            ));
                        }
                        res = pull_file_direct_mhcb1(
                            addr,
                            item_id,
                            idx as u32,
                            &token,
                            desc.size_bytes,
                            &desc.sha256,
                            &part_path,
                        ) => res,
                    };
                    match pull_res {
                        Ok(()) => {
                            fetched_via = Some("p2p");
                            self.p2p_pulls_completed.fetch_add(1, Ordering::Release);
                        }
                        Err(e) => {
                            let _ = tokio::fs::remove_file(&part_path).await;
                            tracing::debug!(
                                %addr,
                                item_id,
                                file_index = idx,
                                error = %e,
                                "clipboard-sync: P2P MHCB1 pull failed; trying central relay fallback"
                            );
                        }
                    }
                }
            }

            // 2. Central Relay chunked fallback if direct P2P failed or overlay addr absent!
            if fetched_via.is_none() && !self.server_url.is_empty() {
                let blob_id = source
                    .relay_blob_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(item_id);
                let ready_notify = self.register_relay_ready_waiter(item_id);
                let relay_res = tokio::select! {
                    biased;
                    _ = wait_for_generation_change(&mut cancel_rx, expected_gen) => {
                        self.unregister_relay_ready_waiter(item_id);
                        let _ = tokio::fs::remove_file(&part_path).await;
                        let _ = tokio::fs::remove_dir_all(&item_dir).await;
                        return Err(ClipboardMgrError::Validation(
                            "clipboard transfer cancelled by logout".into(),
                        ));
                    }
                    res = pull_file_relay_fallback_notified(
                        &self.server_url,
                        &self.agent_token,
                        blob_id,
                        idx as u32,
                        desc.size_bytes,
                        &desc.sha256,
                        &part_path,
                        Some(ready_notify),
                    ) => res,
                };
                self.unregister_relay_ready_waiter(item_id);
                if let Err(e) = relay_res {
                    let _ = tokio::fs::remove_file(&part_path).await;
                    return Err(e);
                }
                fetched_via = Some("relay");
                used_transport = "relay";
                self.relay_pulls_completed.fetch_add(1, Ordering::Release);
            }

            let Some(tr) = fetched_via else {
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err(ClipboardMgrError::OsClipboardUnavailable(
                    "failed to fetch clipboard file via P2P and no relay fallback is configured"
                        .into(),
                ));
            };
            if tr == "relay" {
                used_transport = "relay";
            }

            if !self.is_generation_current(expected_gen) {
                let _ = tokio::fs::remove_file(&part_path).await;
                let _ = tokio::fs::remove_dir_all(&item_dir).await;
                return Err(ClipboardMgrError::Validation(
                    "clipboard transfer cancelled by logout".into(),
                ));
            }
            tokio::fs::rename(&part_path, &final_path).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("commit fetched clipboard file: {e}"))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o644));
            }
            out_paths.push(final_path);
        }

        Ok((out_paths, used_transport))
    }

    /// Apply a history item to the local OS clipboard. For on-demand `Files` / large `ImagePng`
    /// items (> `auto_fetch_max_bytes`), pulls them first via P2P `:19092` (with Relay fallback),
    /// verifies SHA-256, writes them onto the OS clipboard, and optionally copies to Downloads.
    pub async fn apply(
        self: &Arc<Self>,
        req: ClipboardApplyRequest,
    ) -> Result<ClipboardApplyOutcome, ClipboardMgrError> {
        let start_gen = self.current_generation();
        if !self.is_generation_current(start_gen) {
            return Err(ClipboardMgrError::Validation(
                "clipboard sync stopped during logout".into(),
            ));
        }
        let _ = self.drain_pending_staging_cleanup();
        let item_id = req.item_id.trim().to_string();
        let (mut meta, mut raw) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.ring.get_payload(&item_id).ok_or_else(|| {
                ClipboardMgrError::NotFound(format!("clipboard history item `{item_id}` not found"))
            })?
        };

        // On-demand fetch for Files (or large P2P-promised ImagePng) if not yet materialized locally.
        if meta.kind == ClipboardItemKind::Files {
            let need_fetch = meta.local_paths.is_empty()
                || !meta.local_paths.iter().all(|p| Path::new(p).is_file());
            if need_fetch {
                let src = meta.transfer_source.as_ref().ok_or_else(|| {
                    ClipboardMgrError::NotFound(
                        "clipboard file item has no P2P or relay transfer source".into(),
                    )
                })?;
                let (paths, transport) = self
                    .fetch_all_files_p2p_or_relay(&meta.id, &meta.files, src, start_gen)
                    .await?;
                let local_paths: Vec<String> = paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !self.is_generation_current(start_gen) {
                    let _ = std::fs::remove_dir_all(
                        self.cache_dir.join(sanitize_cache_segment(&meta.id)),
                    );
                    return Err(ClipboardMgrError::Validation(
                        "clipboard apply cancelled by logout".into(),
                    ));
                }
                if let Some(updated) = g.ring.update_fetched(
                    &meta.id,
                    "ready",
                    Some(transport),
                    local_paths,
                    None,
                ) {
                    meta = updated;
                }
            }

            let saved_paths = if req.save_to_downloads {
                self.save_files_to_downloads_fenced(&meta.local_paths, start_gen, None)
                    .await?
            } else {
                Vec::new()
            };

            let path_bufs: Vec<PathBuf> = meta.local_paths.iter().map(PathBuf::from).collect();
            let _os_guard = self.os_clipboard_lock.lock().await;
            if !self.is_generation_current(start_gen) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard apply cancelled by logout".into(),
                ));
            }

            #[cfg(target_os = "macos")]
            if unsafe { libc::geteuid() } == 0 {
                // Root LaunchDaemon cannot access Aqua NSPasteboard directly; hand ready paths
                // cleanly to user-session `meshharbor-desktop`.
                let now = now_unix_ms();
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !self.is_generation_current(start_gen) {
                    return Err(ClipboardMgrError::Validation(
                        "clipboard apply cancelled by logout".into(),
                    ));
                }
                g.ring.mark_applied_to_os(meta.sha256.clone(), now);
                return Ok(ClipboardApplyOutcome {
                    local_paths: meta.local_paths.clone(),
                    saved_paths,
                    item: meta,
                    deferred_to_desktop_bridge: true,
                });
            }

            let mut deferred = false;
            match write_os_clipboard_files(&path_bufs).await {
                Ok(()) => {
                    let now = now_unix_ms();
                    let fp = compute_paths_quick_fingerprint(&path_bufs);
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !self.is_generation_current(start_gen) {
                        return Err(ClipboardMgrError::Validation(
                            "clipboard apply cancelled by logout".into(),
                        ));
                    }
                    g.ring.mark_applied_to_os(meta.sha256.clone(), now);
                    g.last_seen_sha = Some(meta.sha256.clone());
                    g.last_seen_files_fp = fp;
                }
                Err(e) => {
                    if !saved_paths.is_empty() {
                        deferred = true;
                    } else {
                        return Err(e);
                    }
                }
            }

            return Ok(ClipboardApplyOutcome {
                local_paths: meta.local_paths.clone(),
                saved_paths,
                item: meta,
                deferred_to_desktop_bridge: deferred,
            });
        }

        // Large promised image (> 5 MiB) fetched on-demand.
        if meta.kind == ClipboardItemKind::ImagePng && raw.is_empty() {
            if let Some(src) = meta.transfer_source.as_ref() {
                let desc = ClipboardFileDescriptor {
                    name: "clipboard-image.png".into(),
                    size_bytes: meta.size_bytes as u64,
                    sha256: meta.sha256.clone(),
                    mime: meta.image_mime.clone(),
                    relative_path: None,
                };
                let (paths, transport) = self
                    .fetch_all_files_p2p_or_relay(
                        &meta.id,
                        std::slice::from_ref(&desc),
                        src,
                        start_gen,
                    )
                    .await?;
                if let Some(p) = paths.first() {
                    raw = tokio::fs::read(p).await.map_err(|e| {
                        ClipboardMgrError::Persistence(format!("read fetched image: {e}"))
                    })?;
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !self.is_generation_current(start_gen) {
                        let _ = std::fs::remove_dir_all(
                            self.cache_dir.join(sanitize_cache_segment(&meta.id)),
                        );
                        return Err(ClipboardMgrError::Validation(
                            "clipboard apply cancelled by logout".into(),
                        ));
                    }
                    if let Some(updated) = g.ring.update_fetched(
                        &meta.id,
                        "ready",
                        Some(transport),
                        vec![p.to_string_lossy().into_owned()],
                        Some(raw.clone()),
                    ) {
                        meta = updated;
                    }
                }
            }
        }

        let _os_guard = self.os_clipboard_lock.lock().await;
        if !self.is_generation_current(start_gen) {
            return Err(ClipboardMgrError::Validation(
                "clipboard apply cancelled by logout".into(),
            ));
        }

        #[cfg(target_os = "macos")]
        if unsafe { libc::geteuid() } == 0 {
            let now = now_unix_ms();
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_generation_current(start_gen) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard apply cancelled by logout".into(),
                ));
            }
            g.ring.mark_applied_to_os(meta.sha256.clone(), now);
            return Ok(ClipboardApplyOutcome {
                local_paths: meta.local_paths.clone(),
                saved_paths: Vec::new(),
                item: meta,
                deferred_to_desktop_bridge: true,
            });
        }

        let reencoded_sha = write_os_clipboard(meta.kind, &raw).await?;
        let now = now_unix_ms();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_generation_current(start_gen) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard apply cancelled by logout".into(),
                ));
            }
            g.ring.mark_applied_to_os(meta.sha256.clone(), now);
            if let Some(re_sha) = reencoded_sha {
                g.ring.mark_applied_to_os(re_sha.clone(), now);
                g.last_seen_sha = Some(re_sha);
            } else {
                g.last_seen_sha = Some(meta.sha256.clone());
            }
        }
        Ok(ClipboardApplyOutcome {
            local_paths: meta.local_paths.clone(),
            saved_paths: Vec::new(),
            item: meta,
            deferred_to_desktop_bridge: false,
        })
    }

    pub fn should_skip_os_clipboard_tick(cfg: &ClipboardSyncConfig, os_concealed: bool) -> bool {
        !cfg.enabled || (cfg.ignore_concealed && os_concealed)
    }

    /// Spawn a cancellable desktop OS clipboard monitor loop watching Files -> Image -> Text
    /// (in priority order so Finder/Explorer file copies sync files instead of filename text!).
    pub fn spawn_desktop_monitor(self: &Arc<Self>) {
        #[cfg(all(feature = "clipboard", not(feature = "router")))]
        {
            let _ = self.drain_pending_staging_cleanup();
            if self.logged_out.swap(false, Ordering::SeqCst) {
                let next_gen = self
                    .account_generation
                    .fetch_add(1, Ordering::SeqCst)
                    .wrapping_add(1);
                self.transfer_cancel_tx.send_replace(next_gen);
            }
            self.monitor_cancel_tx.send_replace(false);
            let mut cancel_rx = self.monitor_cancel_tx.subscribe();
            let weak_mgr = Arc::downgrade(self);
            let mgr_for_store = Arc::clone(self);

            let handle = tokio::spawn(async move {
                #[cfg(target_os = "macos")]
                if unsafe { libc::geteuid() } == 0 {
                    tracing::info!(
                        "clipboard-sync: running as root LaunchDaemon outside Aqua session; deferring OS pasteboard bridge to user-session meshharbor-desktop"
                    );
                    return;
                }

                #[cfg(target_os = "linux")]
                let mut logged_headless_skip = false;
                let mut interval = tokio::time::interval(Duration::from_millis(900));
                let mut tick_count: u64 = 0;
                loop {
                    tokio::select! {
                        biased;
                        changed = cancel_rx.changed() => {
                            if changed.is_err() || *cancel_rx.borrow() {
                                break;
                            }
                        }
                        _ = interval.tick() => {
                            if *cancel_rx.borrow() {
                                break;
                            }
                            let Some(mgr) = weak_mgr.upgrade() else {
                                break;
                            };
                            if mgr.logged_out.load(Ordering::Acquire) {
                                break;
                            }
                            tick_count = tick_count.wrapping_add(1);
                            if mgr.pending_staging_cleanup_count() > 0 {
                                let _ = mgr.drain_pending_staging_cleanup();
                            }
                            if tick_count % 300 == 0 {
                                sweep_expired_cache_dirs(&mgr.cache_dir, CLIPBOARD_CACHE_TTL_MS);
                            }
                            let cfg = mgr.get_config();
                            if !cfg.enabled {
                                continue;
                            }
                            #[cfg(target_os = "linux")]
                            {
                                let has_gui_env = std::env::var_os("DISPLAY")
                                    .is_some_and(|v| !v.is_empty())
                                    || std::env::var_os("WAYLAND_DISPLAY")
                                        .is_some_and(|v| !v.is_empty());
                                let has_vd = crate::virtual_desktop::current_target().is_some();
                                if !has_gui_env && !has_vd {
                                    if !logged_headless_skip {
                                        logged_headless_skip = true;
                                        tracing::info!(
                                            "clipboard-sync: headless Linux session (no DISPLAY/WAYLAND_DISPLAY); skipping OS clipboard monitor (CLI/HTTP/P2P relay remains active)"
                                        );
                                    }
                                    continue;
                                }
                                logged_headless_skip = false;
                            }

                            let max_bytes = cfg.max_bytes.min(CLIPBOARD_MAX_BYTES);
                            enum ObservedClipboard {
                                None,
                                Files(Vec<String>),
                                Bytes(ClipboardItemKind, Vec<u8>),
                            }

                            let observed = {
                                let _os_guard = mgr.os_clipboard_lock.lock().await;
                                if mgr.logged_out.load(Ordering::Acquire) || *cancel_rx.borrow() {
                                    break;
                                }
                                if cfg.ignore_concealed {
                                    let concealed = mgr.check_native_os_clipboard_concealed().await;
                                    if Self::should_skip_os_clipboard_tick(&cfg, concealed) {
                                        continue;
                                    }
                                }

                                // Priority 1: Native OS File list (Finder / Explorer / Nautilus copy).
                                if let Ok(Some(paths)) = read_os_clipboard_files_snapshot().await {
                                    let existing_files: Vec<PathBuf> = paths
                                        .into_iter()
                                        .filter(|p| p.is_file())
                                        .take(CLIPBOARD_MAX_FILES_PER_ITEM)
                                        .collect();
                                    if !existing_files.is_empty() {
                                        if let Some(fp) = compute_paths_quick_fingerprint(&existing_files) {
                                            let mut g = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                                            if g.last_seen_files_fp.as_deref() == Some(fp.as_str()) {
                                                ObservedClipboard::None
                                            } else {
                                                g.last_seen_files_fp = Some(fp);
                                                ObservedClipboard::Files(
                                                    existing_files
                                                        .into_iter()
                                                        .map(|p| p.to_string_lossy().into_owned())
                                                        .collect(),
                                                )
                                            }
                                        } else {
                                            ObservedClipboard::None
                                        }
                                    } else {
                                        ObservedClipboard::None
                                    }
                                } else if let Ok(Some((kind, raw))) =
                                    read_os_clipboard_snapshot(max_bytes).await
                                {
                                    if validate_raw_payload(kind, &raw, max_bytes).is_err() {
                                        ObservedClipboard::None
                                    } else {
                                        let sha = sha256_hex(&raw);
                                        let now = now_unix_ms();
                                        let mut g =
                                            mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                                        g.last_seen_files_fp = None;
                                        if g.last_seen_sha.as_deref() == Some(sha.as_str()) {
                                            ObservedClipboard::None
                                        } else {
                                            let is_echo = g.ring.is_loop_echo(&sha, now);
                                            g.last_seen_sha = Some(sha);
                                            if is_echo {
                                                ObservedClipboard::None
                                            } else {
                                                ObservedClipboard::Bytes(kind, raw)
                                            }
                                        }
                                    }
                                } else {
                                    ObservedClipboard::None
                                }
                            };

                            match observed {
                                ObservedClipboard::None => {}
                                ObservedClipboard::Files(file_paths) => {
                                    let _ = mgr
                                        .push(
                                            ClipboardPushRequest {
                                                kind: ClipboardItemKind::Files,
                                                content_b64: String::new(),
                                                image_mime: None,
                                                file_paths,
                                                files: Vec::new(),
                                                inline_files_b64: Vec::new(),
                                            },
                                            None,
                                            &[],
                                        )
                                        .await;
                                }
                                ObservedClipboard::Bytes(kind, raw) => {
                                    let b64 = B64.encode(&raw);
                                    let _ = mgr
                                        .push(
                                            ClipboardPushRequest {
                                                kind,
                                                content_b64: b64,
                                                image_mime: None,
                                                file_paths: Vec::new(),
                                                files: Vec::new(),
                                                inline_files_b64: Vec::new(),
                                            },
                                            None,
                                            &[],
                                        )
                                        .await;
                                }
                            }
                        }
                    }
                }
            });

            tokio::spawn(async move {
                let mut slot = mgr_for_store.monitor_task.lock().await;
                if let Some(prev) = slot.replace(handle) {
                    prev.abort();
                }
            });
        }
        #[cfg(not(all(feature = "clipboard", not(feature = "router"))))]
        {
            let _ = self;
        }
    }
}

async fn write_pull_response_hdr(
    stream: &mut TcpStream,
    resp: &DirectPullResponseHeader,
) -> Result<(), ClipboardMgrError> {
    let bytes = serde_json::to_vec(resp)
        .map_err(|e| ClipboardMgrError::Persistence(format!("encode MHCB1 resp: {e}")))?;
    let len = (bytes.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 resp len: {e}")))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 resp hdr: {e}")))?;
    Ok(())
}

/// Pull a single file directly from `addr` over HarborFabric overlay TCP (`MHCB1`, 0% Base64),
/// streaming straight into `dest_part` with a per-chunk inactivity read deadline (`P2 #11`),
/// cleaning up `dest_part` on failure, and verifying exact byte count and SHA-256.
async fn pull_file_direct_mhcb1(
    addr: SocketAddr,
    item_id: &str,
    file_index: u32,
    auth_token: &str,
    expected_size: u64,
    expected_sha256: &str,
    dest_part: &Path,
) -> Result<(), ClipboardMgrError> {
    pull_file_direct_mhcb1_with_timeout(
        addr,
        item_id,
        file_index,
        auth_token,
        expected_size,
        expected_sha256,
        dest_part,
        MHCB1_READ_IDLE_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pull_file_direct_mhcb1_with_timeout(
    addr: SocketAddr,
    item_id: &str,
    file_index: u32,
    auth_token: &str,
    expected_size: u64,
    expected_sha256: &str,
    dest_part: &Path,
    read_idle_timeout: Duration,
) -> Result<(), ClipboardMgrError> {
    let mut stream = tokio::time::timeout(MHCB1_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ClipboardMgrError::OsClipboardUnavailable("MHCB1 connect timeout".into()))?
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 connect: {e}")))?;
    let _ = stream.set_nodelay(true);

    let req_hdr = DirectPullRequestHeader {
        item_id: item_id.to_string(),
        file_index,
        auth_token: auth_token.to_string(),
    };
    let hdr_bytes = serde_json::to_vec(&req_hdr)
        .map_err(|e| ClipboardMgrError::Persistence(format!("encode MHCB1 req: {e}")))?;

    tokio::time::timeout(MHCB1_HANDSHAKE_TIMEOUT, async {
        stream.write_all(CLIPBOARD_PULL_MAGIC).await?;
        stream.write_all(&(hdr_bytes.len() as u32).to_be_bytes()).await?;
        stream.write_all(&hdr_bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| ClipboardMgrError::OsClipboardUnavailable("MHCB1 request write timeout".into()))?
    .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 write req: {e}")))?;

    let mut resp_len_buf = [0u8; 4];
    tokio::time::timeout(MHCB1_HANDSHAKE_TIMEOUT, stream.read_exact(&mut resp_len_buf))
        .await
        .map_err(|_| ClipboardMgrError::OsClipboardUnavailable("MHCB1 resp timeout".into()))?
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 resp len: {e}")))?;
    let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > MHCB1_HEADER_MAX_BYTES {
        return Err(ClipboardMgrError::Validation("invalid MHCB1 response header length".into()));
    }
    let mut resp_bytes = vec![0u8; resp_len];
    tokio::time::timeout(MHCB1_HANDSHAKE_TIMEOUT, stream.read_exact(&mut resp_bytes))
        .await
        .map_err(|_| ClipboardMgrError::OsClipboardUnavailable("MHCB1 resp body timeout".into()))?
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 resp body: {e}")))?;
    let resp: DirectPullResponseHeader = serde_json::from_slice(&resp_bytes)
        .map_err(|e| ClipboardMgrError::Validation(format!("decode MHCB1 resp: {e}")))?;
    if !resp.ok {
        return Err(ClipboardMgrError::OsClipboardUnavailable(
            resp.error.unwrap_or_else(|| "MHCB1 pull rejected by source".into()),
        ));
    }
    if resp.size_bytes != expected_size {
        return Err(ClipboardMgrError::Validation(format!(
            "MHCB1 size mismatch: expected {expected_size}, peer advertised {}",
            resp.size_bytes
        )));
    }

    let mut file = tokio::fs::File::create(dest_part).await.map_err(|e| {
        ClipboardMgrError::Persistence(format!("create clipboard .part file: {e}"))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; MHCB1_IO_CHUNK_BYTES];
    let mut remaining = expected_size;
    let body_res: Result<(), ClipboardMgrError> = async {
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = tokio::time::timeout(read_idle_timeout, stream.read(&mut buf[..want]))
                .await
                .map_err(|_| {
                    ClipboardMgrError::OsClipboardUnavailable(format!(
                        "MHCB1 body read inactivity timeout after {}ms",
                        read_idle_timeout.as_millis()
                    ))
                })?
                .map_err(|e| {
                    ClipboardMgrError::OsClipboardUnavailable(format!("MHCB1 read stream: {e}"))
                })?;
            if n == 0 {
                return Err(ClipboardMgrError::OsClipboardUnavailable(
                    "MHCB1 stream closed prematurely".into(),
                ));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("write clipboard .part file: {e}"))
            })?;
            remaining -= n as u64;
        }
        file.flush().await.map_err(|e| {
            ClipboardMgrError::Persistence(format!("flush clipboard .part file: {e}"))
        })?;
        Ok(())
    }
    .await;

    drop(file);
    if let Err(err) = body_res {
        let _ = tokio::fs::remove_file(dest_part).await;
        return Err(err);
    }

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = tokio::fs::remove_file(dest_part).await;
        return Err(ClipboardMgrError::Validation(format!(
            "MHCB1 SHA-256 mismatch (expected {}, actual {actual_sha})",
            expected_sha256.trim()
        )));
    }
    Ok(())
}

/// Stream a file or memory buffer to the Central Relay chunked blob endpoint in bounded
/// `2 MiB` chunks across the full `<= 512 MiB` range without buffering whole disk files in RAM,
/// aborting immediately if `cancel_rx` changes generation (`P1 #15`, `P2 #9`).
async fn upload_relay_blob_from_source(
    server_url: &str,
    agent_token: &str,
    item_id: &str,
    file_index: u32,
    source: &OutboundDataSource,
    expected_gen: u64,
    cancel_rx: &mut watch::Receiver<u64>,
) -> Result<(), ClipboardMgrError> {
    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("http client: {e}")))?;

    match source {
        OutboundDataSource::Memory(bytes) => {
            if bytes.is_empty() {
                return Ok(());
            }
            let total_chunks = bytes.len().div_ceil(RELAY_BLOB_CHUNK_BYTES).max(1);
            for (chunk_idx, chunk) in bytes.chunks(RELAY_BLOB_CHUNK_BYTES).enumerate() {
                if *cancel_rx.borrow() != expected_gen {
                    return Err(ClipboardMgrError::Validation(
                        "relay upload cancelled by logout".into(),
                    ));
                }
                let url = format!(
                    "{server_url}/api/account/clipboard/blobs/{item_id}/{file_index}?chunk_index={chunk_idx}&total_chunks={total_chunks}"
                );
                let mut req = client.put(&url).body(chunk.to_vec());
                if !agent_token.is_empty() {
                    req = req.bearer_auth(agent_token);
                }
                let resp = tokio::select! {
                    biased;
                    _ = wait_for_generation_change(cancel_rx, expected_gen) => {
                        return Err(ClipboardMgrError::Validation(
                            "relay upload cancelled by logout".into(),
                        ));
                    }
                    r = req.send() => r.map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("relay blob put: {e}")))?,
                };
                if !resp.status().is_success() {
                    return Err(ClipboardMgrError::OsClipboardUnavailable(format!(
                        "relay blob put returned HTTP {}",
                        resp.status().as_u16()
                    )));
                }
            }
            Ok(())
        }
        OutboundDataSource::DiskPath(path) => {
            let meta = tokio::fs::metadata(path).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("stat clipboard upload source: {e}"))
            })?;
            let total_bytes = meta.len();
            if total_bytes == 0 {
                return Ok(());
            }
            if total_bytes > CLIPBOARD_FILES_MAX_BYTES {
                return Err(ClipboardMgrError::PayloadTooLarge(format!(
                    "clipboard upload source ({total_bytes} bytes) exceeds 512 MiB limit"
                )));
            }
            let total_chunks = (total_bytes as usize).div_ceil(RELAY_BLOB_CHUNK_BYTES).max(1);
            let mut file = tokio::fs::File::open(path).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("open clipboard upload source: {e}"))
            })?;
            let mut remaining = total_bytes;
            let mut chunk_idx = 0usize;
            while remaining > 0 {
                if *cancel_rx.borrow() != expected_gen {
                    return Err(ClipboardMgrError::Validation(
                        "relay upload cancelled by logout".into(),
                    ));
                }
                let want = (remaining as usize).min(RELAY_BLOB_CHUNK_BYTES);
                let mut chunk = vec![0u8; want];
                file.read_exact(&mut chunk).await.map_err(|e| {
                    ClipboardMgrError::Persistence(format!("read clipboard upload chunk: {e}"))
                })?;
                let url = format!(
                    "{server_url}/api/account/clipboard/blobs/{item_id}/{file_index}?chunk_index={chunk_idx}&total_chunks={total_chunks}"
                );
                let mut req = client.put(&url).body(chunk);
                if !agent_token.is_empty() {
                    req = req.bearer_auth(agent_token);
                }
                let resp = tokio::select! {
                    biased;
                    _ = wait_for_generation_change(cancel_rx, expected_gen) => {
                        return Err(ClipboardMgrError::Validation(
                            "relay upload cancelled by logout".into(),
                        ));
                    }
                    r = req.send() => r.map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("relay blob put: {e}")))?,
                };
                if !resp.status().is_success() {
                    return Err(ClipboardMgrError::OsClipboardUnavailable(format!(
                        "relay blob put returned HTTP {}",
                        resp.status().as_u16()
                    )));
                }
                remaining -= want as u64;
                chunk_idx += 1;
            }
            Ok(())
        }
    }
}

/// Download a file from the Central Relay chunked blob fallback endpoint, retrying bounded
/// transient `404`/`425`/`503` responses while the sender's chunked upload is still in flight
/// (`P2 #8`), waking immediately on explicit `"relay_ready"` notification (`Board B P2 #1`),
/// cleaning up `dest_part` on failure, and verifying exact byte count and SHA-256.
#[allow(clippy::too_many_arguments)]
async fn pull_file_relay_fallback_notified(
    server_url: &str,
    agent_token: &str,
    item_id: &str,
    file_index: u32,
    expected_size: u64,
    expected_sha256: &str,
    dest_part: &Path,
    relay_ready_notify: Option<Arc<tokio::sync::Notify>>,
) -> Result<(), ClipboardMgrError> {
    pull_file_relay_fallback_with_retry_delays_notified(
        server_url,
        agent_token,
        item_id,
        file_index,
        expected_size,
        expected_sha256,
        dest_part,
        RELAY_FALLBACK_RETRY_DELAYS_MS,
        relay_ready_notify,
    )
    .await
}

async fn fetch_relay_chunk_with_retries(
    client: &reqwest::Client,
    url: &str,
    agent_token: &str,
    retry_delays_ms: &[u64],
    relay_ready_notify: Option<&tokio::sync::Notify>,
) -> Result<reqwest::Response, ClipboardMgrError> {
    let mut attempt = 0usize;
    loop {
        let mut req = client.get(url);
        if !agent_token.is_empty() {
            req = req.bearer_auth(agent_token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("relay blob get: {e}")))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let retryable = matches!(status.as_u16(), 404 | 425 | 503);
        if retryable && attempt < retry_delays_ms.len() {
            let sleep_fut = tokio::time::sleep(Duration::from_millis(retry_delays_ms[attempt]));
            if let Some(notify) = relay_ready_notify {
                tokio::select! {
                    _ = sleep_fut => {}
                    _ = notify.notified() => {}
                }
            } else {
                sleep_fut.await;
            }
            attempt += 1;
            continue;
        }
        return Err(ClipboardMgrError::OsClipboardUnavailable(format!(
            "relay blob get returned HTTP {}",
            status.as_u16()
        )));
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn pull_file_relay_fallback_with_retry_delays(
    server_url: &str,
    agent_token: &str,
    item_id: &str,
    file_index: u32,
    expected_size: u64,
    expected_sha256: &str,
    dest_part: &Path,
    retry_delays_ms: &[u64],
) -> Result<(), ClipboardMgrError> {
    pull_file_relay_fallback_with_retry_delays_notified(
        server_url,
        agent_token,
        item_id,
        file_index,
        expected_size,
        expected_sha256,
        dest_part,
        retry_delays_ms,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pull_file_relay_fallback_with_retry_delays_notified(
    server_url: &str,
    agent_token: &str,
    item_id: &str,
    file_index: u32,
    expected_size: u64,
    expected_sha256: &str,
    dest_part: &Path,
    retry_delays_ms: &[u64],
    relay_ready_notify: Option<Arc<tokio::sync::Notify>>,
) -> Result<(), ClipboardMgrError> {
    let client = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("http client: {e}")))?;

    let mut file = tokio::fs::File::create(dest_part).await.map_err(|e| {
        ClipboardMgrError::Persistence(format!("create relay fallback .part file: {e}"))
    })?;
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;

    let download_res: Result<(), ClipboardMgrError> = async {
        // Fetch chunk 0 first (retrying bounded 404/425/503 while upload finishes); inspect
        // `X-MeshHarbor-Total-Chunks` to fetch remaining chunks cleanly.
        let first_url = format!(
            "{server_url}/api/account/clipboard/blobs/{item_id}/{file_index}?chunk_index=0"
        );
        let resp0 = fetch_relay_chunk_with_retries(
            &client,
            &first_url,
            agent_token,
            retry_delays_ms,
            relay_ready_notify.as_deref(),
        )
        .await?;
        let total_chunks: usize = resp0
            .headers()
            .get("x-meshharbor-total-chunks")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, 256);
        let bytes0 = resp0
            .bytes()
            .await
            .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("relay blob read: {e}")))?;
        hasher.update(&bytes0);
        file.write_all(&bytes0)
            .await
            .map_err(|e| ClipboardMgrError::Persistence(format!("relay write: {e}")))?;
        received += bytes0.len() as u64;

        for chunk_idx in 1..total_chunks {
            let url = format!(
                "{server_url}/api/account/clipboard/blobs/{item_id}/{file_index}?chunk_index={chunk_idx}"
            );
            let resp = fetch_relay_chunk_with_retries(
                &client,
                &url,
                agent_token,
                retry_delays_ms,
                relay_ready_notify.as_deref(),
            )
            .await?;
            let bytes = resp.bytes().await.map_err(|e| {
                ClipboardMgrError::OsClipboardUnavailable(format!("relay chunk read: {e}"))
            })?;
            hasher.update(&bytes);
            file.write_all(&bytes)
                .await
                .map_err(|e| ClipboardMgrError::Persistence(format!("relay write: {e}")))?;
            received += bytes.len() as u64;
            if received > expected_size {
                return Err(ClipboardMgrError::Validation(
                    "relay blob exceeded declared file size".into(),
                ));
            }
        }

        file.flush()
            .await
            .map_err(|e| ClipboardMgrError::Persistence(format!("relay flush: {e}")))?;
        Ok(())
    }
    .await;

    drop(file);
    if let Err(err) = download_res {
        let _ = tokio::fs::remove_file(dest_part).await;
        return Err(err);
    }

    if received != expected_size {
        let _ = tokio::fs::remove_file(dest_part).await;
        return Err(ClipboardMgrError::Validation(format!(
            "relay blob size mismatch (expected {expected_size}, received {received})"
        )));
    }
    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = tokio::fs::remove_file(dest_part).await;
        return Err(ClipboardMgrError::Validation(format!(
            "relay blob SHA-256 mismatch (expected {}, actual {actual_sha})",
            expected_sha256.trim()
        )));
    }
    Ok(())
}

fn inspect_local_files(
    raw_paths: &[String],
) -> Result<Vec<(PathBuf, ClipboardFileDescriptor)>, ClipboardMgrError> {
    let mut out = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = PathBuf::from(trimmed);
        // Zero annoying symlink/path rejections: follow standard OS `metadata()` so copied
        // files or symlinks to files work effortlessly!
        let meta = std::fs::metadata(&path).map_err(|e| {
            ClipboardMgrError::Validation(format!("cannot read file `{trimmed}`: {e}"))
        })?;
        if !meta.is_file() {
            continue;
        }
        let size_bytes = meta.len();
        if size_bytes > CLIPBOARD_FILES_MAX_BYTES {
            return Err(ClipboardMgrError::PayloadTooLarge(format!(
                "file `{trimmed}` ({size_bytes} bytes) exceeds 512 MiB clipboard limit"
            )));
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .to_string();
        let mut f = std::fs::File::open(&path).map_err(|e| {
            ClipboardMgrError::Persistence(format!("open file `{trimmed}` for sha256: {e}"))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf).map_err(|e| {
                ClipboardMgrError::Persistence(format!("hash file `{trimmed}`: {e}"))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let sha256 = hex::encode(hasher.finalize());
        let mime = Some(guess_mime_from_filename(&name));
        out.push((
            path,
            ClipboardFileDescriptor {
                name,
                size_bytes,
                sha256,
                mime,
                relative_path: None,
            },
        ));
    }
    if out.is_empty() {
        return Err(ClipboardMgrError::Validation(
            "no readable files found in clipboard file_paths".into(),
        ));
    }
    Ok(out)
}

fn compute_paths_quick_fingerprint(paths: &[PathBuf]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"mhcb-fp-v1\0");
    for p in paths {
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
        if let Ok(meta) = std::fs::metadata(p) {
            h.update(meta.len().to_le_bytes());
            if let Ok(modified) = meta.modified()
                && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
            {
                h.update(dur.as_nanos().to_le_bytes());
            }
        }
        h.update(b"\0");
    }
    Some(hex::encode(h.finalize()))
}

async fn post_envelope_best_effort(
    server_url: &str,
    agent_token: &str,
    envelope: &ClipboardSyncEnvelope,
) {
    if server_url.is_empty() || agent_token.is_empty() {
        return;
    }
    let url = format!("{server_url}/api/account/clipboard/push");
    let Ok(client) = meshharbor_node_core::http_client::builder()
        .timeout(Duration::from_secs(8))
        .build()
    else {
        return;
    };
    match client
        .post(&url)
        .bearer_auth(agent_token)
        .json(envelope)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            tracing::warn!(
                status = resp.status().as_u16(),
                "clipboard-sync: central relay rejected push"
            );
        }
        Err(e) => {
            tracing::debug!(%e, "clipboard-sync: central relay unreachable (kept in local ring)");
        }
    }
}

impl ClipboardSyncManager {
    /// Stage Downloads copies into hidden temp files tracked under `active_staging_copies`
    /// and fenced by `logout_commit_lock` from BEFORE creating any temp file through atomic
    /// final rename (`Board B #2`).
    ///
    /// Guarantees:
    /// - `clear_on_logout()` cancels, synchronously joins, and removes every in-flight staging
    ///   temp file BEFORE returning, so zero old-account plaintext survives logout in Downloads.
    /// - Every chunk checks cancellation & `account_generation` so even large copies abort immediately.
    async fn save_files_to_downloads_fenced(
        self: &Arc<Self>,
        local_paths: &[String],
        expected_gen: u64,
        dl_dir_override: Option<PathBuf>,
    ) -> Result<Vec<String>, ClipboardMgrError> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let _ = self.drain_pending_staging_cleanup();

        let copy_id = self.next_staging_copy_id.fetch_add(1, Ordering::AcqRel);
        let cancel = tokio_util::sync::CancellationToken::new();
        let tracked_tmp_paths: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let (done_tx, done_rx) = watch::channel(false);

        // Register under `logout_commit_lock` + verify `account_generation` STRICTLY BEFORE
        // creating any directory or temp file in Downloads (`Board B #2`)!
        {
            let _commit_guard = self.logout_commit_lock.lock().await;
            if !self.is_generation_current(expected_gen) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard apply cancelled by logout".into(),
                ));
            }
            self.active_staging_copies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    copy_id,
                    ActiveStagingCopy {
                        cancel: cancel.clone(),
                        tmp_paths: Arc::clone(&tracked_tmp_paths),
                        done_rx,
                    },
                );
        }

        // RAII cleanup guard attached directly to this staging copy worker (`Board B #2`):
        // even if a blocked FS syscall returns AFTER logout's join timeout, unwinding/dropping
        // this guard immediately unlinks all uncommitted staging files (or retains failed
        // removals in `pending_staging_cleanup` — NEVER discarding cleanup ownership!).
        struct StagingFileCleanupGuard {
            mgr: Arc<ClipboardSyncManager>,
            copy_id: u64,
            tmp_paths: Arc<Mutex<Vec<PathBuf>>>,
            done_tx: watch::Sender<bool>,
        }
        impl Drop for StagingFileCleanupGuard {
            fn drop(&mut self) {
                let leftovers: Vec<PathBuf> = self
                    .tmp_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .drain(..)
                    .collect();
                let mut any_failed = false;
                for p in leftovers {
                    if !self.mgr.remove_staging_file_or_retain(p) {
                        any_failed = true;
                    }
                }
                self.mgr
                    .active_staging_copies
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.copy_id);
                if any_failed || self.mgr.pending_staging_cleanup_count() > 0 {
                    self.mgr.ensure_staging_cleanup_reaper();
                }
                let _ = self.done_tx.send(true);
            }
        }
        let _staging_guard = StagingFileCleanupGuard {
            mgr: Arc::clone(self),
            copy_id,
            tmp_paths: Arc::clone(&tracked_tmp_paths),
            done_tx,
        };

        let dl_dir = dl_dir_override.unwrap_or_else(|| {
            directories::UserDirs::new()
                .and_then(|u| u.download_dir().map(Path::to_path_buf))
                .unwrap_or_else(|| std::env::temp_dir().join("MeshHarborDownloads"))
        });
        std::fs::create_dir_all(&dl_dir).map_err(|e| {
            ClipboardMgrError::Persistence(format!("create Downloads directory: {e}"))
        })?;

        let mut staged: Vec<(PathBuf, String)> = Vec::with_capacity(local_paths.len());
        let mut buf = vec![0u8; 64 * 1024];

        for (idx, src_str) in local_paths.iter().enumerate() {
            let src = Path::new(src_str);
            if !src.is_file() {
                continue;
            }
            let raw_name = src
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("clipboard-file");
            let base_name = sanitize_cache_filename(raw_name, idx);
            let tmp_path = dl_dir.join(format!(".meshharbor-dl-stage-{}.tmp", new_uuid_v4()));

            // Verify generation & register `tmp_path` atomically inside `logout_commit_lock`
            // BEFORE creating any staging file on disk (`Board B #2`)!
            {
                let _fence_guard = self.logout_commit_lock.lock().await;
                if cancel.is_cancelled() || !self.is_generation_current(expected_gen) {
                    return Err(ClipboardMgrError::Validation(
                        "clipboard apply cancelled by logout".into(),
                    ));
                }
                tracked_tmp_paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(tmp_path.clone());
            }

            let mut reader = tokio::fs::File::open(src).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("open clipboard file for Downloads: {e}"))
            })?;
            let mut writer = tokio::fs::File::create(&tmp_path).await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("create clipboard Downloads staging file: {e}"))
            })?;

            loop {
                if cancel.is_cancelled() || !self.is_generation_current(expected_gen) {
                    drop(writer);
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(ClipboardMgrError::Validation(
                        "clipboard apply cancelled by logout".into(),
                    ));
                }
                let n = reader.read(&mut buf).await.map_err(|e| {
                    ClipboardMgrError::Persistence(format!("read clipboard source file: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n]).await.map_err(|e| {
                    ClipboardMgrError::Persistence(format!(
                        "stage clipboard file for Downloads: {e}"
                    ))
                })?;
                tokio::task::yield_now().await;
            }
            writer.flush().await.map_err(|e| {
                ClipboardMgrError::Persistence(format!("flush staged clipboard file: {e}"))
            })?;
            drop(writer);
            staged.push((tmp_path, base_name));
        }

        let _commit_guard = self.logout_commit_lock.lock().await;
        if cancel.is_cancelled() || !self.is_generation_current(expected_gen) {
            return Err(ClipboardMgrError::Validation(
                "clipboard apply cancelled by logout".into(),
            ));
        }

        let mut saved = Vec::with_capacity(staged.len());
        for (tmp_path, base_name) in &staged {
            let mut dest = dl_dir.join(base_name);
            if dest.exists() {
                let stem = Path::new(base_name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file");
                let ext = Path::new(base_name)
                    .extension()
                    .and_then(|s| s.to_str());
                for n in 1..=999u32 {
                    let candidate = match ext {
                        Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
                        _ => format!("{stem} ({n})"),
                    };
                    let cand_path = dl_dir.join(candidate);
                    if !cand_path.exists() {
                        dest = cand_path;
                        break;
                    }
                }
            }
            std::fs::rename(tmp_path, &dest).map_err(|e| {
                ClipboardMgrError::Persistence(format!(
                    "commit staged clipboard file to Downloads: {e}"
                ))
            })?;
            // Successfully committed to final destination; remove from pending-cleanup list.
            tracked_tmp_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|p| p != tmp_path);
            saved.push(dest.to_string_lossy().into_owned());
        }
        Ok(saved)
    }
}

fn sanitize_cache_segment(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    if clean.is_empty() {
        "item".to_string()
    } else {
        clean
    }
}

/// Allocate a unique per-file index subdirectory `<item_dir>/<idx>/<sanitized_filename>`
/// so two files with equal basenames NEVER overwrite each other while keeping exact filenames (`P1 #14`).
fn allocate_indexed_file_path(item_dir: &Path, idx: usize, file_name: &str) -> (PathBuf, PathBuf) {
    let slot_dir = item_dir.join(idx.to_string());
    let safe_name = sanitize_cache_filename(file_name, idx);
    let final_path = slot_dir.join(safe_name);
    (slot_dir, final_path)
}

fn sanitize_cache_filename(raw: &str, idx: usize) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | '\0' | '\r' | '\n'))
        .take(180)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        format!("clipboard-file-{idx}")
    } else {
        cleaned
    }
}

fn sweep_expired_cache_dirs(cache_dir: &Path, ttl_ms: u64) {
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return;
    };
    let ttl = Duration::from_millis(ttl_ms);
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).is_ok_and(|age| age > ttl) {
            if meta.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// Write text or PNG image to the local OS clipboard using the daemon's thread-pinned
/// [`crate::clipboard::Clipboard`] worker.
#[cfg(feature = "clipboard")]
async fn write_os_clipboard(
    kind: ClipboardItemKind,
    raw: &[u8],
) -> Result<Option<String>, ClipboardMgrError> {
    let cb = crate::clipboard::Clipboard::shared().ok_or_else(|| {
        ClipboardMgrError::OsClipboardUnavailable("OS clipboard backend unavailable".into())
    })?;
    match kind {
        ClipboardItemKind::Text => {
            let text = std::str::from_utf8(raw)
                .map_err(|_| ClipboardMgrError::Validation("text is not valid UTF-8".into()))?;
            cb.write(text.to_string()).await.map_err(|e| {
                ClipboardMgrError::OsClipboardUnavailable(format!("OS clipboard write text: {e}"))
            })?;
            Ok(None)
        }
        ClipboardItemKind::ImagePng => {
            cb.write_image(raw.to_vec()).await.map_err(|e| {
                ClipboardMgrError::OsClipboardUnavailable(format!("OS clipboard write image: {e}"))
            })?;
            let reencoded = match cb.read_image().await {
                Ok(Some(img)) => Some(sha256_hex(&img.png)),
                _ => None,
            };
            Ok(reencoded)
        }
        ClipboardItemKind::Files => Err(ClipboardMgrError::Validation(
            "use write_os_clipboard_files for Files items".into(),
        )),
    }
}

#[cfg(not(feature = "clipboard"))]
async fn write_os_clipboard(
    _kind: ClipboardItemKind,
    _raw: &[u8],
) -> Result<Option<String>, ClipboardMgrError> {
    Err(ClipboardMgrError::OsClipboardUnavailable(
        "clipboard feature is not compiled in this daemon build".into(),
    ))
}

#[cfg(feature = "clipboard")]
async fn write_os_clipboard_files(paths: &[PathBuf]) -> Result<(), ClipboardMgrError> {
    if let Some(cb) = crate::clipboard::Clipboard::shared() {
        return cb.write_files(paths.to_vec()).await.map_err(|e| {
            ClipboardMgrError::OsClipboardUnavailable(format!("OS clipboard write files: {e}"))
        });
    }
    let cloned = paths.to_vec();
    tokio::task::spawn_blocking(move || crate::clipboard::write_os_clipboard_files(&cloned))
        .await
        .map_err(|e| ClipboardMgrError::OsClipboardUnavailable(format!("join: {e}")))?
        .map_err(|e| {
            ClipboardMgrError::OsClipboardUnavailable(format!("OS clipboard write files: {e}"))
        })
}

#[cfg(not(feature = "clipboard"))]
async fn write_os_clipboard_files(_paths: &[PathBuf]) -> Result<(), ClipboardMgrError> {
    Err(ClipboardMgrError::OsClipboardUnavailable(
        "clipboard feature is not compiled in this daemon build".into(),
    ))
}

#[cfg(all(feature = "clipboard", not(feature = "router")))]
async fn read_os_clipboard_files_snapshot() -> Result<Option<Vec<PathBuf>>, ClipboardMgrError> {
    if let Some(cb) = crate::clipboard::Clipboard::shared() {
        return cb.read_files().await.map_err(|e| {
            ClipboardMgrError::OsClipboardUnavailable(format!("OS clipboard read files: {e}"))
        });
    }
    Ok(None)
}

#[cfg(all(feature = "clipboard", not(feature = "router")))]
async fn read_os_clipboard_snapshot(
    max_bytes: usize,
) -> Result<Option<(ClipboardItemKind, Vec<u8>)>, ClipboardMgrError> {
    let Some(cb) = crate::clipboard::Clipboard::shared() else {
        return Ok(None);
    };
    let cap = max_bytes.min(CLIPBOARD_MAX_BYTES);
    if let Ok(Some(img)) = cb.read_image().await
        && !img.png.is_empty()
        && img.png.len() <= cap
    {
        return Ok(Some((ClipboardItemKind::ImagePng, img.png)));
    }
    if let Ok(text) = cb.read().await
        && !text.is_empty()
        && text.len() <= cap
    {
        return Ok(Some((ClipboardItemKind::Text, text.into_bytes())));
    }
    Ok(None)
}

pub fn is_os_concealed_marker(marker: &str) -> bool {
    let norm = marker.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    matches!(
        norm.as_str(),
        "org.nspasteboard.concealedtype"
            | "org.nspasteboard.transienttype"
            | "org.nspasteboard.autogeneratedtype"
            | "com.agilebits.onepassword"
            | "excludeclipboardcontentfrommonitorprocessing"
            | "canincludeinclipboardhistory"
            | "clipboard viewer ignore"
            | "x-kde-passwordmanagerhint"
            | "application/x-password-manager"
            | "application/x-password-manager-hint"
    ) || norm.starts_with("com.agilebits.onepassword.")
        || norm.starts_with("org.nspasteboard.concealed")
        || norm.starts_with("org.nspasteboard.transient")
}

fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE)
}

fn load_config(data_dir: &Path, is_headless_router: bool) -> ClipboardSyncConfig {
    let Ok(raw) = std::fs::read_to_string(config_path(data_dir)) else {
        return if is_headless_router {
            ClipboardSyncConfig::default_headless()
        } else {
            ClipboardSyncConfig::default_desktop()
        };
    };
    serde_json::from_str::<ClipboardSyncConfig>(&raw)
        .map(ClipboardSyncConfig::normalize)
        .unwrap_or_else(|_| {
            if is_headless_router {
                ClipboardSyncConfig::default_headless()
            } else {
                ClipboardSyncConfig::default_desktop()
            }
        })
}

fn save_config_atomic(data_dir: &Path, cfg: &ClipboardSyncConfig) -> anyhow::Result<()> {
    let path = config_path(data_dir);
    let bytes = serde_json::to_vec_pretty(cfg)?;
    write_atomic_0600_serialized(&path, &bytes)
}

fn random_hex_token() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn new_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as TEST_B64;

    fn text_push_req(text: &[u8]) -> ClipboardPushRequest {
        ClipboardPushRequest {
            kind: ClipboardItemKind::Text,
            content_b64: TEST_B64.encode(text),
            image_mime: None,
            file_paths: Vec::new(),
            files: Vec::new(),
            inline_files_b64: Vec::new(),
        }
    }

    #[tokio::test]
    async fn validates_incoming_sha256_and_size_bytes_and_clears_on_logout() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            dir.path().to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "host-a".into(),
            String::new(),
            String::new(),
        );
        // Verify default removes annoying guardrails!
        let cfg = mgr.get_config();
        assert!(!cfg.ignore_concealed);
        assert!(cfg.excluded_apps.is_empty());

        let raw = b"hello clipboard";
        let good_sha = sha256_hex(raw);

        // 1. Mismatched size_bytes MUST be rejected!
        let err = mgr
            .handle_remote_sync(serde_json::json!({
                "id": "c1",
                "source_device_id": "507f1f77bcf86cd799439022",
                "source_device_name": "host-b",
                "kind": "text",
                "content_b64": TEST_B64.encode(raw),
                "size_bytes": 999,
                "sha256": good_sha,
                "created_at_ms": now_unix_ms(),
            }))
            .await
            .unwrap_err();
        assert!(matches!(err, ClipboardMgrError::Validation(_)));
        assert!(mgr.history().items.is_empty());

        // 2. Mismatched sha256 MUST be rejected!
        let err = mgr
            .handle_remote_sync(serde_json::json!({
                "id": "c2",
                "source_device_id": "507f1f77bcf86cd799439022",
                "source_device_name": "host-b",
                "kind": "text",
                "content_b64": TEST_B64.encode(raw),
                "size_bytes": raw.len(),
                "sha256": "0".repeat(64),
                "created_at_ms": now_unix_ms(),
            }))
            .await
            .unwrap_err();
        assert!(matches!(err, ClipboardMgrError::Validation(_)));
        assert!(mgr.history().items.is_empty());

        // 3. Valid envelope records cleanly; logout stops/joins monitor and wipes history!
        let ok = mgr
            .handle_remote_sync(serde_json::json!({
                "id": "c3",
                "source_device_id": "507f1f77bcf86cd799439022",
                "source_device_name": "host-b",
                "kind": "text",
                "content_b64": TEST_B64.encode(raw),
                "size_bytes": raw.len(),
                "sha256": good_sha,
                "created_at_ms": now_unix_ms(),
            }))
            .await
            .unwrap();
        assert!(ok.is_some());
        assert_eq!(mgr.history().items.len(), 1);

        let mut rx = mgr.monitor_cancel_tx.subscribe();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_c = Arc::clone(&stopped);
        *mgr.monitor_task.lock().await = Some(tokio::spawn(async move {
            let _ = rx.wait_for(|&v| v).await;
            stopped_c.store(true, Ordering::SeqCst);
        }));

        mgr.clear_on_logout().await;
        assert!(stopped.load(Ordering::SeqCst));
        assert!(mgr.history().items.is_empty());
    }

    #[tokio::test]
    async fn default_allows_all_content_while_opt_in_concealed_filter_still_works() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            dir.path().to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "host-a".into(),
            String::new(),
            String::new(),
        );
        // Under default config (`ignore_concealed == false`, `excluded_apps == []`), copying
        // anything (even with concealed marker or from 1Password) succeeds without friction!
        let ok_default = mgr
            .push(
                text_push_req(b"my-api-token-ok"),
                Some("1Password 8"),
                &["org.nspasteboard.ConcealedType".into()],
            )
            .await
            .expect("default config must have zero annoying guardrails");
        assert_eq!(ok_default.preview, "my-api-token-ok");

        // Explicit opt-in still parses & filters cleanly for legacy config compatibility.
        let mut cfg = ClipboardSyncConfig::default_desktop();
        cfg.ignore_concealed = true;
        mgr.update_config(cfg.clone()).unwrap();
        assert!(ClipboardSyncManager::should_skip_os_clipboard_tick(&cfg, true));

        let err = mgr
            .push(
                text_push_req(b"opt-in-secret"),
                None,
                &["org.nspasteboard.ConcealedType".into()],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ClipboardMgrError::Validation(_)));

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        mgr.set_native_concealed_probe_for_test(Some(Arc::new(move || {
            calls_c.fetch_add(1, Ordering::SeqCst);
            true
        })));
        let err2 = mgr.push(text_push_req(b"native-secret"), None, &[]).await.unwrap_err();
        assert!(matches!(err2, ClipboardMgrError::Validation(ref m) if m.contains("os_native_concealed")));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn universal_clipboard_rejects_cross_account_remote_sync() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            dir.path().to_path_buf(),
            "dev-self".into(),
            "My Mac".into(),
            String::new(),
            String::new(),
        );
        let payload = b"foreign-clipboard-secret";
        let sha = sha256_hex(payload);
        let cross_env = serde_json::json!({
            "id": "clip-foreign-1",
            "source_device_id": "dev-other-user",
            "source_device_name": "Other User Mac",
            "kind": "text",
            "content_b64": TEST_B64.encode(payload),
            "size_bytes": payload.len(),
            "sha256": sha,
            "created_at_ms": now_unix_ms(),
            "cross_account": true,
        });
        let err = mgr.handle_remote_sync(cross_env).await.unwrap_err();
        assert!(
            matches!(err, ClipboardMgrError::Validation(ref m) if m.contains("single-account-only")),
            "expected cross-account rejection, got {err:?}"
        );
        assert!(mgr.history().items.is_empty());
    }

    /// Full P2P `MHCB1` loopback binary pull test multiplexed onto QuickDropManager's `:19092`
    /// direct listener:
    /// - Single & multiple files <= 20 MiB auto-fetch via P2P (`transport == "p2p"`, 0 relay calls)
    /// - Exact SHA-256 + byte verification
    /// - Loop-echo suppression prevents rebroadcasting received files
    #[tokio::test]
    async fn p2p_mhcb1_direct_pull_auto_fetch_multi_file_and_loop_suppression() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let secret = "meshharbor-test-p2p-secret-910".to_string();

        // Start real QuickDropManager direct listener on loopback ephemeral port and attach ClipboardSyncManager!
        let src_qd = crate::quick_drop_mgr::QuickDropManager::new(
            src_dir.path().to_path_buf(),
            "dev-mac".into(),
            "MacBook Pro".into(),
            String::new(),
            String::new(),
        );
        let src_cb = ClipboardSyncManager::new(
            src_dir.path().to_path_buf(),
            "dev-mac".into(),
            "MacBook Pro".into(),
            String::new(),
            String::new(),
        );
        src_qd.set_clipboard_pull_handler(src_cb.clone());
        let listener = src_qd
            .start_direct_listener(SocketAddr::from(([127, 0, 0, 1], 0)), secret.clone())
            .await
            .expect("bind direct listener");
        src_cb.set_direct_pull_endpoint_override(Some(listener.local_addr()), Some(secret.clone()));

        // Create two real files on source host (including CJK filename & binary content).
        let f1_path = src_dir.path().join("设计稿 final.png");
        let f2_path = src_dir.path().join("notes.txt");
        let f1_bytes = vec![0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 42, 99, 123, 200];
        let f2_bytes = b"MeshHarbor 9.1.0 Universal Clipboard P2P multi-file test!\n".to_vec();
        std::fs::write(&f1_path, &f1_bytes).unwrap();
        std::fs::write(&f2_path, &f2_bytes).unwrap();

        let pushed = src_cb
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Files,
                    content_b64: String::new(),
                    image_mime: None,
                    file_paths: vec![
                        f1_path.to_string_lossy().into_owned(),
                        f2_path.to_string_lossy().into_owned(),
                    ],
                    files: Vec::new(),
                    inline_files_b64: Vec::new(),
                },
                None,
                &[],
            )
            .await
            .expect("source files push succeeds");
        assert_eq!(pushed.kind, ClipboardItemKind::Files);
        assert_eq!(pushed.files.len(), 2);
        assert_eq!(
            pushed
                .transfer_source
                .as_ref()
                .and_then(|s| s.source_overlay_addr.as_deref()),
            Some(listener.local_addr().to_string().as_str())
        );

        // Receiver has NO central relay configured -> MUST pull 100% via P2P `MHCB1`!
        let dst_cb = ClipboardSyncManager::new(
            dst_dir.path().to_path_buf(),
            "dev-win".into(),
            "Workstation".into(),
            String::new(),
            String::new(),
        );
        let env = serde_json::json!({
            "id": pushed.id,
            "source_device_id": pushed.source_device_id,
            "source_device_name": pushed.source_device_name,
            "kind": "files",
            "content_b64": "",
            "size_bytes": pushed.size_bytes,
            "sha256": pushed.sha256,
            "created_at_ms": pushed.created_at_ms,
            "files": pushed.files,
            "transfer_source": pushed.transfer_source,
            "transport": "p2p",
        });

        let received = dst_cb
            .handle_remote_sync(env)
            .await
            .expect("receiver handle_remote_sync ok")
            .expect("item recorded");
        assert_eq!(received.fetch_state.as_deref(), Some("ready"));
        assert_eq!(received.transport.as_deref(), Some("p2p"));
        assert_eq!(received.local_paths.len(), 2);
        assert_eq!(dst_cb.p2p_pulls_completed(), 2);
        assert_eq!(dst_cb.relay_pulls_completed(), 0);
        assert_eq!(std::fs::read(&received.local_paths[0]).unwrap(), f1_bytes);
        assert_eq!(std::fs::read(&received.local_paths[1]).unwrap(), f2_bytes);

        // Loop-echo suppression: pushing the exact same received files back MUST return existing
        // item without generating a brand-new ID!
        let echo_push = dst_cb
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Files,
                    content_b64: String::new(),
                    image_mime: None,
                    file_paths: received.local_paths.clone(),
                    files: Vec::new(),
                    inline_files_b64: Vec::new(),
                },
                None,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(echo_push.id, received.id, "loop-echo guard must suppress rebroadcast");

        listener.stop().await;
    }

    /// Files exceeding `auto_fetch_max_bytes` MUST NOT auto-transfer; they record as
    /// `fetch_state == "available"` (0 bytes pulled) until user triggers on-demand `apply()`.
    #[tokio::test]
    async fn large_files_above_auto_fetch_threshold_stay_available_until_on_demand_apply() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let secret = "meshharbor-ondemand-secret".to_string();

        let src_qd = crate::quick_drop_mgr::QuickDropManager::new(
            src_dir.path().to_path_buf(),
            "dev-src".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        let src_cb = ClipboardSyncManager::new(
            src_dir.path().to_path_buf(),
            "dev-src".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        src_qd.set_clipboard_pull_handler(src_cb.clone());
        let listener = src_qd
            .start_direct_listener(SocketAddr::from(([127, 0, 0, 1], 0)), secret.clone())
            .await
            .unwrap();
        src_cb.set_direct_pull_endpoint_override(Some(listener.local_addr()), Some(secret));

        let big_file = src_dir.path().join("dataset.bin");
        let payload = vec![0x5Au8; 128 * 1024]; // 128 KiB > 64 KiB test threshold
        std::fs::write(&big_file, &payload).unwrap();

        let pushed = src_cb
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Files,
                    content_b64: String::new(),
                    image_mime: None,
                    file_paths: vec![big_file.to_string_lossy().into_owned()],
                    files: Vec::new(),
                    inline_files_b64: Vec::new(),
                },
                None,
                &[],
            )
            .await
            .unwrap();

        let dst_cb = ClipboardSyncManager::new(
            dst_dir.path().to_path_buf(),
            "dev-dst".into(),
            "Linux".into(),
            String::new(),
            String::new(),
        );
        let mut cfg = dst_cb.get_config();
        cfg.auto_fetch_max_bytes = 64 * 1024; // 64 KiB threshold
        dst_cb.update_config(cfg).unwrap();

        let env = serde_json::json!({
            "id": pushed.id,
            "source_device_id": pushed.source_device_id,
            "source_device_name": pushed.source_device_name,
            "kind": "files",
            "content_b64": "",
            "size_bytes": pushed.size_bytes,
            "sha256": pushed.sha256,
            "created_at_ms": pushed.created_at_ms,
            "files": pushed.files,
            "transfer_source": pushed.transfer_source,
            "transport": "p2p",
        });

        // Step 1: Must record instantly with `available` and 0 bytes transferred!
        let rec = dst_cb.handle_remote_sync(env).await.unwrap().unwrap();
        assert_eq!(rec.fetch_state.as_deref(), Some("available"));
        assert!(rec.local_paths.is_empty());
        assert_eq!(dst_cb.p2p_pulls_completed(), 0);

        // Step 2: Explicit on-demand `apply` with `save_to_downloads: true` pulls via P2P MHCB1!
        let outcome = dst_cb
            .apply(ClipboardApplyRequest {
                item_id: rec.id.clone(),
                save_to_downloads: true,
            })
            .await
            .unwrap();
        assert_eq!(outcome.item.fetch_state.as_deref(), Some("ready"));
        assert_eq!(outcome.item.transport.as_deref(), Some("p2p"));
        assert_eq!(dst_cb.p2p_pulls_completed(), 1);
        assert_eq!(std::fs::read(&outcome.local_paths[0]).unwrap(), payload);
        assert_eq!(outcome.saved_paths.len(), 1);
        assert_eq!(std::fs::read(&outcome.saved_paths[0]).unwrap(), payload);
        let _ = std::fs::remove_file(&outcome.saved_paths[0]);

        listener.stop().await;
    }

    /// When P2P `:19092` is unreachable, receiver MUST automatically fall back to the
    /// Central Relay chunked blob endpoint, verify SHA-256, and report `transport == "relay"`.
    #[tokio::test]
    async fn p2p_failure_falls_back_cleanly_to_central_relay_blob_endpoint() {
        use http_body_util::Full;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        let payload = Arc::new(b"fallback-via-central-relay-verified-payload".to_vec());
        let sha = sha256_hex(&payload);
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let payload_c = Arc::clone(&payload);

        let srv = tokio::spawn(async move {
            if let Ok((tcp, _)) = relay_listener.accept().await {
                let io = TokioIo::new(tcp);
                let p = Arc::clone(&payload_c);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req| {
                            let body = (*p).clone();
                            async move {
                                let resp = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("x-meshharbor-total-chunks", "1")
                                    .body(Full::new(bytes::Bytes::from(body)))
                                    .unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        }),
                    )
                    .await;
            }
        });

        // Allocate and immediately drop a TCP listener so `dead_port` refuses connections fast!
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let dst_dir = tempfile::tempdir().unwrap();
        let dst_cb = ClipboardSyncManager::new(
            dst_dir.path().to_path_buf(),
            "dev-dst".into(),
            "Laptop".into(),
            format!("http://{relay_addr}"),
            "test-agent-token".into(),
        );

        let files = vec![ClipboardFileDescriptor {
            name: "contract.pdf".into(),
            size_bytes: payload.len() as u64,
            sha256: sha,
            mime: Some("application/pdf".into()),
            relative_path: None,
        }];
        let manifest_sha =
            meshharbor_node_core::clipboard_sync::compute_files_manifest_sha256(&files);

        let env = serde_json::json!({
            "id": "cb-relay-fallback-1",
            "source_device_id": "dev-src",
            "source_device_name": "Remote Mac",
            "kind": "files",
            "content_b64": "",
            "size_bytes": payload.len(),
            "sha256": manifest_sha,
            "created_at_ms": now_unix_ms(),
            "files": files,
            "transfer_source": {
                "source_overlay_addr": format!("127.0.0.1:{dead_port}"),
                "fetch_token": "tok-dead-p2p",
                "relay_blob_id": "cb-relay-fallback-1"
            },
            "transport": "p2p"
        });

        let rec = dst_cb.handle_remote_sync(env).await.unwrap().unwrap();
        assert_eq!(rec.fetch_state.as_deref(), Some("ready"));
        assert_eq!(rec.transport.as_deref(), Some("relay"));
        assert_eq!(dst_cb.p2p_pulls_completed(), 0);
        assert_eq!(dst_cb.relay_pulls_completed(), 1);
        assert_eq!(std::fs::read(&rec.local_paths[0]).unwrap(), *payload);

        let _ = srv.await;
    }

    /// P1 #14: Two files with identical basenames (`report.pdf`) MUST materialize in unique
    /// index-specific subdirectories (`<item_id>/0/report.pdf` and `<item_id>/1/report.pdf`)
    /// on BOTH inline push AND remote P2P pull without overwriting each other!
    #[tokio::test]
    async fn equal_basename_files_never_overwrite_each_other_inline_and_p2p() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let secret = "meshharbor-dup-basename-secret".to_string();

        let src_qd = crate::quick_drop_mgr::QuickDropManager::new(
            src_dir.path().to_path_buf(),
            "dev-src".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        let src_cb = ClipboardSyncManager::new(
            src_dir.path().to_path_buf(),
            "dev-src".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        src_qd.set_clipboard_pull_handler(src_cb.clone());
        let listener = src_qd
            .start_direct_listener(SocketAddr::from(([127, 0, 0, 1], 0)), secret.clone())
            .await
            .unwrap();
        src_cb.set_direct_pull_endpoint_override(Some(listener.local_addr()), Some(secret));

        let bytes_a = b"FIRST-REPORT-CONTENT-AAA".to_vec();
        let bytes_b = b"SECOND-REPORT-CONTENT-BBB-DIFFERENT".to_vec();

        // 1. Inline push with two equal-basename files!
        let pushed = src_cb
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Files,
                    content_b64: String::new(),
                    image_mime: None,
                    file_paths: Vec::new(),
                    files: vec![
                        ClipboardFileDescriptor {
                            name: "report.pdf".into(),
                            size_bytes: bytes_a.len() as u64,
                            sha256: sha256_hex(&bytes_a),
                            mime: Some("application/pdf".into()),
                            relative_path: Some("q1/report.pdf".into()),
                        },
                        ClipboardFileDescriptor {
                            name: "report.pdf".into(),
                            size_bytes: bytes_b.len() as u64,
                            sha256: sha256_hex(&bytes_b),
                            mime: Some("application/pdf".into()),
                            relative_path: Some("q2/report.pdf".into()),
                        },
                    ],
                    inline_files_b64: vec![B64.encode(&bytes_a), B64.encode(&bytes_b)],
                },
                None,
                &[],
            )
            .await
            .expect("inline equal-basename push succeeds");
        assert_eq!(pushed.local_paths.len(), 2);
        assert_ne!(pushed.local_paths[0], pushed.local_paths[1]);
        assert_eq!(
            Path::new(&pushed.local_paths[0]).file_name().and_then(|s| s.to_str()),
            Some("report.pdf")
        );
        assert_eq!(
            Path::new(&pushed.local_paths[1]).file_name().and_then(|s| s.to_str()),
            Some("report.pdf")
        );
        assert_eq!(std::fs::read(&pushed.local_paths[0]).unwrap(), bytes_a);
        assert_eq!(std::fs::read(&pushed.local_paths[1]).unwrap(), bytes_b);

        // 2. Remote P2P pull of those same two equal-basename files!
        let dst_cb = ClipboardSyncManager::new(
            dst_dir.path().to_path_buf(),
            "dev-dst".into(),
            "Linux".into(),
            String::new(),
            String::new(),
        );
        let env = serde_json::json!({
            "id": pushed.id,
            "source_device_id": pushed.source_device_id,
            "source_device_name": pushed.source_device_name,
            "kind": "files",
            "content_b64": "",
            "size_bytes": pushed.size_bytes,
            "sha256": pushed.sha256,
            "created_at_ms": pushed.created_at_ms,
            "files": pushed.files,
            "transfer_source": pushed.transfer_source,
            "transport": "p2p"
        });
        let rec = dst_cb.handle_remote_sync(env).await.unwrap().unwrap();
        assert_eq!(rec.local_paths.len(), 2);
        assert_ne!(rec.local_paths[0], rec.local_paths[1]);
        assert_eq!(
            Path::new(&rec.local_paths[0]).file_name().and_then(|s| s.to_str()),
            Some("report.pdf")
        );
        assert_eq!(
            Path::new(&rec.local_paths[1]).file_name().and_then(|s| s.to_str()),
            Some("report.pdf")
        );
        assert_eq!(std::fs::read(&rec.local_paths[0]).unwrap(), bytes_a);
        assert_eq!(std::fs::read(&rec.local_paths[1]).unwrap(), bytes_b);

        listener.stop().await;
    }

    /// P1 #15: A delayed large-image / file transfer racing `clear_on_logout()` MUST be
    /// cancelled & fenced by `account_generation` so old-account data NEVER lands in history
    /// or cache after logout!
    #[tokio::test]
    async fn delayed_transfer_is_cancelled_and_fenced_by_account_generation_on_logout() {
        use http_body_util::Full;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;

        let payload = Arc::new(b"\x89PNG\r\n\x1a\nold-account-secret-image-bytes".to_vec());
        let sha = sha256_hex(&payload);
        let started_notify = Arc::new(tokio::sync::Notify::new());
        let release_notify = Arc::new(tokio::sync::Notify::new());
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();

        let p_c = Arc::clone(&payload);
        let s_n = Arc::clone(&started_notify);
        let r_n = Arc::clone(&release_notify);
        let srv = tokio::spawn(async move {
            if let Ok((tcp, _)) = relay_listener.accept().await {
                let io = TokioIo::new(tcp);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req| {
                            let body = (*p_c).clone();
                            let sn = Arc::clone(&s_n);
                            let rn = Arc::clone(&r_n);
                            async move {
                                sn.notify_one();
                                rn.notified().await;
                                let resp = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("x-meshharbor-total-chunks", "1")
                                    .body(Full::new(bytes::Bytes::from(body)))
                                    .unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        }),
                    )
                    .await;
            }
        });

        let dst_dir = tempfile::tempdir().unwrap();
        let dst_cb = ClipboardSyncManager::new(
            dst_dir.path().to_path_buf(),
            "dev-dst".into(),
            "Laptop".into(),
            format!("http://{relay_addr}"),
            "old-account-token".into(),
        );
        let gen_before = dst_cb.current_generation();

        let env = serde_json::json!({
            "id": "cb-old-account-img",
            "source_device_id": "dev-old",
            "source_device_name": "Old Mac",
            "kind": "image_png",
            "content_b64": "",
            "size_bytes": payload.len(),
            "sha256": sha,
            "created_at_ms": now_unix_ms(),
            "image_mime": "image/png",
            "transfer_source": {
                "relay_blob_id": "cb-old-account-img"
            },
            "transport": "relay"
        });

        let mgr_task = Arc::clone(&dst_cb);
        let sync_task = tokio::spawn(async move { mgr_task.handle_remote_sync(env).await });

        // Wait until transfer is actively in-flight on the mock relay, then log out!
        started_notify.notified().await;
        dst_cb.clear_on_logout().await;
        assert!(dst_cb.current_generation() > gen_before);
        release_notify.notify_waiters();

        let res = sync_task.await.unwrap().expect("fenced sync returns Ok(None)");
        assert!(
            res.is_none(),
            "delayed transfer from logged-out account MUST NOT commit item"
        );
        assert!(
            dst_cb.history().items.is_empty(),
            "old-account history MUST stay empty after logout"
        );
        assert!(
            !dst_cb.cache_dir.exists(),
            "old-account cache dir MUST NOT be repopulated after logout"
        );
        let _ = srv.abort();
    }

    /// P2 #8 & P2 #9: Relay fallback MUST retry bounded 404 responses while sender upload is
    /// still in-flight, and `upload_relay_blob_from_source` MUST stream disk files in bounded chunks!
    #[tokio::test]
    async fn relay_fallback_retries_pending_404_and_streams_disk_upload() {
        use http_body_util::{BodyExt as _, Full};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let src_file = dir.path().join("streamed.bin");
        let payload: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_file, &payload).unwrap();
        let sha = sha256_hex(&payload);

        let uploaded_chunks: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let get_attempts = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let chunks_srv = Arc::clone(&uploaded_chunks);
        let attempts_srv = Arc::clone(&get_attempts);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let chunks_c = Arc::clone(&chunks_srv);
                let att_c = Arc::clone(&attempts_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: http::Request<hyper::body::Incoming>| {
                                let chunks_inner = Arc::clone(&chunks_c);
                                let att_inner = Arc::clone(&att_c);
                                async move {
                                    if req.method() == http::Method::PUT {
                                        let body = req
                                            .into_body()
                                            .collect()
                                            .await
                                            .unwrap()
                                            .to_bytes()
                                            .to_vec();
                                        chunks_inner.lock().unwrap().push(body);
                                        let resp = http::Response::builder()
                                            .status(http::StatusCode::OK)
                                            .body(Full::new(bytes::Bytes::new()))
                                            .unwrap();
                                        return Ok::<_, std::convert::Infallible>(resp);
                                    }
                                    // Return HTTP 404 twice to simulate in-flight sender upload race!
                                    let n = att_inner.fetch_add(1, Ordering::SeqCst);
                                    if n < 2 {
                                        let resp = http::Response::builder()
                                            .status(http::StatusCode::NOT_FOUND)
                                            .body(Full::new(bytes::Bytes::new()))
                                            .unwrap();
                                        return Ok::<_, std::convert::Infallible>(resp);
                                    }
                                    let data = chunks_inner.lock().unwrap()[0].clone();
                                    let resp = http::Response::builder()
                                        .status(http::StatusCode::OK)
                                        .header("x-meshharbor-total-chunks", "1")
                                        .body(Full::new(bytes::Bytes::from(data)))
                                        .unwrap();
                                    Ok::<_, std::convert::Infallible>(resp)
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let (_tx, mut cancel_rx) = watch::channel(1u64);
        upload_relay_blob_from_source(
            &format!("http://{addr}"),
            "tok",
            "item-stream",
            0,
            &OutboundDataSource::DiskPath(src_file),
            1,
            &mut cancel_rx,
        )
        .await
        .expect("streaming disk upload succeeds");
        assert_eq!(uploaded_chunks.lock().unwrap().len(), 1);

        let dest_part = dir.path().join("fetched.part");
        pull_file_relay_fallback_with_retry_delays(
            &format!("http://{addr}"),
            "tok",
            "item-stream",
            0,
            payload.len() as u64,
            &sha,
            &dest_part,
            &[10, 10, 10, 10],
        )
        .await
        .expect("relay fallback succeeds after retrying 404");
        assert_eq!(get_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(std::fs::read(&dest_part).unwrap(), payload);
        srv.abort();
    }

    /// P2 #11: A stalled direct `MHCB1` TCP peer MUST hit the body-read inactivity deadline,
    /// clean up its `.part` file, and return an error so relay fallback proceeds promptly!
    #[tokio::test]
    async fn stalled_direct_p2p_read_times_out_and_cleans_up_part_file() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = b"expected-body-never-sent".to_vec();
        let sha = sha256_hex(&expected);
        let expected_len = expected.len() as u64;
        let sha_srv = sha.clone();

        let srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut magic = [0u8; 5];
                let _ = stream.read_exact(&mut magic).await;
                let mut len_buf = [0u8; 4];
                let _ = stream.read_exact(&mut len_buf).await;
                let hdr_len = u32::from_be_bytes(len_buf) as usize;
                let mut hdr = vec![0u8; hdr_len];
                let _ = stream.read_exact(&mut hdr).await;

                // Send a valid OK response header, then write 4 bytes and stall forever!
                let _ = write_pull_response_hdr(
                    &mut stream,
                    &DirectPullResponseHeader {
                        ok: true,
                        item_id: "stall-item".into(),
                        file_index: 0,
                        name: "stalled.bin".into(),
                        size_bytes: expected_len,
                        sha256: sha_srv,
                        error: None,
                    },
                )
                .await;
                let _ = stream.write_all(&expected[..4]).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let part_path = dir.path().join(".stalled.bin.part");
        let started = std::time::Instant::now();
        let err = pull_file_direct_mhcb1_with_timeout(
            addr,
            "stall-item",
            0,
            "tok",
            expected_len,
            &sha,
            &part_path,
            Duration::from_millis(80),
        )
        .await
        .expect_err("stalled peer must time out");
        assert!(
            err.to_string().contains("timeout"),
            "expected inactivity timeout error, got: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout must fire promptly without hanging"
        );
        assert!(
            !part_path.exists(),
            "partial .part file MUST be deleted on stalled transfer failure"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn logout_fences_large_image_outbound_sources_and_staged_downloads_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-a".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        let gen_before = mgr.current_generation();
        let src_file = tmp.path().join("secret.txt");
        std::fs::write(&src_file, b"account-a-secret").unwrap();
        let dl_dir = tmp.path().join("downloads");

        // Trigger logout BEFORE staged Downloads commit completes -> MUST reject and leave 0 files!
        mgr.clear_on_logout().await;
        let dl_res = mgr
            .save_files_to_downloads_fenced(
                &[src_file.to_string_lossy().into_owned()],
                gen_before,
                Some(dl_dir.clone()),
            )
            .await;
        assert!(dl_res.is_err(), "stale generation Downloads commit must fail");
        let entries: Vec<_> = std::fs::read_dir(&dl_dir)
            .map(|rd| rd.flatten().collect())
            .unwrap_or_default();
        assert!(entries.is_empty(), "Downloads directory must contain 0 committed or temp files after logout");

        // Pushing a large image after logout must reject and NEVER insert into outbound_sources!
        let mut fake_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        fake_png.resize(CLIPBOARD_INLINE_RELAY_MAX_BYTES + 1024, 0x42);
        let push_err = mgr
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::ImagePng,
                    content_b64: B64.encode(&fake_png),
                    image_mime: Some("image/png".into()),
                    file_paths: Vec::new(),
                    files: Vec::new(),
                    inline_files_b64: Vec::new(),
                },
                None,
                &[],
            )
            .await;
        assert!(push_err.is_err());
        assert!(
            mgr.inner.lock().unwrap().outbound_sources.is_empty(),
            "logged-out large image push must never populate outbound_sources"
        );
    }

    #[tokio::test]
    async fn relay_ready_broadcast_auto_resumes_pending_receiver_after_initial_retry_window() {
        use tokio::io::AsyncReadExt as _;
        use tokio::io::AsyncWriteExt as _;

        let payload = b"delayed-relay-file-payload-content".to_vec();
        let sha = sha256_hex(&payload);
        let payload_len = payload.len();
        let blob_ready = Arc::new(AtomicBool::new(false));
        let ready_srv = Arc::clone(&blob_ready);
        let payload_srv = payload.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ready_c = Arc::clone(&ready_srv);
                let data_c = payload_srv.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 2048];
                    let _ = sock.read(&mut req).await;
                    if ready_c.load(Ordering::SeqCst) {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-MeshHarbor-Total-Chunks: 1\r\nConnection: close\r\n\r\n",
                            data_c.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&data_c).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b".into(),
            "Linux".into(),
            format!("http://{addr}"),
            "tok".into(),
        );

        let desc = ClipboardFileDescriptor {
            name: "notes.txt".into(),
            size_bytes: payload_len as u64,
            sha256: sha.clone(),
            mime: Some("text/plain".into()),
            relative_path: None,
        };
        let (_, manifest_sha, _) = validate_file_descriptors(std::slice::from_ref(&desc)).unwrap();
        let item_id = new_uuid_v4();

        // Simulate initial broadcast where relay is NOT uploaded yet (returns 404 across retry window).
        // Use a short direct-only-absent envelope -> initially marks item pending_relay_items.
        let initial_env = ClipboardSyncEnvelope {
            id: item_id.clone(),
            source_device_id: "dev-a".into(),
            source_device_name: "Mac".into(),
            kind: ClipboardItemKind::Files,
            content_b64: String::new(),
            size_bytes: payload_len,
            sha256: manifest_sha.clone(),
            created_at_ms: now_unix_ms(),
            image_mime: None,
            thumbnail_b64: None,
            files: vec![desc.clone()],
            transfer_source: Some(ClipboardTransferSource {
                source_overlay_addr: None,
                fetch_token: None,
                expires_at_ms: Some(now_unix_ms() + 60_000),
                relay_blob_id: Some(item_id.clone()),
            }),
            transport: Some("p2p".into()),
        };
        // Pre-record as pending_relay_items (simulating post-6.2s expiry without waiting 6.2s in test).
        {
            let gen_now = mgr.current_generation();
            let mut g = mgr.inner.lock().unwrap();
            g.pending_relay_items.insert(item_id.clone(), gen_now);
        }

        // Now sender finishes upload and sends `transport: "relay_ready"`!
        blob_ready.store(true, Ordering::SeqCst);
        let mut ready_env = initial_env;
        ready_env.transport = Some("relay_ready".into());
        let resumed = mgr
            .handle_remote_sync(serde_json::to_value(&ready_env).unwrap())
            .await
            .expect("relay_ready handle")
            .expect("must auto-resume pending download");
        assert_eq!(resumed.fetch_state.as_deref(), Some("ready"));
        assert_eq!(resumed.transport.as_deref(), Some("relay"));
        assert_eq!(resumed.local_paths.len(), 1);
        assert_eq!(std::fs::read(&resumed.local_paths[0]).unwrap(), payload);
        assert!(!mgr.inner.lock().unwrap().pending_relay_items.contains_key(&item_id));
        srv.abort();
    }

    #[tokio::test]
    async fn clear_on_logout_cancels_joins_and_deletes_in_flight_downloads_staging_files() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-a".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        let gen_before = mgr.current_generation();
        // Multi-megabyte source file so chunked copy is genuinely in flight when logout fires!
        let src_file = tmp.path().join("big-secret.bin");
        std::fs::write(&src_file, vec![0x5Au8; 16 * 1024 * 1024]).unwrap();
        let dl_dir = tmp.path().join("downloads-live");

        let mgr_copy = Arc::clone(&mgr);
        let src_str = src_file.to_string_lossy().into_owned();
        let dl_copy = dl_dir.clone();
        let copy_task = tokio::spawn(async move {
            mgr_copy
                .save_files_to_downloads_fenced(&[src_str], gen_before, Some(dl_copy))
                .await
        });

        // Wait until staging copy has registered itself in `active_staging_copies`.
        for _ in 0..100 {
            if !mgr.active_staging_copies.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        // Logout MUST cancel, join, and delete all Downloads staging temp files before returning!
        mgr.clear_on_logout().await;
        assert!(
            mgr.active_staging_copies.lock().unwrap().is_empty(),
            "clear_on_logout must join all active staging copies before returning"
        );
        let remaining: Vec<_> = std::fs::read_dir(&dl_dir)
            .map(|rd| rd.flatten().collect())
            .unwrap_or_default();
        assert!(
            remaining.is_empty(),
            "Downloads must contain ZERO staging or committed files after clear_on_logout; got {:?}",
            remaining
        );
        let res = copy_task.await.unwrap();
        assert!(
            res.is_err(),
            "in-flight Downloads staging copy must fail on concurrent logout"
        );
    }

    #[tokio::test]
    async fn overlapping_relay_ready_wakes_single_fetch_owner_without_competing_part_writer() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt as _;
        use tokio::io::AsyncWriteExt as _;

        let payload = vec![0x33u8; 256 * 1024];
        let sha = sha256_hex(&payload);
        let payload_len = payload.len();
        let server_requests = Arc::new(AtomicUsize::new(0));
        let req_count = Arc::clone(&server_requests);
        let payload_srv = payload.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let count_c = Arc::clone(&req_count);
                let data_c = payload_srv.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 2048];
                    let _ = sock.read(&mut req).await;
                    let n = count_c.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        // First request gets 404 so owner parks on relay_ready waiter,
                        // second request streams slowly to expose any competing writer!
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-MeshHarbor-Total-Chunks: 1\r\nConnection: close\r\n\r\n",
                        data_c.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let half = data_c.len() / 2;
                    let _ = sock.write_all(&data_c[..half]).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = sock.write_all(&data_c[half..]).await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b".into(),
            "Linux".into(),
            format!("http://{addr}"),
            "tok".into(),
        );
        let desc = ClipboardFileDescriptor {
            name: "archive.bin".into(),
            size_bytes: payload_len as u64,
            sha256: sha.clone(),
            mime: Some("application/octet-stream".into()),
            relative_path: None,
        };
        let (_, manifest_sha, _) = validate_file_descriptors(std::slice::from_ref(&desc)).unwrap();
        let item_id = new_uuid_v4();

        let initial_env = ClipboardSyncEnvelope {
            id: item_id.clone(),
            source_device_id: "dev-a".into(),
            source_device_name: "Mac".into(),
            kind: ClipboardItemKind::Files,
            content_b64: String::new(),
            size_bytes: payload_len,
            sha256: manifest_sha,
            created_at_ms: now_unix_ms(),
            image_mime: None,
            thumbnail_b64: None,
            files: vec![desc],
            transfer_source: Some(ClipboardTransferSource {
                source_overlay_addr: None,
                fetch_token: None,
                expires_at_ms: Some(now_unix_ms() + 60_000),
                relay_blob_id: Some(item_id.clone()),
            }),
            transport: Some("p2p".into()),
        };

        let mgr1 = Arc::clone(&mgr);
        let env1 = serde_json::to_value(&initial_env).unwrap();
        let t1 = tokio::spawn(async move { mgr1.handle_remote_sync(env1).await });

        // Wait until first fetch owner is actively in flight and parked on relay retry.
        for _ in 0..100 {
            if server_requests.load(Ordering::SeqCst) >= 1
                && mgr
                    .inner
                    .lock()
                    .unwrap()
                    .in_flight_downloads
                    .contains_key(&(mgr.current_generation(), item_id.clone()))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Fire TWO overlapping `relay_ready` notifications while owner is still downloading!
        let mut ready_env = initial_env;
        ready_env.transport = Some("relay_ready".into());
        let r_val = serde_json::to_value(&ready_env).unwrap();
        let r2 = mgr.handle_remote_sync(r_val.clone()).await.unwrap();
        let r3 = mgr.handle_remote_sync(r_val).await.unwrap();
        assert!(
            r2.is_none(),
            "overlapping relay_ready must wake owner, not start competing fetch"
        );
        assert!(
            r3.is_none(),
            "second overlapping relay_ready must not start competing fetch"
        );

        let owner_res = t1.await.unwrap().unwrap().expect("owner finishes ready");
        assert_eq!(owner_res.fetch_state.as_deref(), Some("ready"));
        assert_eq!(std::fs::read(&owner_res.local_paths[0]).unwrap(), payload);
        // Strictly 2 HTTP requests total: initial 404 + single woken owner retry (zero competing writers!).
        assert_eq!(
            server_requests.load(Ordering::SeqCst),
            2,
            "overlapping relay_ready notifications must NEVER launch competing downloads"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn logout_retains_staging_cleanup_ownership_across_remove_failure_and_worker_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b2".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        let dl_dir = tmp.path().join("downloads-b2");
        std::fs::create_dir_all(&dl_dir).unwrap();

        // Part A: Simulated transient remove_file failure during logout MUST retain path in
        // `pending_staging_cleanup` and delete it on subsequent retry (`Board B #2`)!
        let fail_remove = Arc::new(AtomicBool::new(true));
        let fail_flag = Arc::clone(&fail_remove);
        *mgr.staging_remove_hook.lock().unwrap() = Some(Arc::new(move |p: &Path| {
            if fail_flag.load(Ordering::Acquire) {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated transient lock",
                ))
            } else {
                std::fs::remove_file(p)
            }
        }));
        *mgr.logout_staging_join_timeout.lock().unwrap() = Some(Duration::from_millis(30));

        let staged_file = dl_dir.join(".meshharbor-dl-stage-stuck.tmp");
        std::fs::write(&staged_file, b"sensitive-old-account-bytes").unwrap();
        let tracked_paths = Arc::new(Mutex::new(vec![staged_file.clone()]));
        let cancel = tokio_util::sync::CancellationToken::new();
        let (done_tx, done_rx) = watch::channel(false);
        let copy_id = mgr.next_staging_copy_id.fetch_add(1, Ordering::AcqRel);
        mgr.active_staging_copies.lock().unwrap().insert(
            copy_id,
            ActiveStagingCopy {
                cancel: cancel.clone(),
                tmp_paths: Arc::clone(&tracked_paths),
                done_rx,
            },
        );

        // Logout times out joining the blocked worker AND remove_file fails transiently ->
        // cleanup ownership MUST remain in `pending_staging_cleanup` AND `clear_on_logout`
        // MUST honestly report the exact remaining count (`> 0`)!
        let remaining_at_logout = mgr.clear_on_logout().await;
        assert!(cancel.is_cancelled());
        assert_eq!(remaining_at_logout, 1);
        assert_eq!(
            mgr.pending_staging_cleanup_count(),
            1,
            "logout MUST retain cleanup ownership when worker times out or unlink fails"
        );
        assert!(staged_file.is_file());

        // Now transient lock clears & worker finally finishes/drops its guard -> file deleted cleanly!
        fail_remove.store(false, Ordering::Release);
        let remaining_after_retry = mgr.drain_pending_staging_cleanup();
        assert_eq!(remaining_after_retry, 0);
        assert_eq!(mgr.pending_staging_cleanup_count(), 0);
        assert!(
            !staged_file.exists(),
            "retained staging file must be deleted on cleanup retry"
        );
        let _ = done_tx.send(true);
        mgr.active_staging_copies.lock().unwrap().remove(&copy_id);
    }

    #[tokio::test]
    async fn independent_logged_out_reaper_deletes_obstructed_staging_file_without_login_or_monitor()
    {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b2-reaper".into(),
            "Mac".into(),
            String::new(),
            String::new(),
        );
        // Use a fast 40ms base interval in test while exercising the exact real async reaper!
        *mgr.cleanup_reaper_base_interval.lock().unwrap() = Some(Duration::from_millis(40));
        *mgr.logout_staging_join_timeout.lock().unwrap() = Some(Duration::from_millis(20));

        let dl_dir = tmp.path().join("downloads-b2-reaper");
        std::fs::create_dir_all(&dl_dir).unwrap();
        let staged_file = dl_dir.join(".meshharbor-dl-stage-logged-out.tmp");
        std::fs::write(&staged_file, b"secret-plaintext-must-be-reaped-while-logged-out").unwrap();

        let obstructed = Arc::new(AtomicBool::new(true));
        let obstructed_hook = Arc::clone(&obstructed);
        *mgr.staging_remove_hook.lock().unwrap() = Some(Arc::new(move |p: &Path| {
            if obstructed_hook.load(Ordering::Acquire) {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "temporary filesystem obstruction",
                ))
            } else {
                std::fs::remove_file(p)
            }
        }));

        // Enqueue staging file and call `clear_on_logout()` with desktop monitor STOPPED!
        mgr.enqueue_pending_staging_cleanup(staged_file.clone());
        let remaining = mgr.clear_on_logout().await;
        assert_eq!(
            remaining, 1,
            "clear_on_logout must honestly report remaining_pending_cleanup = 1 while obstructed"
        );
        assert!(mgr.logged_out.load(Ordering::Acquire));
        assert!(mgr.monitor_task.lock().await.is_none());
        assert!(staged_file.is_file());

        // Clear the temporary filesystem obstruction 200ms later while STILL LOGGED OUT,
        // with ZERO login events, ZERO monitor restarts, and ZERO clipboard operations!
        let obstructed_clear = Arc::clone(&obstructed);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            obstructed_clear.store(false, Ordering::Release);
        });

        let reaped = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if mgr.pending_staging_cleanup_count() == 0 && !staged_file.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        assert!(
            reaped.is_ok(),
            "independent logged-out background reaper must automatically delete the staging file and empty pending_staging_cleanup after obstruction clears (remaining={})",
            mgr.pending_staging_cleanup_count()
        );
        assert!(mgr.logged_out.load(Ordering::Acquire));
        assert!(!staged_file.exists());
    }

    #[tokio::test]
    async fn competing_drain_holding_path_outside_queue_does_not_let_reaper_exit_prematurely() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b2-competing".into(),
            "Linux".into(),
            String::new(),
            String::new(),
        );
        *mgr.cleanup_reaper_base_interval.lock().unwrap() = Some(Duration::from_millis(20));

        let dl_dir = tmp.path().join("downloads-b2-competing");
        std::fs::create_dir_all(&dl_dir).unwrap();
        let staged_file = dl_dir.join(".meshharbor-dl-stage-competing.tmp");
        std::fs::write(&staged_file, b"old-account-plaintext-under-competing-drain").unwrap();

        // Synchronize a competing `drain_pending_staging_cleanup()` call so it holds `staged_file`
        // outside `pending_paths` while the background reaper wakes and evaluates its exit condition!
        let drain_entered = Arc::new(std::sync::Barrier::new(2));
        let release_drain = Arc::new(std::sync::Barrier::new(2));
        let first_call = Arc::new(AtomicBool::new(true));
        let obstructed = Arc::new(AtomicBool::new(true));

        let drain_entered_h = Arc::clone(&drain_entered);
        let release_drain_h = Arc::clone(&release_drain);
        let first_call_h = Arc::clone(&first_call);
        let obstructed_h = Arc::clone(&obstructed);
        *mgr.staging_remove_hook.lock().unwrap() = Some(Arc::new(move |p: &Path| {
            if first_call_h.swap(false, Ordering::AcqRel) {
                // Signal test thread that competing drain has taken the path out of `pending_paths`,
                // then block inside the unlink syscall while the reaper ticks!
                drain_entered_h.wait();
                release_drain_h.wait();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "temporary obstruction during competing drain",
                ));
            }
            if obstructed_h.load(Ordering::Acquire) {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "still obstructed",
                ))
            } else {
                std::fs::remove_file(p)
            }
        }));

        // Put manager into logged-out state and queue the obstructed file.
        // Start the competing drain and await its entry barrier FIRST BEFORE arming
        // the reaper so the reaper can never steal the single-shot blocking hook and
        // deadlock the single-thread Tokio executor (`Board B P2 #1`)!
        mgr.logged_out.store(true, Ordering::Release);
        mgr.enqueue_pending_staging_cleanup(staged_file.clone());

        // Launch competing consumer that takes `staged_file` out of `pending_paths` and blocks.
        let mgr_drainer = Arc::clone(&mgr);
        let drainer_thread = std::thread::spawn(move || mgr_drainer.drain_pending_staging_cleanup());

        // Wait until competing drain is holding the path outside `pending_paths`.
        tokio::task::spawn_blocking(move || drain_entered.wait())
            .await
            .unwrap();
        {
            let st = mgr.staging_cleanup.lock().unwrap();
            assert_eq!(st.pending_paths.len(), 0);
            assert_eq!(st.active_drains, 1);
        }

        // Now arm the reaper while `pending_paths` is empty and `active_drains == 1`.
        mgr.ensure_staging_cleanup_reaper();
        let initial_owner_gen = mgr
            .staging_cleanup
            .lock()
            .unwrap()
            .reaper_owner_gen
            .expect("reaper must own supervision");

        // Let the background reaper run multiple ticks while `pending_paths` is empty and
        // `active_drains == 1`: reaper MUST NOT exit!
        tokio::time::sleep(Duration::from_millis(90)).await;
        {
            let st = mgr.staging_cleanup.lock().unwrap();
            assert_eq!(
                st.reaper_owner_gen,
                Some(initial_owner_gen),
                "reaper MUST NOT exit while competing drain has active_drains > 0"
            );
        }

        // Unblock competing drain so its failed unlink restores the path, then clear obstruction.
        tokio::task::spawn_blocking(move || release_drain.wait())
            .await
            .unwrap();
        let remaining_after_competing = tokio::task::spawn_blocking(move || drainer_thread.join().unwrap())
            .await
            .unwrap();
        assert_eq!(remaining_after_competing, 1);
        assert!(staged_file.is_file());

        // Clear obstruction -> reaper MUST delete the restored file cleanly without any external trigger!
        obstructed.store(false, Ordering::Release);
        let reaped = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if mgr.pending_staging_cleanup_count() == 0 && !staged_file.exists() {
                    let st = mgr.staging_cleanup.lock().unwrap();
                    if st.reaper_owner_gen.is_none() && st.active_drains == 0 {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await;
        assert!(
            reaped.is_ok(),
            "reaper must survive competing drain, delete restored file once obstruction clears, and exit cleanly"
        );
        assert!(!staged_file.exists());
    }

    #[tokio::test]
    async fn exiting_reaper_drop_guard_never_clears_successor_reaper_owner_gen() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b2-p2-guard".into(),
            "Linux".into(),
            String::new(),
            String::new(),
        );
        let weak = Arc::downgrade(&mgr);

        // Simulate Reaper #1 holding generation 1 and its RAII drop guard.
        let gen1 = {
            let mut st = mgr.staging_cleanup.lock().unwrap();
            let g = st.next_reaper_gen;
            st.next_reaper_gen = g + 1;
            st.reaper_owner_gen = Some(g);
            g
        };
        let guard1 = StagingCleanupReaperGuard::new(weak.clone(), gen1);

        // Reaper #1 explicitly relinquishes ownership under the mutex on clean exit.
        {
            let mut st = mgr.staging_cleanup.lock().unwrap();
            if st.reaper_owner_gen == Some(gen1) {
                st.reaper_owner_gen = None;
            }
        }

        // Before Reaper #1's stack unwinds and drops `guard1`, a successor Reaper #2 acquires ownership!
        let gen2 = {
            let mut st = mgr.staging_cleanup.lock().unwrap();
            assert!(st.reaper_owner_gen.is_none());
            let g = st.next_reaper_gen;
            st.next_reaper_gen = g + 1;
            st.reaper_owner_gen = Some(g);
            g
        };
        assert_ne!(gen1, gen2);
        let guard2 = StagingCleanupReaperGuard::new(weak, gen2);

        // Now Reaper #1's `guard1` drops -> MUST NOT clear Reaper #2's `reaper_owner_gen`!
        drop(guard1);
        {
            let st = mgr.staging_cleanup.lock().unwrap();
            assert_eq!(
                st.reaper_owner_gen,
                Some(gen2),
                "exiting reaper's drop guard MUST NEVER clear a successor reaper's owner_gen"
            );
        }

        // Only dropping Reaper #2's own `guard2` clears `reaper_owner_gen`!
        drop(guard2);
        {
            let st = mgr.staging_cleanup.lock().unwrap();
            assert_eq!(st.reaper_owner_gen, None);
        }
    }

    #[tokio::test]
    async fn download_waiter_wakes_immediately_when_owner_completes_before_wait_for() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            tmp.path().to_path_buf(),
            "dev-b5".into(),
            "Linux".into(),
            String::new(),
            String::new(),
        );
        let cur_gen = mgr.current_generation();
        let item_id = new_uuid_v4();
        let owner_key = (cur_gen, item_id.clone());

        // 1. Owner inserts `watch::Sender<bool>(false)` into `in_flight_downloads`.
        let (owner_tx, _owner_rx) = watch::channel(false);
        let owner_tx = Arc::new(owner_tx);
        {
            let mut g = mgr.inner.lock().unwrap();
            g.in_flight_downloads
                .insert(owner_key.clone(), Arc::clone(&owner_tx));
        }

        // 2. Overlapping waiter clones `watch::Receiver<bool>` WHILE holding the lock,
        //    then releases the lock BEFORE awaiting `wait_for`.
        let mut waiter_rx = {
            let g = mgr.inner.lock().unwrap();
            g.in_flight_downloads
                .get(&owner_key)
                .expect("owner registered")
                .subscribe()
        };

        // 3. Race window: Owner completes, removes itself, sends `true`, and drops `owner_tx`
        //    STRICTLY BEFORE the waiter begins awaiting `wait_for(|done| *done)` (`Board B #5`)!
        {
            let mut g = mgr.inner.lock().unwrap();
            g.in_flight_downloads.remove(&owner_key);
        }
        let _ = owner_tx.send(true);
        drop(owner_tx);

        // 4. Waiter now calls `wait_for(|done| *done)` -> MUST wake immediately with ZERO hang!
        tokio::time::timeout(
            Duration::from_millis(50),
            waiter_rx.wait_for(|done| *done),
        )
        .await
        .expect("retained watch completion state must wake waiter immediately without hanging")
        .expect("watch receiver observes true");
    }
}
