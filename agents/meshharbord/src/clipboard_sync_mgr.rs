// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Universal Encrypted Clipboard Sync Manager (`wave1_api_contracts.md §1.5`).
//!
//! Apple Universal Clipboard UX:
//! - ONE clean master toggle (`enabled`, default `true` on interactive desktop nodes,
//!   `false` on headless routers).
//! - Copying text OR PNG images pushes automatically to ALL own online devices
//!   (`POST /api/account/clipboard/push` using `meshharbor_node_core::http_client::builder()` — FR-135!).
//! - Incoming `ServerMsg::AccountClipboardSync` verifies `sha256` and `size_bytes` against decoded
//!   bytes, serializes OS clipboard writes & observer reconciliation, and commits loop-guard stamps
//!   ONLY after the OS clipboard write succeeds!
//! - Owns a cancellable monitor handle that is stopped and joined BEFORE clearing session state
//!   on logout so polling can never recreate cleared history.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(all(feature = "clipboard", not(feature = "router")))]
use base64::Engine;
#[cfg(all(feature = "clipboard", not(feature = "router")))]
use base64::engine::general_purpose::STANDARD as B64;
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::clipboard_sync::{
    ClipboardApplyRequest, ClipboardHistoryResponse, ClipboardItem, ClipboardItemKind,
    ClipboardPushRequest, ClipboardSyncConfig, ClipboardSyncEnvelope, ClipboardSyncError,
    ClipboardSyncRing, check_concealed_or_excluded, decode_and_validate_payload,
};
#[cfg(all(feature = "clipboard", not(feature = "router")))]
use meshharbor_node_core::clipboard_sync::{CLIPBOARD_MAX_BYTES, sha256_hex, validate_raw_payload};
use rand::RngCore;
use tokio::sync::watch;

const CONFIG_FILE: &str = "clipboard-sync-config.json";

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
            | ClipboardSyncError::SkippedSensitive(_) => Self::Validation(err.to_string()),
        }
    }
}

struct SyncInner {
    config: ClipboardSyncConfig,
    ring: ClipboardSyncRing,
    last_seen_sha: Option<String>,
}

pub struct ClipboardSyncManager {
    data_dir: PathBuf,
    device_id: String,
    device_name: String,
    server_url: String,
    agent_token: String,
    inner: Mutex<SyncInner>,
    /// Serializes ALL OS clipboard reads/writes and loop-guard stamp updates so
    /// observer ticks never race remote writes or stamp failed writes!
    os_clipboard_lock: tokio::sync::Mutex<()>,
    /// Cancellable desktop monitor lifecycle.
    monitor_cancel_tx: watch::Sender<bool>,
    monitor_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    logged_out: AtomicBool,
    /// Optional test override for the native 3-OS concealed clipboard probe.
    /// Production instances leave this `None` and call `crate::clipboard::is_os_clipboard_concealed()`.
    #[cfg(test)]
    native_concealed_probe: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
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
        let (monitor_cancel_tx, _) = watch::channel(false);
        Arc::new(Self {
            data_dir,
            device_id,
            device_name,
            server_url: server_url.trim().trim_end_matches('/').to_string(),
            agent_token: agent_token.trim().to_string(),
            inner: Mutex::new(SyncInner {
                config,
                ring: ClipboardSyncRing::new(),
                last_seen_sha: None,
            }),
            os_clipboard_lock: tokio::sync::Mutex::new(()),
            monitor_cancel_tx,
            monitor_task: tokio::sync::Mutex::new(None),
            logged_out: AtomicBool::new(false),
            #[cfg(test)]
            native_concealed_probe: Mutex::new(None),
        })
    }

    /// Invoke the real native 3-OS concealed/password-manager clipboard format check
    /// (`crate::clipboard::is_os_clipboard_concealed()` on `clipboard` builds).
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
        // Serialize disk persistence and in-memory publication under one mutex so
        // concurrent updates cannot reorder disk vs memory state.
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

    /// Retrieve raw decoded bytes + metadata for an in-memory history item (used by
    /// loopback-authenticated `GET /api/local/clipboard/item/{id}` for headless CLI
    /// `--stdout` pull and interactive user-session desktop clipboard bridges).
    pub fn get_item_payload(&self, item_id: &str) -> Option<(ClipboardItem, Vec<u8>)> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.ring.get_payload(item_id.trim())
    }

    /// Stop and join the background desktop monitor BEFORE clearing in-memory history
    /// and loop-guard state on logout/goodbye so subsequent ticks can NEVER recreate history.
    pub async fn clear_on_logout(&self) {
        self.logged_out.store(true, Ordering::SeqCst);
        self.monitor_cancel_tx.send_replace(true);
        let handle = {
            let mut task_guard = self.monitor_task.lock().await;
            task_guard.take()
        };
        if let Some(h) = handle {
            if tokio::time::timeout(Duration::from_secs(3), h).await.is_err() {
                tracing::warn!("clipboard-sync: monitor task did not exit within 3s during logout");
            }
        }
        let _os_guard = self.os_clipboard_lock.lock().await;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.ring.clear_on_logout();
        g.last_seen_sha = None;
    }

    /// Push a local clipboard update to ALL own online devices via central server relay.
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
            // P1-R5-09: Always invoke the REAL native 3-OS concealed-format check inside `push()`
            // whenever `ignore_concealed == true`, so callers supplying empty marker slices (such
            // as `/api/local/clipboard/push`) remain protected by OS-native detection.
            if self.check_native_os_clipboard_concealed().await {
                return Err(ClipboardMgrError::Validation(
                    "clipboard item skipped (os_native_concealed)".into(),
                ));
            }
        }

        let (raw, sha256, preview) =
            decode_and_validate_payload(req.kind, &req.content_b64, cfg.max_bytes)?;
        let now = now_unix_ms();

        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.ring.is_loop_echo(&sha256, now) {
                if let Some(existing) = g.ring.history().into_iter().find(|i| i.sha256 == sha256) {
                    return Ok(existing);
                }
            }
        }

        let item = ClipboardItem {
            id: new_uuid_v4(),
            source_device_id: self.device_id.clone(),
            source_device_name: self.device_name.clone(),
            kind: req.kind,
            preview,
            size_bytes: raw.len(),
            sha256: sha256.clone(),
            created_at_ms: now,
        };

        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if self.logged_out.load(Ordering::Acquire) {
                return Err(ClipboardMgrError::Validation(
                    "clipboard sync stopped during logout".into(),
                ));
            }
            g.ring.record(item.clone(), raw);
        }

        // Broadcast to ALL own online devices through central server encrypted account relay.
        if !self.server_url.is_empty() && !self.agent_token.is_empty() {
            let url = format!("{}/api/account/clipboard/push", self.server_url);
            let client = meshharbor_node_core::http_client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .map_err(|e| {
                    ClipboardMgrError::OsClipboardUnavailable(format!(
                        "build clipboard relay http client: {e}"
                    ))
                })?;
            let envelope = ClipboardSyncEnvelope {
                id: item.id.clone(),
                source_device_id: self.device_id.clone(),
                source_device_name: self.device_name.clone(),
                kind: req.kind,
                content_b64: req.content_b64,
                size_bytes: item.size_bytes,
                sha256,
                created_at_ms: now,
            };
            match client
                .post(&url)
                .bearer_auth(&self.agent_token)
                .json(&envelope)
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

        Ok(item)
    }

    /// Receive an incoming encrypted Universal Clipboard sync broadcast from another own device.
    ///
    /// Strictly validates `env.size_bytes` AND `env.sha256` against the decoded bytes BEFORE
    /// recording or writing to the OS clipboard, serializes OS write + observer reconciliation,
    /// and commits loop-guard stamps ONLY after OS write succeeds!
    pub async fn handle_remote_sync(
        &self,
        value: serde_json::Value,
    ) -> Result<Option<ClipboardItem>, ClipboardMgrError> {
        if self.logged_out.load(Ordering::Acquire) {
            return Ok(None);
        }
        let cfg = self.get_config();
        if !cfg.enabled {
            return Ok(None);
        }
        // Universal Clipboard is strictly single-account-only: refuse any cross-account frame
        // unless carrying server-attested superadmin override.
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
        let env: ClipboardSyncEnvelope = serde_json::from_value(value)
            .map_err(|e| ClipboardMgrError::Validation(format!("decode ClipboardSyncEnvelope: {e}")))?;
        if !self.device_id.is_empty()
            && env.source_device_id.eq_ignore_ascii_case(&self.device_id)
        {
            return Ok(None);
        }

        let (raw, sha256, preview) =
            decode_and_validate_payload(env.kind, &env.content_b64, cfg.max_bytes)?;

        // P1: Strictly check incoming `size_bytes` and `sha256` against decoded content!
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

        let item = ClipboardItem {
            id: env.id,
            source_device_id: env.source_device_id,
            source_device_name: env.source_device_name,
            kind: env.kind,
            preview,
            size_bytes: raw.len(),
            sha256: sha256.clone(),
            created_at_ms: env.created_at_ms,
        };

        // Serialize OS clipboard write with desktop observer ticks!
        let _os_guard = self.os_clipboard_lock.lock().await;
        if self.logged_out.load(Ordering::Acquire) {
            return Ok(None);
        }

        // Write to OS clipboard FIRST; commit loop-guard stamp ONLY if OS write succeeds!
        match write_os_clipboard(env.kind, &raw).await {
            Ok(reencoded_sha) => {
                let now = now_unix_ms();
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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
                g.ring.record(item.clone(), raw);
            }
        }
        Ok(Some(item))
    }

    /// Apply a history item to the local OS clipboard, serializing with the observer and
    /// committing the loop-guard stamp ONLY after the OS clipboard write succeeds!
    pub async fn apply(
        &self,
        req: ClipboardApplyRequest,
    ) -> Result<ClipboardItem, ClipboardMgrError> {
        let _os_guard = self.os_clipboard_lock.lock().await;
        let (meta, raw) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.ring.get_payload(req.item_id.trim()).ok_or_else(|| {
                ClipboardMgrError::NotFound(format!(
                    "clipboard history item `{}` not found",
                    req.item_id
                ))
            })?
        };

        // Write to OS clipboard FIRST; never stamp loop guard if OS write fails!
        let reencoded_sha = write_os_clipboard(meta.kind, &raw).await?;
        let now = now_unix_ms();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.ring.mark_applied_to_os(meta.sha256.clone(), now);
            if let Some(re_sha) = reencoded_sha {
                g.ring.mark_applied_to_os(re_sha.clone(), now);
                g.last_seen_sha = Some(re_sha);
            } else {
                g.last_seen_sha = Some(meta.sha256.clone());
            }
        }
        Ok(meta)
    }

    /// Determine whether the desktop observer tick must skip reading/broadcasting
    /// the current OS clipboard item because OS native password-manager/concealed
    /// metadata is present and `ignore_concealed` is active (SOTA #2).
    pub fn should_skip_os_clipboard_tick(cfg: &ClipboardSyncConfig, os_concealed: bool) -> bool {
        !cfg.enabled || (cfg.ignore_concealed && os_concealed)
    }

    /// Spawn a cancellable desktop OS clipboard monitor loop when `feature = "clipboard"` is
    /// enabled on non-router hosts so local Ctrl+C / Cmd+C (text AND PNG images!) automatically
    /// sync to ALL own online devices.
    ///
    /// Holds a `Weak<Self>` and stores its `JoinHandle` so [`Self::clear_on_logout`] stops and
    /// joins it cleanly.
    pub fn spawn_desktop_monitor(self: &Arc<Self>) {
        #[cfg(all(feature = "clipboard", not(feature = "router")))]
        {
            self.logged_out.store(false, Ordering::SeqCst);
            self.monitor_cancel_tx.send_replace(false);
            let mut cancel_rx = self.monitor_cancel_tx.subscribe();
            let weak_mgr = Arc::downgrade(self);
            let mgr_for_store = Arc::clone(self);

            let handle = tokio::spawn(async move {
                // On macOS root LaunchDaemon (outside Aqua GUI session), `NSPasteboard` /
                // `CFPasteboard` XPC is permanently unreachable and fails with
                // `Connection invalid` on every poll. Skip daemon-side OS polling cleanly
                // (user-session `meshharbor-desktop` bridges Aqua clipboard <-> LocalAPI).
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
                            let cfg = mgr.get_config();
                            if !cfg.enabled {
                                continue;
                            }
                            // On headless Linux (no DISPLAY/WAYLAND_DISPLAY and no active virtual
                            // desktop), skip arboard init cleanly so servers never spam
                            // `WARN clipboard: shared worker init failed` every 5 seconds.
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
                                            "clipboard-sync: headless Linux session (no DISPLAY/WAYLAND_DISPLAY); skipping OS clipboard monitor (CLI/HTTP relay remains active)"
                                        );
                                    }
                                    continue;
                                }
                                logged_headless_skip = false;
                            }
                            let max_bytes = cfg.max_bytes.min(CLIPBOARD_MAX_BYTES);
                            let to_push: Option<(ClipboardItemKind, Vec<u8>)> = {
                                let _os_guard = mgr.os_clipboard_lock.lock().await;
                                if mgr.logged_out.load(Ordering::Acquire) || *cancel_rx.borrow() {
                                    break;
                                }
                                // SOTA #2: Check OS native concealed / password-manager clipboard
                                // markers BEFORE reading or broadcasting the payload!
                                if cfg.ignore_concealed {
                                    let concealed = mgr.check_native_os_clipboard_concealed().await;
                                    if Self::should_skip_os_clipboard_tick(&cfg, concealed) {
                                        tracing::debug!(
                                            "clipboard-sync: skipping concealed/password-manager OS clipboard item"
                                        );
                                        continue;
                                    }
                                }
                                let Ok(Some((kind, raw))) = read_os_clipboard_snapshot(max_bytes).await else {
                                    continue;
                                };
                                if validate_raw_payload(kind, &raw, max_bytes).is_err() {
                                    continue;
                                }
                                let sha = sha256_hex(&raw);
                                let now = now_unix_ms();
                                let mut g = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                                if g.last_seen_sha.as_deref() == Some(sha.as_str()) {
                                    None
                                } else {
                                    let is_echo = g.ring.is_loop_echo(&sha, now);
                                    g.last_seen_sha = Some(sha);
                                    if is_echo {
                                        None
                                    } else {
                                        Some((kind, raw))
                                    }
                                }
                            };
                            if let Some((kind, raw)) = to_push {
                                let b64 = B64.encode(&raw);
                                let _ = mgr
                                    .push(
                                        ClipboardPushRequest {
                                            kind,
                                            content_b64: b64,
                                        },
                                        None,
                                        &[],
                                    )
                                    .await;
                            }
                        }
                    }
                }
            });

            // Store the owned JoinHandle cleanly (aborting any stale prior handle if restarted).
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

/// Write text or PNG image to the local OS clipboard using the daemon's thread-pinned
/// [`crate::clipboard::Clipboard`] worker (which handles Windows message pumps, X11, macOS,
/// and `png` decode/encode safely). Returns `Ok(Some(reencoded_sha256))` for PNG writes when
/// readback differs from the incoming PNG bytes so the observer suppresses echoes cleanly.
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
            // Capture canonical re-encoded PNG digest from the OS clipboard if readable so
            // observer polling won't rebroadcast our own re-encoded pixels!
            let reencoded = match cb.read_image().await {
                Ok(Some(img)) => Some(meshharbor_node_core::clipboard_sync::sha256_hex(&img.png)),
                _ => None,
            };
            Ok(reencoded)
        }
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

/// Read the current local OS clipboard snapshot (text OR bounded PNG image) via the
/// daemon's thread-pinned [`crate::clipboard::Clipboard`] worker.
#[cfg(all(feature = "clipboard", not(feature = "router")))]
async fn read_os_clipboard_snapshot(
    max_bytes: usize,
) -> Result<Option<(ClipboardItemKind, Vec<u8>)>, ClipboardMgrError> {
    let Some(cb) = crate::clipboard::Clipboard::shared() else {
        return Ok(None);
    };
    let cap = max_bytes.min(CLIPBOARD_MAX_BYTES);
    if let Ok(text) = cb.read().await {
        if !text.is_empty() && text.len() <= cap {
            return Ok(Some((ClipboardItemKind::Text, text.into_bytes())));
        }
    }
    if let Ok(Some(img)) = cb.read_image().await {
        if !img.png.is_empty() && img.png.len() <= cap {
            return Ok(Some((ClipboardItemKind::ImagePng, img.png)));
        }
    }
    Ok(None)
}

/// Cross-platform classifier for OS native password-manager / concealed
/// clipboard format markers (macOS NSPasteboard, Windows Clipboard History/Monitor
/// exclusion, Linux X11/Wayland password-manager hints — SOTA #2).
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
        let mut cfg = mgr.get_config();
        cfg.enabled = true;
        mgr.update_config(cfg).unwrap();

        let raw = b"hello clipboard";
        let good_sha = meshharbor_node_core::clipboard_sync::sha256_hex(raw);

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

        // Attach a synthetic cancellable task to prove clear_on_logout stops & joins it!
        let mut rx = mgr.monitor_cancel_tx.subscribe();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_c = Arc::clone(&stopped);
        *mgr.monitor_task.lock().await = Some(tokio::spawn(async move {
            let _ = rx.wait_for(|&v| v).await;
            stopped_c.store(true, Ordering::SeqCst);
        }));

        mgr.clear_on_logout().await;
        assert!(stopped.load(Ordering::SeqCst), "monitor task must be stopped and joined on logout");
        assert!(mgr.history().items.is_empty(), "history must be wiped on logout");
    }

    #[tokio::test]
    async fn sota2_observer_gate_and_push_block_concealed_password_manager_markers() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            dir.path().to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "host-a".into(),
            String::new(),
            String::new(),
        );
        let mut cfg = ClipboardSyncConfig::default_desktop();
        cfg.enabled = true;
        cfg.ignore_concealed = true;
        mgr.update_config(cfg.clone()).unwrap();

        // Observer gate skips concealed clipboard items when ignore_concealed=true.
        assert!(ClipboardSyncManager::should_skip_os_clipboard_tick(
            &cfg, true
        ));
        assert!(!ClipboardSyncManager::should_skip_os_clipboard_tick(
            &cfg, false
        ));

        // Push path rejects all 3 OS password-manager marker families cleanly!
        for marker in [
            "org.nspasteboard.ConcealedType",
            "org.nspasteboard.TransientType",
            "org.nspasteboard.AutoGeneratedType",
            "com.agilebits.onepassword",
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
            "Clipboard Viewer Ignore",
            "x-kde-passwordManagerHint",
            "application/x-password-manager",
        ] {
            let err = mgr
                .push(
                    ClipboardPushRequest {
                        kind: ClipboardItemKind::Text,
                        content_b64: TEST_B64.encode(b"super-secret-password"),
                    },
                    None,
                    &[marker.to_string()],
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, ClipboardMgrError::Validation(_)),
                "marker {marker} must block push, got {err:?}"
            );
        }
        assert!(mgr.history().items.is_empty());
    }

    /// P1-R5-09: `push()` MUST invoke the real native 3-OS concealed clipboard check even when
    /// callers pass an empty marker slice (`&[]`, matching `local_http_api.rs:502`).
    #[tokio::test]
    async fn p1_r5_09_push_enforces_native_os_concealed_check_with_empty_markers() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ClipboardSyncManager::new(
            dir.path().to_path_buf(),
            "507f1f77bcf86cd799439011".into(),
            "host-a".into(),
            String::new(),
            String::new(),
        );
        let mut cfg = ClipboardSyncConfig::default_desktop();
        cfg.enabled = true;
        cfg.ignore_concealed = true;
        mgr.update_config(cfg.clone()).unwrap();

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        mgr.set_native_concealed_probe_for_test(Some(Arc::new(move || {
            calls_c.fetch_add(1, Ordering::SeqCst);
            true
        })));

        // Caller supplies empty `&[]` markers (just like `/api/local/clipboard/push`) ->
        // native probe returns true -> push MUST fail closed and record nothing!
        let err = mgr
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Text,
                    content_b64: TEST_B64.encode(b"1password-secret-token"),
                },
                None,
                &[],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ClipboardMgrError::Validation(ref m) if m.contains("os_native_concealed")),
            "expected native concealed rejection, got {err:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(mgr.history().items.is_empty());

        // When user disables `ignore_concealed`, push succeeds without consulting native probe.
        cfg.ignore_concealed = false;
        mgr.update_config(cfg).unwrap();
        let item = mgr
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Text,
                    content_b64: TEST_B64.encode(b"regular-text"),
                },
                None,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(item.preview, "regular-text");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Reset probe to real native path (`None`) and verify `push()` with `ignore_concealed=true`
        // executes cleanly without panicking on headless Linux.
        let mut cfg2 = mgr.get_config();
        cfg2.ignore_concealed = true;
        mgr.update_config(cfg2).unwrap();
        mgr.set_native_concealed_probe_for_test(None);
        let _ = mgr
            .push(
                ClipboardPushRequest {
                    kind: ClipboardItemKind::Text,
                    content_b64: TEST_B64.encode(b"after-real-probe"),
                },
                None,
                &[],
            )
            .await;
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
        let sha = meshharbor_node_core::clipboard_sync::sha256_hex(payload);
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
}
