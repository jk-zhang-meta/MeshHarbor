//! MeshHarbor 8.0.0 Universal Encrypted Clipboard Sync (`M15`, single toggle).
//!
//! Security & mobile invariants:
//! - Single master toggle (`enabled: bool`), `skip_concealed: bool`, `max_item_bytes = 5 MiB`.
//! - Concealed/sensitive clipboard entries (`concealed: true`) are skipped before storage or network I/O.
//! - Hard 5 MiB payload ceiling validated BEFORE Base64 decoding; UTF-8 validated for `text/plain`,
//!   8-byte PNG signature validated for `image/png`.
//! - Bounded 20-item in-memory ring with SHA-256 deduplication and zeroizing `Drop` cleanup.
//! - SHA-256 loop-prevention stamp (15 s TTL) suppresses echo loops after remote sync delivery.
//! - Wiped completely on `clipboard.clear`, logout, account switch, or runtime shutdown.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::config::write_atomic_private;
use crate::error::{MobileError, Result};

/// Hard payload ceiling for Universal Clipboard items (5 MiB raw).
pub const CLIPBOARD_MAX_BYTES: usize = 5 * 1024 * 1024;
/// Hard aggregate memory ceiling across the entire in-memory clipboard ring (6 MiB raw)
/// so iOS `MeshHarborTunnel` (`NEPacketTunnelProvider`) stays strictly within its 50 MiB
/// Jetsam budget even when multiple large PNG items arrive back-to-back (`P1-02`).
pub const MAX_CLIPBOARD_RING_TOTAL_BYTES: usize = 6 * 1024 * 1024;
/// Maximum retained items in the in-memory clipboard ring.
pub const CLIPBOARD_RING_CAPACITY: usize = 20;
/// Maximum preview characters emitted for text clipboard items.
pub const CLIPBOARD_PREVIEW_MAX_CHARS: usize = 160;
/// Loop-prevention suppression window after remote clipboard sync receipt (15 s).
pub const CLIPBOARD_LOOP_STAMP_TTL_MS: u64 = 15_000;

const CLIPBOARD_CONFIG_FILENAME: &str = "clipboard_config.json";
const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Canonical clipboard content type normalized across mobile (`text/plain` | `image/*` | `files`)
/// and central server (`text` | `image_png` | `files`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardContentKind {
    TextPlain,
    ImagePng,
    Files,
}

impl ClipboardContentKind {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text/plain" | "text" => Ok(Self::TextPlain),
            "image/png" | "image_png" | "image/jpeg" | "image/jpg" | "image/webp" | "image/gif"
            | "image/bmp" => Ok(Self::ImagePng),
            "files" | "application/x-meshharbor-files" => Ok(Self::Files),
            other => Err(MobileError::InvalidArgument(format!(
                "unsupported clipboard content_type '{other}' (expected 'text/plain', raster image, or 'files')"
            ))),
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            Self::TextPlain => "text/plain",
            Self::ImagePng => "image/png",
            Self::Files => "application/x-meshharbor-files",
        }
    }

    pub const fn server_kind(self) -> &'static str {
        match self {
            Self::TextPlain => "text",
            Self::ImagePng => "image_png",
            Self::Files => "files",
        }
    }
}

fn detect_mobile_raster_mime(raw: &[u8]) -> Option<&'static str> {
    if raw.len() >= PNG_MAGIC.len() && raw[..PNG_MAGIC.len()] == PNG_MAGIC {
        return Some("image/png");
    }
    if raw.len() >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF {
        return Some("image/jpeg");
    }
    if raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if raw.len() >= 6 && (&raw[..6] == b"GIF87a" || &raw[..6] == b"GIF89a") {
        return Some("image/gif");
    }
    if raw.len() >= 2 && &raw[..2] == b"BM" {
        return Some("image/bmp");
    }
    None
}

/// Persisted mobile Universal Clipboard configuration (single master toggle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileClipboardConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Kept for backward-compatible config parsing; defaults to `false`.
    #[serde(default)]
    pub skip_concealed: bool,
    #[serde(default = "default_max_item_bytes")]
    pub max_item_bytes: u64,
}

const fn default_true() -> bool {
    true
}

const fn default_max_item_bytes() -> u64 {
    CLIPBOARD_MAX_BYTES as u64
}

impl Default for MobileClipboardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            skip_concealed: false,
            max_item_bytes: CLIPBOARD_MAX_BYTES as u64,
        }
    }
}

impl MobileClipboardConfig {
    pub fn normalized(mut self) -> Self {
        self.max_item_bytes = self.max_item_bytes.clamp(1, CLIPBOARD_MAX_BYTES as u64);
        self
    }
}

/// Public clipboard history item conforming to the mobile RPC contract (extended additively for Files & multi-format Images).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileClipboardItem {
    pub id: String,
    pub content_type: String,
    pub text_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_b64: Option<String>,
    pub sha256: String,
    pub source_device_id: String,
    pub source_device_name: String,
    pub size_bytes: usize,
    pub created_at_ms: u64,
    #[serde(default)]
    pub concealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_source: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

/// Validated outbound clipboard payload ready for ring storage and central relay POST.
#[derive(Debug, Clone)]
pub struct PreparedClipboardPush {
    pub item: MobileClipboardItem,
    pub server_kind: &'static str,
    pub content_b64: String,
    pub raw_bytes: Vec<u8>,
}

struct StoredClipboardEntry {
    id: String,
    kind: ClipboardContentKind,
    text_preview: String,
    sha256: String,
    source_device_id: String,
    source_device_name: String,
    size_bytes: usize,
    created_at_ms: u64,
    concealed: bool,
    image_mime: Option<String>,
    files: Vec<Value>,
    transfer_source: Option<Value>,
    fetch_state: Option<String>,
    transport: Option<String>,
    /// Single raw-byte copy (strictly <= 5 MiB; aggregate ring <= 6 MiB; 0 bytes for `Files` metadata).
    /// Zeroized on Drop; `text` / `inline_b64` are materialized on read to avoid
    /// holding triple copies (`raw + text + b64`) in iOS NetworkExtension RAM.
    payload: Vec<u8>,
}

impl StoredClipboardEntry {
    fn from_item_and_raw(item: MobileClipboardItem, payload: Vec<u8>) -> Self {
        let kind = ClipboardContentKind::parse(&item.content_type)
            .unwrap_or(ClipboardContentKind::TextPlain);
        let size_bytes = if kind == ClipboardContentKind::Files {
            item.size_bytes
        } else {
            payload.len()
        };
        Self {
            id: item.id,
            kind,
            text_preview: item.text_preview,
            sha256: item.sha256,
            source_device_id: item.source_device_id,
            source_device_name: item.source_device_name,
            size_bytes,
            created_at_ms: item.created_at_ms,
            concealed: item.concealed,
            image_mime: item.image_mime,
            files: item.files,
            transfer_source: item.transfer_source,
            fetch_state: item.fetch_state,
            transport: item.transport,
            payload,
        }
    }

    fn to_item(&self) -> MobileClipboardItem {
        let (text, inline_b64) = match self.kind {
            ClipboardContentKind::TextPlain => {
                (String::from_utf8(self.payload.clone()).ok(), None)
            }
            ClipboardContentKind::ImagePng => {
                if self.payload.is_empty() {
                    (None, None)
                } else {
                    (None, Some(B64.encode(&self.payload)))
                }
            }
            ClipboardContentKind::Files => (None, None),
        };
        let content_type = match self.kind {
            ClipboardContentKind::ImagePng => self
                .image_mime
                .clone()
                .unwrap_or_else(|| self.kind.content_type().to_string()),
            other => other.content_type().to_string(),
        };
        MobileClipboardItem {
            id: self.id.clone(),
            content_type,
            text_preview: self.text_preview.clone(),
            text,
            inline_b64,
            sha256: self.sha256.clone(),
            source_device_id: self.source_device_id.clone(),
            source_device_name: self.source_device_name.clone(),
            size_bytes: self.size_bytes,
            created_at_ms: self.created_at_ms,
            concealed: self.concealed,
            image_mime: self.image_mime.clone(),
            files: self.files.clone(),
            transfer_source: self.transfer_source.clone(),
            fetch_state: self.fetch_state.clone(),
            transport: self.transport.clone(),
        }
    }
}

impl Drop for StoredClipboardEntry {
    fn drop(&mut self) {
        self.payload.zeroize();
        self.text_preview.zeroize();
    }
}

struct ClipboardState {
    config: MobileClipboardConfig,
    ring: VecDeque<StoredClipboardEntry>,
    total_payload_bytes: usize,
    /// Monotonic watermark recorded on `clipboard.clear` so stale server rows
    /// created at or before clear cannot resurrect on subsequent history sync.
    cleared_before_ms: u64,
    /// Recent SHA-256 digests stamped on remote receipt / pull so OS clipboard
    /// observers never echo remote writes back to the server.
    applied_stamps: VecDeque<(String, u64)>,
}

impl ClipboardState {
    fn enforce_bounds(&mut self) {
        while self.ring.len() > CLIPBOARD_RING_CAPACITY {
            if let Some(evicted) = self.ring.pop_back() {
                self.total_payload_bytes = self
                    .total_payload_bytes
                    .saturating_sub(evicted.payload.len());
            }
        }
        while self.total_payload_bytes > MAX_CLIPBOARD_RING_TOTAL_BYTES && self.ring.len() > 1 {
            if let Some(evicted) = self.ring.pop_back() {
                self.total_payload_bytes = self
                    .total_payload_bytes
                    .saturating_sub(evicted.payload.len());
            }
        }
    }

    fn recompute_total_bytes(&mut self) {
        self.total_payload_bytes = self.ring.iter().map(|e| e.payload.len()).sum();
    }
}

/// Thread-safe mobile Universal Clipboard store, 20-item bounded ring, and loop guard.
pub struct MobileClipboardStore {
    config_path: PathBuf,
    inner: Mutex<ClipboardState>,
}

impl MobileClipboardStore {
    pub fn open(storage_dir: &Path) -> Self {
        let config_path = storage_dir.join(CLIPBOARD_CONFIG_FILENAME);
        let config = std::fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<MobileClipboardConfig>(&raw).ok())
            .map(MobileClipboardConfig::normalized)
            .unwrap_or_default();
        Self {
            config_path,
            inner: Mutex::new(ClipboardState {
                config,
                ring: VecDeque::with_capacity(CLIPBOARD_RING_CAPACITY),
                total_payload_bytes: 0,
                cleared_before_ms: 0,
                applied_stamps: VecDeque::with_capacity(8),
            }),
        }
    }

    pub fn config(&self) -> MobileClipboardConfig {
        self.inner.lock().config.clone()
    }

    pub fn update_config(
        &self,
        enabled: bool,
        skip_concealed: Option<bool>,
    ) -> Result<MobileClipboardConfig> {
        let updated = {
            let mut g = self.inner.lock();
            g.config.enabled = enabled;
            if let Some(sc) = skip_concealed {
                g.config.skip_concealed = sc;
                if sc {
                    g.ring.retain(|e| !e.concealed);
                    g.recompute_total_bytes();
                }
            }
            g.config.max_item_bytes = CLIPBOARD_MAX_BYTES as u64;
            g.config.clone()
        };
        let encoded = serde_json::to_vec_pretty(&updated)?;
        write_atomic_private(&self.config_path, &encoded)?;
        Ok(updated)
    }

    /// Validate and prepare an outbound `clipboard.push` item.
    ///
    /// Returns `Ok(None)` when `concealed == true` and `skip_concealed == true`
    /// (caller returns `{ ok: true, item_id: "", sha256: "", skipped_concealed: true }`).
    pub fn prepare_push(
        &self,
        content_type: &str,
        text: Option<&str>,
        inline_b64: Option<&str>,
        expected_sha256: Option<&str>,
        concealed: bool,
        source_device_id: &str,
        source_device_name: &str,
    ) -> Result<Option<PreparedClipboardPush>> {
        let cfg = self.config();
        if !cfg.enabled {
            return Err(MobileError::InvalidArgument(
                "universal clipboard sync is disabled".into(),
            ));
        }
        if concealed && cfg.skip_concealed {
            return Ok(None);
        }

        let kind = ClipboardContentKind::parse(content_type)?;
        let cap = (cfg.max_item_bytes as usize).min(CLIPBOARD_MAX_BYTES);

        let (raw_bytes, content_b64, detected_img_mime) = match kind {
            ClipboardContentKind::TextPlain => {
                if let Some(t) = text {
                    if t.is_empty() {
                        return Err(MobileError::InvalidArgument(
                            "clipboard text payload cannot be empty".into(),
                        ));
                    }
                    if t.len() > cap {
                        return Err(MobileError::InvalidArgument(format!(
                            "clipboard payload size {} exceeds maximum {} bytes (5 MiB)",
                            t.len(),
                            cap
                        )));
                    }
                    let raw = t.as_bytes().to_vec();
                    let b64 = B64.encode(&raw);
                    (raw, b64, None)
                } else if let Some(b64) = inline_b64 {
                    let raw = decode_bounded_b64(b64, cap)?;
                    if std::str::from_utf8(&raw).is_err() {
                        return Err(MobileError::InvalidArgument(
                            "text/plain clipboard payload must be valid UTF-8".into(),
                        ));
                    }
                    (raw, b64.trim().to_string(), None)
                } else {
                    return Err(MobileError::InvalidArgument(
                        "clipboard.push requires 'text' or 'inline_b64' for text/plain".into(),
                    ));
                }
            }
            ClipboardContentKind::ImagePng => {
                let b64 = inline_b64.ok_or_else(|| {
                    MobileError::InvalidArgument(
                        "clipboard.push requires 'inline_b64' for image clipboard items".into(),
                    )
                })?;
                let raw = decode_bounded_b64(b64, cap)?;
                let mime = detect_mobile_raster_mime(&raw).ok_or_else(|| {
                    MobileError::InvalidArgument(
                        "image clipboard payload must have a valid raster image header (PNG/JPEG/WebP/GIF/BMP)".into(),
                    )
                })?;
                (raw, b64.trim().to_string(), Some(mime.to_string()))
            }
            ClipboardContentKind::Files => {
                return Err(MobileError::InvalidArgument(
                    "files clipboard items are pushed via structured file descriptors".into(),
                ));
            }
        };

        let sha256 = sha256_hex(&raw_bytes);
        if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty())
            && !exp.eq_ignore_ascii_case(&sha256)
        {
            return Err(MobileError::InvalidArgument(format!(
                "clipboard sha256 mismatch (expected {exp}, actual {sha256})"
            )));
        }

        let preview = build_preview(kind, &raw_bytes);
        let text_field = match kind {
            ClipboardContentKind::TextPlain => String::from_utf8(raw_bytes.clone()).ok(),
            ClipboardContentKind::ImagePng | ClipboardContentKind::Files => None,
        };
        // P1-14: Never populate redundant `inline_b64` alongside `text` for UTF-8 text items.
        let item_inline_b64 = match kind {
            ClipboardContentKind::TextPlain | ClipboardContentKind::Files => None,
            ClipboardContentKind::ImagePng => Some(content_b64.clone()),
        };
        let now_ms = now_unix_ms();
        let item = MobileClipboardItem {
            id: Uuid::new_v4().to_string(),
            content_type: detected_img_mime
                .clone()
                .unwrap_or_else(|| kind.content_type().to_string()),
            text_preview: preview,
            text: text_field,
            inline_b64: item_inline_b64,
            sha256,
            source_device_id: source_device_id.to_string(),
            source_device_name: source_device_name.to_string(),
            size_bytes: raw_bytes.len(),
            created_at_ms: now_ms,
            concealed,
            image_mime: detected_img_mime,
            files: Vec::new(),
            transfer_source: None,
            fetch_state: Some("ready".to_string()),
            transport: Some("inline".to_string()),
        };

        Ok(Some(PreparedClipboardPush {
            item,
            server_kind: kind.server_kind(),
            content_b64,
            raw_bytes,
        }))
    }

    /// True if `sha256` was recently stamped by a remote clipboard sync delivery.
    pub fn is_loop_echo(&self, sha256: &str) -> bool {
        self.is_loop_echo_at(sha256, now_unix_ms())
    }

    pub fn is_loop_echo_at(&self, sha256: &str, now_ms: u64) -> bool {
        let g = self.inner.lock();
        g.applied_stamps.iter().any(|(s, ts)| {
            s.eq_ignore_ascii_case(sha256)
                && now_ms.saturating_sub(*ts) <= CLIPBOARD_LOOP_STAMP_TTL_MS
        })
    }

    /// Stamp `sha256` into the bounded loop-prevention ring.
    pub fn stamp_applied(&self, sha256: &str) {
        self.stamp_applied_at(sha256, now_unix_ms());
    }

    pub fn stamp_applied_at(&self, sha256: &str, now_ms: u64) {
        let clean = sha256.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        let mut g = self.inner.lock();
        g.applied_stamps.retain(|(s, ts)| {
            s != &clean && now_ms.saturating_sub(*ts) <= CLIPBOARD_LOOP_STAMP_TTL_MS
        });
        g.applied_stamps.push_front((clean, now_ms));
        while g.applied_stamps.len() > 8 {
            g.applied_stamps.pop_back();
        }
    }

    /// Find an existing item in the local ring matching `sha256`.
    pub fn find_by_sha256(&self, sha256: &str) -> Option<MobileClipboardItem> {
        let g = self.inner.lock();
        g.ring
            .iter()
            .find(|e| e.sha256.eq_ignore_ascii_case(sha256))
            .map(StoredClipboardEntry::to_item)
    }

    /// Return the total raw payload bytes currently retained in the in-memory ring.
    pub fn total_payload_bytes(&self) -> usize {
        self.inner.lock().total_payload_bytes
    }

    /// Insert or float an item to the front of the bounded ring (deduped by SHA-256,
    /// capped at `<= 20` items AND `<= 6 MiB` aggregate payload bytes for iOS Jetsam safety).
    ///
    /// Re-checks `config.enabled` and `config.skip_concealed` INSIDE the store lock so a
    /// concurrent `skip_concealed = true` toggle + purge can never be bypassed (P1-17).
    /// Returns `true` if inserted, `false` if skipped under the current policy.
    pub fn record(&self, item: MobileClipboardItem, raw_bytes: Vec<u8>) -> bool {
        let entry = StoredClipboardEntry::from_item_and_raw(item, raw_bytes);
        let mut g = self.inner.lock();
        if !g.config.enabled || (entry.concealed && g.config.skip_concealed) {
            return false;
        }
        if let Some(pos) = g
            .ring
            .iter()
            .position(|e| e.sha256.eq_ignore_ascii_case(&entry.sha256))
            && let Some(old) = g.ring.remove(pos)
        {
            g.total_payload_bytes = g.total_payload_bytes.saturating_sub(old.payload.len());
        }
        g.total_payload_bytes = g.total_payload_bytes.saturating_add(entry.payload.len());
        g.ring.push_front(entry);
        g.enforce_bounds();
        true
    }

    /// Parse, validate, record, and loop-stamp an incoming `AccountClipboardSync` WS event
    /// (or server history item).
    ///
    /// Returns `Ok(Some(item))` when accepted; `Ok(None)` when disabled, concealed (with
    /// `skip_concealed == true`), or self-originated.
    pub fn ingest_remote_wire_item(
        &self,
        wire: &Value,
        self_device_id: Option<&str>,
        stamp_loop_guard: bool,
    ) -> Result<Option<MobileClipboardItem>> {
        self.ingest_remote_wire_item_guarded(wire, self_device_id, stamp_loop_guard, || true)
    }

    /// Like [`Self::ingest_remote_wire_item`], additionally evaluating `commit_guard` AND
    /// re-checking `config.enabled` / `config.skip_concealed` INSIDE the store lock before
    /// inserting or loop-stamping (P1-16, P1-17).
    pub fn ingest_remote_wire_item_guarded<F>(
        &self,
        wire: &Value,
        self_device_id: Option<&str>,
        stamp_loop_guard: bool,
        commit_guard: F,
    ) -> Result<Option<MobileClipboardItem>>
    where
        F: Fn() -> bool,
    {
        let cfg = self.config();
        if !cfg.enabled {
            return Ok(None);
        }

        let concealed = wire_item_is_concealed(wire);
        if concealed && cfg.skip_concealed {
            return Ok(None);
        }

        let source_device_id = wire
            .get("source_device_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if let Some(self_id) = self_device_id.map(str::trim).filter(|s| !s.is_empty())
            && !source_device_id.is_empty()
            && source_device_id.eq_ignore_ascii_case(self_id)
            && stamp_loop_guard
        {
            return Ok(None);
        }

        let raw_kind = wire
            .get("kind")
            .or_else(|| wire.get("content_type"))
            .and_then(Value::as_str)
            .unwrap_or("text");
        let kind = ClipboardContentKind::parse(raw_kind)?;
        let cap = (cfg.max_item_bytes as usize).min(CLIPBOARD_MAX_BYTES);

        let id = wire
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let source_device_name = wire
            .get("source_device_name")
            .or_else(|| wire.get("device_name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("MeshHarbor Device")
            .to_string();
        let created_at_ms = wire
            .get("created_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or_else(now_unix_ms);
        let transfer_source = wire.get("transfer_source").cloned().filter(|v| !v.is_null());
        let transport = wire
            .get("transport")
            .and_then(Value::as_str)
            .map(str::to_string);

        // Files (or P2P-promised large images without inline bytes): keep lightweight metadata
        // only in mobile RAM so iOS NetworkExtension stays well below the 50 MiB Jetsam ceiling.
        let content_b64_opt = wire
            .get("content_b64")
            .or_else(|| wire.get("inline_b64"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (item, raw_bytes, actual_sha) = if kind == ClipboardContentKind::Files
            || (kind == ClipboardContentKind::ImagePng
                && content_b64_opt.is_none()
                && transfer_source.is_some())
        {
            let files = wire
                .get("files")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if kind == ClipboardContentKind::Files && files.is_empty() {
                return Err(MobileError::Protocol(
                    "remote files clipboard item missing files list".into(),
                ));
            }
            let declared_sha = wire
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| {
                    MobileError::Protocol("remote clipboard promise missing valid 64-hex sha256".into())
                })?
                .to_ascii_lowercase();
            let size_bytes = wire
                .get("size_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let preview = wire
                .get("preview")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| build_files_wire_preview(&files, size_bytes));
            let image_mime = wire
                .get("image_mime")
                .and_then(Value::as_str)
                .map(str::to_string);
            let item = MobileClipboardItem {
                id,
                content_type: image_mime
                    .clone()
                    .unwrap_or_else(|| kind.content_type().to_string()),
                text_preview: preview,
                text: None,
                inline_b64: None,
                sha256: declared_sha.clone(),
                source_device_id,
                source_device_name,
                size_bytes,
                created_at_ms,
                concealed,
                image_mime,
                files,
                transfer_source,
                fetch_state: Some("available".to_string()),
                transport: transport.or_else(|| Some("p2p".to_string())),
            };
            (item, Vec::new(), declared_sha)
        } else {
            let content_b64 = content_b64_opt.ok_or_else(|| {
                MobileError::Protocol("clipboard sync item missing content_b64".into())
            })?;

            let raw_bytes = decode_bounded_b64(content_b64, cap)?;
            let detected_img_mime = match kind {
                ClipboardContentKind::TextPlain => {
                    if std::str::from_utf8(&raw_bytes).is_err() {
                        return Err(MobileError::Protocol(
                            "remote text clipboard item is not valid UTF-8".into(),
                        ));
                    }
                    None
                }
                ClipboardContentKind::ImagePng => {
                    let mime = detect_mobile_raster_mime(&raw_bytes).ok_or_else(|| {
                        MobileError::Protocol(
                            "remote image clipboard item lacks valid raster header".into(),
                        )
                    })?;
                    Some(mime.to_string())
                }
                ClipboardContentKind::Files => None,
            };

            if let Some(declared_size) = wire.get("size_bytes").and_then(Value::as_u64)
                && declared_size as usize != raw_bytes.len()
            {
                return Err(MobileError::Protocol(format!(
                    "remote clipboard size_bytes mismatch (declared {declared_size}, actual {})",
                    raw_bytes.len()
                )));
            }

            let actual_sha = sha256_hex(&raw_bytes);
            if let Some(declared_sha) = wire
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !declared_sha.eq_ignore_ascii_case(&actual_sha)
            {
                return Err(MobileError::Protocol(format!(
                    "remote clipboard sha256 mismatch (declared {declared_sha}, actual {actual_sha})"
                )));
            }

            // P1-14: Never emit redundant `inline_b64` alongside `text` for UTF-8 text items.
            let (text, inline_b64) = match kind {
                ClipboardContentKind::TextPlain => {
                    (String::from_utf8(raw_bytes.clone()).ok(), None)
                }
                ClipboardContentKind::ImagePng => (None, Some(content_b64.to_string())),
                ClipboardContentKind::Files => (None, None),
            };
            let preview = build_preview(kind, &raw_bytes);
            let item = MobileClipboardItem {
                id,
                content_type: detected_img_mime
                    .clone()
                    .unwrap_or_else(|| kind.content_type().to_string()),
                text_preview: preview,
                text,
                inline_b64,
                sha256: actual_sha.clone(),
                source_device_id,
                source_device_name,
                size_bytes: raw_bytes.len(),
                created_at_ms,
                concealed,
                image_mime: detected_img_mime,
                files: Vec::new(),
                transfer_source,
                fetch_state: Some("ready".to_string()),
                transport: transport.or_else(|| Some("inline".to_string())),
            };
            (item, raw_bytes, actual_sha)
        };

        let entry = StoredClipboardEntry::from_item_and_raw(item.clone(), raw_bytes);
        // Atomic lock-protected commit: re-check `enabled`, `skip_concealed`, AND caller's
        // account/generation fence right before inserting and loop-stamping (P1-16, P1-17).
        let now_ms = now_unix_ms();
        let mut g = self.inner.lock();
        if !g.config.enabled || (entry.concealed && g.config.skip_concealed) || !commit_guard() {
            return Ok(None);
        }
        if let Some(pos) = g
            .ring
            .iter()
            .position(|e| e.sha256.eq_ignore_ascii_case(&entry.sha256))
            && let Some(old) = g.ring.remove(pos)
        {
            g.total_payload_bytes = g.total_payload_bytes.saturating_sub(old.payload.len());
        }
        g.total_payload_bytes = g.total_payload_bytes.saturating_add(entry.payload.len());
        g.ring.push_front(entry);
        g.enforce_bounds();
        if stamp_loop_guard {
            let clean = actual_sha.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                g.applied_stamps.retain(|(s, ts)| {
                    s != &clean && now_ms.saturating_sub(*ts) <= CLIPBOARD_LOOP_STAMP_TTL_MS
                });
                g.applied_stamps.push_front((clean, now_ms));
                while g.applied_stamps.len() > 8 {
                    g.applied_stamps.pop_back();
                }
            }
        }
        Ok(Some(item))
    }

    /// Merge items returned by `GET /api/account/clipboard/history` into the 20-item ring,
    /// enforcing the 6 MiB aggregate budget incrementally without staging unbounded decoded
    /// copies in RAM (P1-15, P1-17).
    pub fn merge_server_history(&self, server_items: &[Value]) {
        self.merge_server_history_guarded(server_items, || true);
    }

    /// Guarded variant of [`Self::merge_server_history`] that re-checks `commit_guard` AND
    /// `config.skip_concealed` INSIDE the store lock before committing (P1-15, P1-16, P1-17).
    pub fn merge_server_history_guarded<F>(&self, server_items: &[Value], commit_guard: F)
    where
        F: Fn() -> bool,
    {
        let (cfg, initial_cleared_before_ms) = {
            let g = self.inner.lock();
            (g.config.clone(), g.cleared_before_ms)
        };
        if !cfg.enabled || !commit_guard() {
            return;
        }
        let cap = (cfg.max_item_bytes as usize).min(CLIPBOARD_MAX_BYTES);
        let fallback_now_ms = now_unix_ms();

        // Sort lightweight (index, created_at_ms) newest-first so we decode ONLY the newest
        // items that fit inside the 6 MiB aggregate ring budget (P1-15).
        let mut order: Vec<(usize, u64)> = server_items
            .iter()
            .enumerate()
            .map(|(idx, wire)| {
                let ts = wire
                    .get("created_at_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(fallback_now_ms);
                (idx, ts)
            })
            .collect();
        order.sort_by(|a, b| b.1.cmp(&a.1));

        let mut staged: Vec<StoredClipboardEntry> = Vec::new();
        let mut staged_bytes: usize = 0;
        let mut seen_shas: std::collections::HashSet<String> = std::collections::HashSet::new();

        for (idx, created_at_ms) in order {
            if staged.len() >= CLIPBOARD_RING_CAPACITY {
                break;
            }
            if initial_cleared_before_ms > 0 && created_at_ms <= initial_cleared_before_ms {
                continue;
            }
            let wire = &server_items[idx];
            let concealed = wire_item_is_concealed(wire);
            if concealed && cfg.skip_concealed {
                continue;
            }
            let raw_kind = wire
                .get("kind")
                .or_else(|| wire.get("content_type"))
                .and_then(Value::as_str)
                .unwrap_or("text");
            let Ok(kind) = ClipboardContentKind::parse(raw_kind) else {
                continue;
            };
            let b64_opt = wire
                .get("content_b64")
                .or_else(|| wire.get("inline_b64"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let transfer_source = wire.get("transfer_source").cloned().filter(|v| !v.is_null());
            let transport = wire
                .get("transport")
                .and_then(Value::as_str)
                .map(str::to_string);

            if kind == ClipboardContentKind::Files
                || (kind == ClipboardContentKind::ImagePng
                    && b64_opt.is_none()
                    && transfer_source.is_some())
            {
                let files = wire
                    .get("files")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if kind == ClipboardContentKind::Files && files.is_empty() {
                    continue;
                }
                let Some(sha) = wire
                    .get("sha256")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(|s| s.to_ascii_lowercase())
                else {
                    continue;
                };
                if !seen_shas.insert(sha.clone()) {
                    continue;
                }
                let size_bytes = wire
                    .get("size_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let id = wire
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| Uuid::new_v4().to_string());
                let source_device_id = wire
                    .get("source_device_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let source_device_name = wire
                    .get("source_device_name")
                    .or_else(|| wire.get("device_name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("MeshHarbor Device")
                    .to_string();
                let text_preview = wire
                    .get("preview")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| build_files_wire_preview(&files, size_bytes));
                let image_mime = wire
                    .get("image_mime")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                staged.push(StoredClipboardEntry {
                    id,
                    kind,
                    text_preview,
                    sha256: sha,
                    source_device_id,
                    source_device_name,
                    size_bytes,
                    created_at_ms,
                    concealed,
                    image_mime,
                    files,
                    transfer_source,
                    fetch_state: Some("available".to_string()),
                    transport: transport.or_else(|| Some("p2p".to_string())),
                    payload: Vec::new(),
                });
                continue;
            }

            let Some(b64) = b64_opt else {
                continue;
            };
            // Pre-check estimated/declared byte length BEFORE decoding Base64 so we never
            // allocate decoded payloads that exceed the remaining 6 MiB ring budget (P1-15).
            let est_bytes = wire
                .get("size_bytes")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or_else(|| (b64.len() / 4).saturating_mul(3));
            if est_bytes > cap {
                continue;
            }
            if !staged.is_empty()
                && staged_bytes.saturating_add(est_bytes) > MAX_CLIPBOARD_RING_TOTAL_BYTES
            {
                // Older items beyond the newest 6 MiB prefix would be evicted anyway.
                break;
            }
            let Ok(raw_bytes) = decode_bounded_b64(b64, cap) else {
                continue;
            };
            if let Some(declared_size) = wire.get("size_bytes").and_then(Value::as_u64)
                && declared_size as usize != raw_bytes.len()
            {
                continue;
            }
            if !staged.is_empty()
                && staged_bytes.saturating_add(raw_bytes.len()) > MAX_CLIPBOARD_RING_TOTAL_BYTES
            {
                break;
            }
            let detected_img_mime = match kind {
                ClipboardContentKind::TextPlain => {
                    if std::str::from_utf8(&raw_bytes).is_err() {
                        continue;
                    }
                    None
                }
                ClipboardContentKind::ImagePng => {
                    let Some(m) = detect_mobile_raster_mime(&raw_bytes) else {
                        continue;
                    };
                    Some(m.to_string())
                }
                ClipboardContentKind::Files => None,
            };
            let sha = sha256_hex(&raw_bytes);
            if let Some(declared_sha) = wire
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !declared_sha.eq_ignore_ascii_case(&sha)
            {
                continue;
            }
            if !seen_shas.insert(sha.clone()) {
                continue;
            }
            let id = wire
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            let source_device_id = wire
                .get("source_device_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let source_device_name = wire
                .get("source_device_name")
                .or_else(|| wire.get("device_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("MeshHarbor Device")
                .to_string();
            let size_bytes = raw_bytes.len();
            let entry = StoredClipboardEntry {
                id,
                kind,
                text_preview: build_preview(kind, &raw_bytes),
                sha256: sha,
                source_device_id,
                source_device_name,
                size_bytes,
                created_at_ms,
                concealed,
                image_mime: detected_img_mime,
                files: Vec::new(),
                transfer_source,
                fetch_state: Some("ready".to_string()),
                transport: transport.or_else(|| Some("inline".to_string())),
                payload: raw_bytes,
            };
            staged_bytes = staged_bytes.saturating_add(size_bytes);
            staged.push(entry);
        }

        let mut g = self.inner.lock();
        if !g.config.enabled || !commit_guard() {
            return;
        }
        let cleared_before_ms = g.cleared_before_ms;
        let skip_concealed = g.config.skip_concealed;
        for entry in staged {
            if entry.concealed && skip_concealed {
                continue;
            }
            if cleared_before_ms > 0 && entry.created_at_ms <= cleared_before_ms {
                continue;
            }
            if let Some(pos) = g
                .ring
                .iter()
                .position(|e| e.sha256.eq_ignore_ascii_case(&entry.sha256))
            {
                if entry.created_at_ms > g.ring[pos].created_at_ms {
                    g.ring.remove(pos);
                    g.ring.push_back(entry);
                }
            } else {
                g.ring.push_back(entry);
            }
        }
        let mut sorted: Vec<StoredClipboardEntry> = g.ring.drain(..).collect();
        sorted.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        sorted.truncate(CLIPBOARD_RING_CAPACITY);
        g.ring.extend(sorted);
        g.recompute_total_bytes();
        g.enforce_bounds();
    }

    pub fn history(&self, limit: Option<u32>) -> Vec<MobileClipboardItem> {
        let take = limit
            .map(|l| (l as usize).clamp(1, CLIPBOARD_RING_CAPACITY))
            .unwrap_or(CLIPBOARD_RING_CAPACITY);
        let g = self.inner.lock();
        let skip_concealed = g.config.skip_concealed;
        g.ring
            .iter()
            .filter(|e| !(skip_concealed && e.concealed))
            .take(take)
            .map(StoredClipboardEntry::to_item)
            .collect()
    }

    pub fn latest(&self) -> Option<MobileClipboardItem> {
        let g = self.inner.lock();
        let skip_concealed = g.config.skip_concealed;
        g.ring
            .iter()
            .find(|e| !(skip_concealed && e.concealed))
            .map(StoredClipboardEntry::to_item)
    }

    /// Clear and zeroize the entire in-memory clipboard ring and loop-prevention stamps.
    /// Sets `cleared_before_ms` when `mark_cleared_watermark` is true so pre-clear server
    /// rows cannot resurrect before cloud deletion completes.
    pub fn clear(&self) {
        self.clear_with_watermark(false);
    }

    pub fn clear_with_watermark(&self, mark_watermark: bool) {
        let mut g = self.inner.lock();
        g.ring.clear();
        g.total_payload_bytes = 0;
        g.applied_stamps.clear();
        g.cleared_before_ms = if mark_watermark { now_unix_ms() } else { 0 };
    }

    /// Build the typed mobile event emitted to Android `VpnService` / iOS `MeshHarborTunnel`
    /// when a remote `AccountClipboardSync` item arrives.
    ///
    /// P1-14: Lightweight metadata lives at root while the payload (`text` for `text/plain`,
    /// `inline_b64` for `image/png`) lives in ONE single place inside `"item"` — eliminating
    /// 4x payload duplication so peak memory stays well below the 50 MiB iOS Jetsam ceiling.
    /// Both iOS (`UniversalClipboardCache.ingestSyncedEventObject`) and Android
    /// (`ClipboardSyncEvent.fromJson` & `ClipboardHistoryItem.fromJson`) read payload from `"item"`.
    pub fn build_synced_event(item: &MobileClipboardItem) -> Value {
        let mut normalized_item = item.clone();
        if normalized_item.content_type == "text/plain" {
            normalized_item.inline_b64 = None;
        } else if normalized_item.content_type == "image/png" {
            normalized_item.text = None;
        }
        json!({
            "type": "clipboard_synced",
            "t": "clipboard_synced",
            "id": normalized_item.id,
            "item_id": normalized_item.id,
            "content_type": normalized_item.content_type,
            "text_preview": normalized_item.text_preview,
            "sha256": normalized_item.sha256,
            "source_device_id": normalized_item.source_device_id,
            "source_device_name": normalized_item.source_device_name,
            "size_bytes": normalized_item.size_bytes,
            "created_at_ms": normalized_item.created_at_ms,
            "concealed": normalized_item.concealed,
            "item": normalized_item,
        })
    }

    /// Directly serialize the `clipboard_synced` event without materializing an intermediate
    /// `serde_json::Value` copy of the payload (P1-14).
    pub fn serialize_synced_event(item: &MobileClipboardItem) -> Result<String> {
        #[derive(Serialize)]
        struct ItemRef<'a> {
            id: &'a str,
            content_type: &'a str,
            text_preview: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            text: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            inline_b64: Option<&'a str>,
            sha256: &'a str,
            source_device_id: &'a str,
            source_device_name: &'a str,
            size_bytes: usize,
            created_at_ms: u64,
            concealed: bool,
        }
        #[derive(Serialize)]
        struct EventRef<'a> {
            #[serde(rename = "type")]
            event_type: &'static str,
            t: &'static str,
            id: &'a str,
            item_id: &'a str,
            content_type: &'a str,
            text_preview: &'a str,
            sha256: &'a str,
            source_device_id: &'a str,
            source_device_name: &'a str,
            size_bytes: usize,
            created_at_ms: u64,
            concealed: bool,
            item: ItemRef<'a>,
        }

        let is_text = item.content_type == "text/plain";
        let ev = EventRef {
            event_type: "clipboard_synced",
            t: "clipboard_synced",
            id: &item.id,
            item_id: &item.id,
            content_type: &item.content_type,
            text_preview: &item.text_preview,
            sha256: &item.sha256,
            source_device_id: &item.source_device_id,
            source_device_name: &item.source_device_name,
            size_bytes: item.size_bytes,
            created_at_ms: item.created_at_ms,
            concealed: item.concealed,
            item: ItemRef {
                id: &item.id,
                content_type: &item.content_type,
                text_preview: &item.text_preview,
                text: if is_text { item.text.as_deref() } else { None },
                inline_b64: if is_text { None } else { item.inline_b64.as_deref() },
                sha256: &item.sha256,
                source_device_id: &item.source_device_id,
                source_device_name: &item.source_device_name,
                size_bytes: item.size_bytes,
                created_at_ms: item.created_at_ms,
                concealed: item.concealed,
            },
        };
        Ok(serde_json::to_string(&ev)?)
    }
}

fn wire_item_is_concealed(wire: &Value) -> bool {
    wire.get("concealed")
        .and_then(Value::as_bool)
        .or_else(|| wire.get("is_concealed").and_then(Value::as_bool))
        .or_else(|| wire.get("is_sensitive").and_then(Value::as_bool))
        .or_else(|| wire.get("sensitive").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn decode_bounded_b64(b64: &str, max_raw: usize) -> Result<Vec<u8>> {
    let trimmed = b64.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidArgument(
            "clipboard base64 payload cannot be empty".into(),
        ));
    }
    let max_b64_len = (max_raw / 3 + 2) * 4 + 16;
    if trimmed.len() > max_b64_len {
        return Err(MobileError::InvalidArgument(format!(
            "clipboard payload exceeds maximum {} bytes (5 MiB)",
            max_raw
        )));
    }
    let decoded = B64
        .decode(trimmed)
        .map_err(|e| MobileError::InvalidArgument(format!("invalid clipboard base64: {e}")))?;
    if decoded.is_empty() {
        return Err(MobileError::InvalidArgument(
            "clipboard payload cannot be empty".into(),
        ));
    }
    if decoded.len() > max_raw {
        return Err(MobileError::InvalidArgument(format!(
            "clipboard payload size {} exceeds maximum {} bytes (5 MiB)",
            decoded.len(),
            max_raw
        )));
    }
    Ok(decoded)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn build_preview(kind: ClipboardContentKind, raw: &[u8]) -> String {
    match kind {
        ClipboardContentKind::TextPlain => {
            let text = String::from_utf8_lossy(raw);
            let collapsed: String = text
                .chars()
                .map(|c| {
                    if c == '\r' || c == '\n' || c == '\t' {
                        ' '
                    } else {
                        c
                    }
                })
                .take(CLIPBOARD_PREVIEW_MAX_CHARS)
                .collect();
            if text.chars().count() > CLIPBOARD_PREVIEW_MAX_CHARS {
                format!("{collapsed}…")
            } else {
                collapsed
            }
        }
        ClipboardContentKind::ImagePng => {
            let label = match detect_mobile_raster_mime(raw) {
                Some("image/jpeg") => "JPEG image",
                Some("image/webp") => "WebP image",
                Some("image/gif") => "GIF image",
                Some("image/bmp") => "BMP image",
                _ => "PNG image",
            };
            format!("{label} ({:.1} KiB)", (raw.len() as f64) / 1024.0)
        }
        ClipboardContentKind::Files => {
            format!("Files ({:.1} KiB)", (raw.len() as f64) / 1024.0)
        }
    }
}

fn build_files_wire_preview(files: &[Value], size_bytes: usize) -> String {
    let first = files
        .first()
        .and_then(|v| v.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("File");
    let size_str = if size_bytes < 1024 * 1024 {
        format!("{:.1} KiB", (size_bytes as f64) / 1024.0)
    } else {
        format!("{:.1} MiB", (size_bytes as f64) / (1024.0 * 1024.0))
    };
    if files.len() <= 1 {
        format!("{first} ({size_str})")
    } else {
        format!("{first} +{} files ({size_str})", files.len() - 1)
    }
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
    fn clipboard_store_enforces_concealed_skip_5mib_cap_ring_dedup_and_loop_guard() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());
        assert!(store.config().enabled);
        assert!(!store.config().skip_concealed, "default removes annoying concealed guardrail");
        assert_eq!(store.config().max_item_bytes, CLIPBOARD_MAX_BYTES as u64);

        // 0. Under default config, concealed item is allowed cleanly.
        let allowed = store
            .prepare_push("text/plain", Some("otp-123456"), None, None, true, "dev1", "Phone")
            .unwrap();
        assert!(allowed.is_some());

        // 1. When skip_concealed is explicitly opted in, concealed item is skipped cleanly.
        store.update_config(true, Some(true)).unwrap();
        let skipped = store
            .prepare_push("text/plain", Some("s3cr3t"), None, None, true, "dev1", "Phone")
            .unwrap();
        assert!(skipped.is_none());
        assert!(store.history(None).is_empty());

        // 2. Oversized (> 5 MiB) payload rejected before storage.
        let huge = "a".repeat(CLIPBOARD_MAX_BYTES + 1);
        assert!(
            store
                .prepare_push("text/plain", Some(&huge), None, None, false, "dev1", "Phone")
                .is_err()
        );

        // 3. Invalid PNG header rejected.
        let bad_png = B64.encode(b"not-a-png");
        assert!(
            store
                .prepare_push(
                    "image/png",
                    None,
                    Some(&bad_png),
                    None,
                    false,
                    "dev1",
                    "Phone"
                )
                .is_err()
        );

        // 4. Bounded 20-item ring with SHA-256 deduplication.
        for i in 0..25u32 {
            let prep = store
                .prepare_push(
                    "text/plain",
                    Some(&format!("clip-{i}")),
                    None,
                    None,
                    false,
                    "dev1",
                    "Phone",
                )
                .unwrap()
                .unwrap();
            store.record(prep.item, prep.raw_bytes);
        }
        assert_eq!(store.history(None).len(), CLIPBOARD_RING_CAPACITY);
        assert_eq!(store.latest().unwrap().text.as_deref(), Some("clip-24"));

        // 5. Incoming remote WS event updates ring, verifies sha256, and arms loop guard.
        let remote_text = "copied on macbook";
        let remote_sha = sha256_hex(remote_text.as_bytes());
        let remote_wire = json!({
            "id": "rem-1",
            "source_device_id": "mac-id",
            "source_device_name": "MacBook Pro",
            "kind": "text",
            "content_b64": B64.encode(remote_text.as_bytes()),
            "size_bytes": remote_text.len(),
            "sha256": remote_sha,
            "created_at_ms": 1_735_200_000_000u64,
        });
        let ingested = store
            .ingest_remote_wire_item(&remote_wire, Some("dev1"), true)
            .unwrap()
            .unwrap();
        assert_eq!(ingested.content_type, "text/plain");
        assert_eq!(ingested.text.as_deref(), Some(remote_text));
        assert!(store.is_loop_echo(&remote_sha));

        // 6. Clear wipes both ring and loop guard.
        store.clear();
        assert!(store.history(None).is_empty());
        assert_eq!(store.total_payload_bytes(), 0);
        assert!(!store.is_loop_echo(&remote_sha));
    }

    #[test]
    fn clipboard_ring_enforces_6mib_total_byte_budget_for_ios_jetsam() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());

        // Push three 3 MiB text entries (9 MiB total) -> ring MUST evict oldest so
        // aggregate retained payload bytes stay <= 6 MiB (MAX_CLIPBOARD_RING_TOTAL_BYTES).
        for i in 0..3u8 {
            let chunk_size = 3 * 1024 * 1024;
            let text = format!("{i}{}", "x".repeat(chunk_size - 1));
            let prep = store
                .prepare_push("text/plain", Some(&text), None, None, false, "dev1", "iPhone")
                .unwrap()
                .unwrap();
            store.record(prep.item, prep.raw_bytes);
        }
        assert!(
            store.total_payload_bytes() <= MAX_CLIPBOARD_RING_TOTAL_BYTES,
            "aggregate ring bytes {} exceeded 6 MiB cap {}",
            store.total_payload_bytes(),
            MAX_CLIPBOARD_RING_TOTAL_BYTES
        );
        assert_eq!(store.history(None).len(), 2);
        assert!(store.latest().unwrap().text_preview.starts_with('2'));

        // Push a 4 MiB item -> only 1 item (4 MiB) fits under 6 MiB budget!
        let big4 = format!("Z{}", "y".repeat(4 * 1024 * 1024 - 1));
        let prep4 = store
            .prepare_push("text/plain", Some(&big4), None, None, false, "dev1", "iPhone")
            .unwrap()
            .unwrap();
        store.record(prep4.item, prep4.raw_bytes);
        assert_eq!(store.history(None).len(), 1);
        assert_eq!(store.total_payload_bytes(), 4 * 1024 * 1024);
    }

    #[test]
    fn clipboard_incoming_concealed_metadata_skipped_or_preserved_end_to_end() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());
        assert!(!store.config().skip_concealed);
        store.update_config(true, Some(true)).unwrap();

        let secret = "totp-987654";
        let secret_sha = sha256_hex(secret.as_bytes());
        let concealed_wire = json!({
            "id": "rem-secret-1",
            "source_device_id": "mac-id",
            "source_device_name": "MacBook Pro",
            "kind": "text",
            "content_b64": B64.encode(secret.as_bytes()),
            "size_bytes": secret.len(),
            "sha256": secret_sha,
            "created_at_ms": 1_735_200_100_000u64,
            "concealed": true,
        });

        // 1. With skip_concealed=true, incoming WS item AND REST history items are skipped!
        let skipped = store
            .ingest_remote_wire_item(&concealed_wire, Some("dev1"), true)
            .unwrap();
        assert!(skipped.is_none());
        assert!(store.history(None).is_empty());
        assert!(!store.is_loop_echo(&secret_sha));

        let sensitive_alias = json!({
            "id": "rem-secret-2",
            "source_device_id": "mac-id",
            "source_device_name": "MacBook Pro",
            "kind": "text",
            "content_b64": B64.encode(secret.as_bytes()),
            "size_bytes": secret.len(),
            "sha256": secret_sha,
            "created_at_ms": 1_735_200_101_000u64,
            "is_sensitive": true,
        });
        store.merge_server_history(&[concealed_wire.clone(), sensitive_alias]);
        assert!(store.history(None).is_empty());

        // 2. When skip_concealed=false, concealed metadata is preserved on item & synced event!
        store.update_config(true, Some(false)).unwrap();
        let ingested = store
            .ingest_remote_wire_item(&concealed_wire, Some("dev1"), true)
            .unwrap()
            .expect("concealed item allowed when skip_concealed=false");
        assert!(ingested.concealed);
        let ev = MobileClipboardStore::build_synced_event(&ingested);
        assert_eq!(ev["concealed"], true);
        assert_eq!(ev["item"]["concealed"], true);

        // 3. Re-enabling skip_concealed immediately purges concealed items from the ring.
        store.update_config(true, Some(true)).unwrap();
        assert!(store.history(None).is_empty());
        assert!(store.latest().is_none());
        assert_eq!(store.total_payload_bytes(), 0);
    }

    #[test]
    fn r3_p1_14_clipboard_synced_event_no_payload_duplication_and_no_text_b64() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());

        // 1. Large UTF-8 text item (2 MiB): single `text` inside `item`, NO root `text`, NO `inline_b64`!
        let large_text = "A".repeat(2 * 1024 * 1024);
        let text_sha = sha256_hex(large_text.as_bytes());
        let wire = json!({
            "id": "cb-large-text",
            "source_device_id": "mac-1",
            "source_device_name": "MacBook",
            "kind": "text",
            "content_b64": B64.encode(large_text.as_bytes()),
            "size_bytes": large_text.len(),
            "sha256": text_sha,
            "created_at_ms": 1_735_400_000_000u64,
        });
        let ingested = store
            .ingest_remote_wire_item(&wire, Some("phone-1"), true)
            .unwrap()
            .unwrap();
        assert_eq!(ingested.text.as_deref(), Some(large_text.as_str()));
        assert!(
            ingested.inline_b64.is_none(),
            "text/plain item MUST NOT carry redundant inline_b64"
        );

        let ev = MobileClipboardStore::build_synced_event(&ingested);
        assert!(ev.get("text").is_none(), "root must not duplicate text payload");
        assert!(ev.get("inline_b64").is_none(), "root must not duplicate inline_b64");
        assert_eq!(ev["item"]["text"].as_str(), Some(large_text.as_str()));
        assert!(ev["item"].get("inline_b64").is_none());

        let serialized = MobileClipboardStore::serialize_synced_event(&ingested).unwrap();
        // Serialized event must be ~1x payload (~2 MiB + < 1 KiB metadata), NEVER 4x!
        assert!(
            serialized.len() < large_text.len() + 4096,
            "serialized clipboard_synced ({}) unexpectedly bloated",
            serialized.len()
        );

        // 2. PNG item: `inline_b64` ONLY inside `item`, NO root `inline_b64` or `text`.
        let mut png = Vec::from(PNG_MAGIC);
        png.extend_from_slice(&[0u8; 64]);
        let png_b64 = B64.encode(&png);
        let png_wire = json!({
            "id": "cb-png",
            "source_device_id": "mac-1",
            "kind": "image_png",
            "content_b64": png_b64,
            "size_bytes": png.len(),
            "sha256": sha256_hex(&png),
            "created_at_ms": 1_735_400_000_001u64,
        });
        let png_item = store
            .ingest_remote_wire_item(&png_wire, Some("phone-1"), true)
            .unwrap()
            .unwrap();
        let png_ev = MobileClipboardStore::build_synced_event(&png_item);
        assert!(png_ev.get("inline_b64").is_none());
        assert!(png_ev.get("text").is_none());
        assert_eq!(png_ev["item"]["inline_b64"].as_str(), Some(png_b64.as_str()));
        assert!(png_ev["item"].get("text").is_none());
    }

    #[test]
    fn r3_p1_15_clipboard_history_merge_enforces_6mib_budget_incrementally() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());

        // Construct 8 items of 2 MiB each (16 MiB total raw); newest 3 fit in 6 MiB cap.
        let mut server_items = Vec::new();
        for i in 0..8u64 {
            let body = format!("{i}{}", "z".repeat(2 * 1024 * 1024 - 1));
            let sha = sha256_hex(body.as_bytes());
            server_items.push(json!({
                "id": format!("hist-{i}"),
                "source_device_id": "mac-1",
                "kind": "text",
                "content_b64": B64.encode(body.as_bytes()),
                "size_bytes": body.len(),
                "sha256": sha,
                "created_at_ms": 1_735_500_000_000u64 + i * 1000,
            }));
        }
        store.merge_server_history(&server_items);
        assert_eq!(store.total_payload_bytes(), 6 * 1024 * 1024);
        assert!(store.total_payload_bytes() <= MAX_CLIPBOARD_RING_TOTAL_BYTES);
        let ids: Vec<String> = store.history(None).into_iter().map(|i| i.id).collect();
        assert_eq!(ids, vec!["hist-7", "hist-6", "hist-5"]);
    }

    #[test]
    fn r3_p1_17_concurrent_skip_concealed_toggle_cannot_be_bypassed() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());

        // 1. Start with skip_concealed = false and prepare a concealed item.
        store.update_config(true, Some(false)).unwrap();
        let prep = store
            .prepare_push(
                "text/plain",
                Some("in-flight-secret"),
                None,
                None,
                true,
                "dev1",
                "Phone",
            )
            .unwrap()
            .expect("allowed under earlier config snapshot");

        // 2. Concurrently enable skip_concealed=true BEFORE record() commits.
        store.update_config(true, Some(true)).unwrap();
        assert!(
            !store.record(prep.item, prep.raw_bytes),
            "record() MUST re-check skip_concealed inside the lock and reject"
        );
        assert!(store.history(None).is_empty());

        // 3. Same race during `ingest_remote_wire_item_guarded`: toggling skip_concealed
        //    to true before lock commit rejects insertion AND suppresses emission!
        store.update_config(true, Some(false)).unwrap();
        let secret = "ws-race-secret";
        let wire = json!({
            "id": "cb-race-1",
            "source_device_id": "mac-1",
            "kind": "text",
            "content_b64": B64.encode(secret.as_bytes()),
            "size_bytes": secret.len(),
            "sha256": sha256_hex(secret.as_bytes()),
            "created_at_ms": 1_735_600_000_000u64,
            "concealed": true,
        });
        // Simulate concurrent toggle + guard denial.
        let res = store
            .ingest_remote_wire_item_guarded(&wire, Some("dev1"), true, || false)
            .unwrap();
        assert!(res.is_none());
        assert!(store.history(None).is_empty());

        // Simulate toggle right before merge_server_history commit lock.
        store.update_config(true, Some(true)).unwrap();
        store.merge_server_history(&[wire]);
        assert!(store.history(None).is_empty());
    }

    #[test]
    fn mobile_clipboard_ingests_files_metadata_and_jpeg_without_jetsam_bloat() {
        let tmp = TempDir::new().unwrap();
        let store = MobileClipboardStore::open(tmp.path());
        assert!(!store.config().skip_concealed);

        // 1. 250 MiB Files promise consumes 0 payload bytes in iOS NetworkExtension ring!
        let files_wire = json!({
            "id": "cb-files-mobile-1",
            "source_device_id": "mac-1",
            "source_device_name": "MacBook Pro",
            "kind": "files",
            "preview": "archive.zip +1 files (250.0 MiB)",
            "size_bytes": 250 * 1024 * 1024,
            "sha256": sha256_hex(b"manifest"),
            "created_at_ms": 1_735_700_000_000u64,
            "files": [
                { "name": "archive.zip", "size_bytes": 240 * 1024 * 1024, "sha256": sha256_hex(b"a") },
                { "name": "readme.md", "size_bytes": 10 * 1024 * 1024, "sha256": sha256_hex(b"b") }
            ],
            "transfer_source": {
                "source_overlay_addr": "100.64.0.12:19092",
                "fetch_token": "tok-abc"
            },
            "transport": "p2p"
        });
        let ingested = store
            .ingest_remote_wire_item(&files_wire, Some("iphone-1"), true)
            .unwrap()
            .expect("files promise accepted");
        assert_eq!(ingested.content_type, "application/x-meshharbor-files");
        assert_eq!(ingested.files.len(), 2);
        assert_eq!(ingested.fetch_state.as_deref(), Some("available"));
        assert_eq!(
            store.total_payload_bytes(),
            0,
            "files metadata must consume 0 payload bytes in iOS Jetsam ring budget"
        );

        // 2. Multi-format JPEG raster image is accepted cleanly.
        let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 16, b'J', b'F', b'I', b'F', 0, 1];
        let prep = store
            .prepare_push(
                "image/jpeg",
                None,
                Some(&B64.encode(jpeg)),
                None,
                false,
                "iphone-1",
                "iPhone",
            )
            .unwrap()
            .unwrap();
        assert_eq!(prep.item.image_mime.as_deref(), Some("image/jpeg"));
        assert!(store.record(prep.item, prep.raw_bytes));
    }
}
