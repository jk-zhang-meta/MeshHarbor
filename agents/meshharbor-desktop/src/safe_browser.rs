// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.6.0 — Desktop-Only Safe Isolated Browser Profile Store & Supervisor.
//!
//! Supported on **Windows and macOS Desktop ONLY** (fails closed on Linux/headless/web).
//!
//! Security & Architecture Invariants:
//! - **Zero bundled browser payload**: detects natively installed, OS-signed Chromium-family
//!   browsers (`Google Chrome`, `Brave`, `Microsoft Edge`, or validated user custom binary)
//!   and NEVER strips `com.apple.quarantine` on macOS.
//! - **Isolated per-profile storage**: `<data_local_dir>/safe-browser/safe-browser-profiles.json`
//!   (`0600` atomic write) + `<data_local_dir>/safe-browser/profiles/<uuid>/user-data/` (`0700`),
//!   enforcing canonical path containment & symlink rejection on create, launch, and delete.
//! - **Hardened leak-prevention launch**: merges `Preferences` (`webrtc.ip_handling_policy`,
//!   `dns_over_https.mode = "off"`, `geolocation = 2`, `sync.requested = false`) and launches
//!   strictly pointed at the daemon's pinned fixed-Exit loopback proxy with remote DNS,
//!   `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `TZ`, and
//!   ZERO credentials/secrets in argv or env.
//! - **Clean process-tree supervision**: Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//!   and macOS isolated process groups (`process_group(0)` + `SIGTERM` -> `SIGKILL` to `-pgid`),
//!   30 s lease renewal, automatic daemon session teardown on browser exit, and full teardown
//!   on Desktop quit & sign-out (`stop_all_safe_browsers`).

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;

const UNSUPPORTED_PLATFORM_ERR: &str =
    "Safe Browser is supported on Windows and macOS Desktop only";
const PROFILES_FILE_NAME: &str = "safe-browser-profiles.json";
const PROFILES_SUBDIR: &str = "profiles";
const USER_DATA_SUBDIR: &str = "user-data";
const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(30);
const MAX_PROFILES: usize = 64;

const ALLOWED_COLOR_TAGS: &[&str] = &[
    "slate", "blue", "teal", "indigo", "amber", "rose", "violet",
];

/// Returns `true` strictly on Windows and macOS Desktop builds.
pub const fn is_supported_platform() -> bool {
    cfg!(any(target_os = "windows", target_os = "macos"))
}

fn require_supported_platform() -> Result<(), String> {
    if is_supported_platform() {
        Ok(())
    } else {
        Err(UNSUPPORTED_PLATFORM_ERR.to_string())
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserEngine {
    #[default]
    Auto,
    Chrome,
    Brave,
    Edge,
    Chromium,
    Custom,
}

impl BrowserEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Chrome => "chrome",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Chromium => "chromium",
            Self::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedBrowser {
    pub engine: String,
    pub label: String,
    pub path: String,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeBrowserCapabilities {
    pub supported: bool,
    pub os: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub browsers: Vec<DetectedBrowser>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_browser: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SafeBrowserProfile {
    pub id: String,
    pub name: String,
    pub exit_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_node_id: Option<String>,
    #[serde(default)]
    pub browser_engine: BrowserEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_browser_path: Option<String>,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub locale: String,
    #[serde(default)]
    pub startup_url: String,
    #[serde(default)]
    pub color_tag: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveSafeBrowserProfileRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub exit_node_id: String,
    #[serde(default)]
    pub entry_node_id: Option<String>,
    #[serde(default)]
    pub browser_engine: BrowserEngine,
    #[serde(default)]
    pub custom_browser_path: Option<String>,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub locale: String,
    #[serde(default)]
    pub startup_url: String,
    #[serde(default)]
    pub color_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredProfilesDoc {
    schema_version: u32,
    profiles: Vec<SafeBrowserProfile>,
}

impl Default for StoredProfilesDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeBrowserRuntimeStatus {
    pub profile_id: String,
    /// `"running"` | `"stopped"` | `"blocked"`
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
    pub underlay_bound: bool,
    pub active_streams: u64,
    pub total_requests: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_exit_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_exit_city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl SafeBrowserRuntimeStatus {
    fn stopped(profile_id: String, last_error: Option<String>) -> Self {
        Self {
            profile_id,
            state: if last_error.is_some() {
                "blocked".to_string()
            } else {
                "stopped".to_string()
            },
            session_id: None,
            proxy_addr: None,
            exit_node_id: None,
            exit_name: None,
            exit_region: None,
            transport_protocol: None,
            browser_engine: None,
            pid: None,
            started_at_ms: None,
            lease_expires_at_ms: None,
            underlay_bound: false,
            active_streams: 0,
            total_requests: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            verified_exit_ip: None,
            verified_exit_country: None,
            verified_exit_city: None,
            last_error,
        }
    }
}

/// Pure, unit-testable browser launch specification (no credentials in argv/env).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserLaunchSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(String, String)>,
}

// ───────────────────────── UUID & Validation Helpers ─────────────────────────

/// Generate a lowercase RFC 4122 UUID v4 using OS-seeded entropy (zero extra crate deps).
pub fn generate_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    fill_random_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn fill_random_bytes(out: &mut [u8; 16]) {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(out).is_ok()
        {
            return;
        }
    }
    // Rust stdlib `RandomState::new()` seeds each instance directly from the OS CSPRNG
    // (`BCryptGenRandom` on Windows, `getrandom` on Linux, `CCRandomGenerateBytes` on macOS).
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(now_unix_ms());
    let a = h1.finish().to_ne_bytes();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u32(std::process::id());
    let b = h2.finish().to_ne_bytes();
    out[..8].copy_from_slice(&a);
    out[8..].copy_from_slice(&b);
}

/// Strict canonical lowercase UUID validator (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
/// Blocks path traversal (`..`, `/`, `\`, NUL) at the type boundary.
pub fn validate_profile_uuid(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    let b = s.as_bytes();
    if b.len() != 36 {
        return Err("Invalid profile id (expected UUID)".to_string());
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return Err("Invalid profile id (expected UUID)".to_string());
            }
        } else if !matches!(ch, b'0'..=b'9' | b'a'..=b'f') {
            return Err("Invalid profile id (expected UUID)".to_string());
        }
    }
    Ok(s)
}

fn validate_profile_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 {
        return Err("Profile name must be 1–80 characters".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Profile name contains invalid control characters".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_node_id(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("Invalid {label}"));
    }
    Ok(trimmed.to_string())
}

fn validate_timezone(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
    {
        return Err(format!("Invalid IANA timezone '{trimmed}'"));
    }
    Ok(trimmed.to_string())
}

fn validate_locale(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("en-US".to_string());
    }
    if trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("Invalid locale '{trimmed}'"));
    }
    Ok(trimmed.replace('_', "-"))
}

/// Strictly allow either an empty startup URL or an `https://` URL without credentials/control chars.
pub fn validate_startup_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Startup URL contains invalid characters".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "Startup URL must be a valid https:// URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err("Startup URL must use https://".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("Startup URL must include a hostname".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Startup URL must not embed credentials".to_string());
    }
    Ok(parsed.to_string())
}

fn normalize_color_tag(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if ALLOWED_COLOR_TAGS.contains(&lower.as_str()) {
        lower
    } else {
        "slate".to_string()
    }
}

// ───────────────────────── Native Signed Browser Detection ─────────────────────────

/// Detect natively installed Chromium-family browsers on Windows & macOS (zero bundled payload).
pub fn detect_installed_browsers() -> Vec<DetectedBrowser> {
    let mut found: Vec<DetectedBrowser> = Vec::new();
    let mut seen_engines: std::collections::HashSet<&'static str> = std::collections::HashSet::new();

    #[cfg(target_os = "windows")]
    {
        let mut bases: Vec<PathBuf> = Vec::new();
        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(env_key)
                && !v.is_empty()
            {
                let p = PathBuf::from(v);
                if !bases.contains(&p) {
                    bases.push(p);
                }
            }
        }
        for fallback in [r"C:\Program Files", r"C:\Program Files (x86)"] {
            let p = PathBuf::from(fallback);
            if !bases.contains(&p) {
                bases.push(p);
            }
        }

        const WIN_CANDIDATES: &[(&str, &str, &str)] = &[
            ("chrome", "Google Chrome", r"Google\Chrome\Application\chrome.exe"),
            ("brave", "Brave Browser", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ("edge", "Microsoft Edge", r"Microsoft\Edge\Application\msedge.exe"),
        ];

        for &(engine, label, rel) in WIN_CANDIDATES {
            if seen_engines.contains(engine) {
                continue;
            }
            for base in &bases {
                let candidate = base.join(rel);
                if is_regular_local_file(&candidate) {
                    seen_engines.insert(engine);
                    found.push(DetectedBrowser {
                        engine: engine.to_string(),
                        label: label.to_string(),
                        path: candidate.to_string_lossy().to_string(),
                        is_default: found.is_empty(),
                    });
                    break;
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut app_roots = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            app_roots.push(PathBuf::from(home).join("Applications"));
        }
        const MAC_CANDIDATES: &[(&str, &str, &str)] = &[
            ("chrome", "Google Chrome", "Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("brave", "Brave Browser", "Brave Browser.app/Contents/MacOS/Brave Browser"),
            ("edge", "Microsoft Edge", "Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ("chromium", "Chromium", "Chromium.app/Contents/MacOS/Chromium"),
        ];
        for &(engine, label, rel) in MAC_CANDIDATES {
            if seen_engines.contains(engine) {
                continue;
            }
            for root in &app_roots {
                let candidate = root.join(rel);
                if is_regular_local_file(&candidate) {
                    seen_engines.insert(engine);
                    found.push(DetectedBrowser {
                        engine: engine.to_string(),
                        label: label.to_string(),
                        path: candidate.to_string_lossy().to_string(),
                        is_default: found.is_empty(),
                    });
                    break;
                }
            }
        }
    }

    let _ = &mut seen_engines;
    found
}

fn is_regular_local_file(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_file()
}

/// Validate a user-supplied custom Chromium executable path (regular local file; never strips quarantine).
pub fn validate_custom_browser_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(|c| c.is_control()) {
        return Err("Custom browser path is empty or contains invalid characters".to_string());
    }
    #[cfg(target_os = "windows")]
    if trimmed.starts_with(r"\\") {
        return Err("Custom browser path must be a local executable (UNC paths are forbidden)".to_string());
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err("Custom browser path must be an absolute path".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        if path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("app"))
            && path.is_dir()
        {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| "Invalid macOS .app bundle name".to_string())?;
            let bin = path.join("Contents").join("MacOS").join(stem);
            if is_regular_local_file(&bin) {
                return Ok(bin);
            }
            return Err(format!(
                "Could not locate executable inside '{}' (expected Contents/MacOS/{stem})",
                path.display()
            ));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let is_exe = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if !is_exe {
            return Err("Custom browser binary on Windows must be a local .exe file".to_string());
        }
    }

    if !is_regular_local_file(&path) {
        return Err(format!(
            "Custom browser executable '{}' does not exist or is not a regular local file",
            path.display()
        ));
    }
    Ok(path)
}

fn resolve_browser_binary(profile: &SafeBrowserProfile) -> Result<(String, PathBuf), String> {
    if profile.browser_engine == BrowserEngine::Custom {
        let raw = profile
            .custom_browser_path
            .as_deref()
            .ok_or_else(|| "Custom browser path is not configured for this workspace".to_string())?;
        let validated = validate_custom_browser_path(raw)?;
        return Ok(("custom".to_string(), validated));
    }
    let detected = detect_installed_browsers();
    if detected.is_empty() {
        return Err(
            "No supported Chromium browser (Google Chrome, Brave, or Microsoft Edge) was found. Install Chrome/Brave/Edge or configure a custom browser path."
                .to_string(),
        );
    }
    if profile.browser_engine == BrowserEngine::Auto {
        let first = &detected[0];
        return Ok((first.engine.clone(), PathBuf::from(&first.path)));
    }
    let want = profile.browser_engine.as_str();
    if let Some(hit) = detected.iter().find(|b| b.engine == want) {
        return Ok((hit.engine.clone(), PathBuf::from(&hit.path)));
    }
    Err(format!(
        "Selected browser '{want}' is not installed on this machine"
    ))
}

// ───────────────────────── Profile Store & Strict Containment ─────────────────────────

pub struct SafeBrowserStore {
    root_dir: PathBuf,
}

impl SafeBrowserStore {
    pub fn default_root() -> Result<PathBuf, String> {
        let dirs = meshharbor_node_core::appdirs::project_dirs()
            .ok_or_else(|| "Unable to resolve local application data directory".to_string())?;
        let acct_key = crate::user_account::active_account_partition_key().ok_or_else(|| {
            "Sign in to a MeshHarbor account to access Safe Browser workspaces".to_string()
        })?;
        Ok(dirs
            .data_local_dir()
            .join("safe-browser")
            .join("accounts")
            .join(acct_key))
    }

    pub fn open_default() -> Result<Self, String> {
        Ok(Self {
            root_dir: Self::default_root()?,
        })
    }

    pub fn with_root(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    pub fn profiles_json_path(&self) -> PathBuf {
        self.root_dir.join(PROFILES_FILE_NAME)
    }

    pub fn profiles_root_dir(&self) -> PathBuf {
        self.root_dir.join(PROFILES_SUBDIR)
    }

    pub fn list_profiles(&self) -> Result<Vec<SafeBrowserProfile>, String> {
        let doc = self.load_doc()?;
        Ok(doc.profiles)
    }

    pub fn get_profile(&self, profile_id: &str) -> Result<SafeBrowserProfile, String> {
        let id = validate_profile_uuid(profile_id)?;
        self.load_doc()?
            .profiles
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| format!("Safe Browser workspace '{id}' not found"))
    }

    pub fn save_profile(
        &self,
        req: SaveSafeBrowserProfileRequest,
    ) -> Result<SafeBrowserProfile, String> {
        let name = validate_profile_name(&req.name)?;
        let exit_node_id = validate_node_id(&req.exit_node_id, "exit_node_id")?;
        let entry_node_id = match req.entry_node_id.as_deref().map(str::trim) {
            Some("") | None => None,
            Some(eid) => Some(validate_node_id(eid, "entry_node_id")?),
        };
        let timezone = validate_timezone(&req.timezone)?;
        let locale = validate_locale(&req.locale)?;
        let startup_url = validate_startup_url(&req.startup_url)?;
        let color_tag = normalize_color_tag(&req.color_tag);
        let custom_browser_path = match req.browser_engine {
            BrowserEngine::Custom => {
                let raw = req
                    .custom_browser_path
                    .as_deref()
                    .ok_or_else(|| "Custom browser path is required when browser_engine=custom".to_string())?;
                let validated = validate_custom_browser_path(raw)?;
                Some(validated.to_string_lossy().to_string())
            }
            _ => req
                .custom_browser_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        };

        let mut doc = self.load_doc()?;
        let now = now_unix_ms();

        let saved = if let Some(raw_id) = req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let id = validate_profile_uuid(raw_id)?;
            if let Some(existing) = doc.profiles.iter_mut().find(|p| p.id == id) {
                existing.name = name;
                existing.exit_node_id = exit_node_id;
                existing.entry_node_id = entry_node_id;
                existing.browser_engine = req.browser_engine;
                existing.custom_browser_path = custom_browser_path;
                existing.timezone = timezone;
                existing.locale = locale;
                existing.startup_url = startup_url;
                existing.color_tag = color_tag;
                existing.clone()
            } else {
                if doc.profiles.len() >= MAX_PROFILES {
                    return Err(format!("Maximum Safe Browser workspaces ({MAX_PROFILES}) reached"));
                }
                let p = SafeBrowserProfile {
                    id,
                    name,
                    exit_node_id,
                    entry_node_id,
                    browser_engine: req.browser_engine,
                    custom_browser_path,
                    timezone,
                    locale,
                    startup_url,
                    color_tag,
                    created_at_ms: now,
                    last_used_at_ms: None,
                };
                doc.profiles.push(p.clone());
                p
            }
        } else {
            if doc.profiles.len() >= MAX_PROFILES {
                return Err(format!("Maximum Safe Browser workspaces ({MAX_PROFILES}) reached"));
            }
            let p = SafeBrowserProfile {
                id: generate_uuid_v4(),
                name,
                exit_node_id,
                entry_node_id,
                browser_engine: req.browser_engine,
                custom_browser_path,
                timezone,
                locale,
                startup_url,
                color_tag,
                created_at_ms: now,
                last_used_at_ms: None,
            };
            doc.profiles.push(p.clone());
            p
        };

        self.ensure_contained_user_data_dir(&saved.id)?;
        self.save_doc(&doc)?;
        Ok(saved)
    }

    pub fn touch_last_used(&self, profile_id: &str) -> Result<(), String> {
        let id = validate_profile_uuid(profile_id)?;
        let mut doc = self.load_doc()?;
        if let Some(p) = doc.profiles.iter_mut().find(|p| p.id == id) {
            p.last_used_at_ms = Some(now_unix_ms());
            self.save_doc(&doc)?;
        }
        Ok(())
    }

    /// Delete a stopped workspace's metadata and isolated `profiles/<uuid>/` directory
    /// after verifying strict canonical path containment and zero symlink redirection.
    pub fn delete_profile(&self, profile_id: &str) -> Result<bool, String> {
        let id = validate_profile_uuid(profile_id)?;
        let mut doc = self.load_doc()?;
        let before = doc.profiles.len();
        doc.profiles.retain(|p| p.id != id);
        let existed = doc.profiles.len() != before;
        if existed {
            self.save_doc(&doc)?;
        }
        self.delete_contained_profile_dir(&id)?;
        Ok(existed)
    }

    /// Ensure `<root>/profiles/<uuid>/user-data/` exists strictly inside `<root>/profiles/`,
    /// rejecting any path traversal or symlink escape, and apply `0700` on Unix.
    pub fn ensure_contained_user_data_dir(&self, profile_id: &str) -> Result<PathBuf, String> {
        let id = validate_profile_uuid(profile_id)?;
        ensure_private_dir(&self.root_dir)?;
        let profiles_root = self.profiles_root_dir();
        ensure_not_symlink_if_exists(&profiles_root)?;
        ensure_private_dir(&profiles_root)?;
        let canon_root = std::fs::canonicalize(&profiles_root)
            .map_err(|e| format!("Failed to canonicalize profiles root: {e}"))?;

        let profile_dir = profiles_root.join(&id);
        ensure_not_symlink_if_exists(&profile_dir)?;
        ensure_private_dir(&profile_dir)?;
        let canon_profile = std::fs::canonicalize(&profile_dir)
            .map_err(|e| format!("Failed to canonicalize profile directory: {e}"))?;
        if !canon_profile.starts_with(&canon_root) || canon_profile == canon_root {
            return Err("Profile directory escaped safe-browser/profiles containment".to_string());
        }

        let user_data_dir = profile_dir.join(USER_DATA_SUBDIR);
        ensure_not_symlink_if_exists(&user_data_dir)?;
        ensure_private_dir(&user_data_dir)?;
        let canon_user_data = std::fs::canonicalize(&user_data_dir)
            .map_err(|e| format!("Failed to canonicalize user-data directory: {e}"))?;
        if !canon_user_data.starts_with(&canon_profile) || canon_user_data == canon_profile {
            return Err("user-data directory escaped profile containment".to_string());
        }
        Ok(canon_user_data)
    }

    /// Delete `<root>/profiles/<uuid>` ONLY after proving neither `profiles/` nor
    /// `profiles/<uuid>` is a symlink and the canonical path stays strictly inside `profiles/`.
    pub fn delete_contained_profile_dir(&self, profile_id: &str) -> Result<(), String> {
        let id = validate_profile_uuid(profile_id)?;
        let profiles_root = self.profiles_root_dir();
        if !profiles_root.exists() {
            return Ok(());
        }
        ensure_not_symlink_if_exists(&profiles_root)?;
        let profile_dir = profiles_root.join(&id);
        let meta = match std::fs::symlink_metadata(&profile_dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("Failed inspecting profile dir: {e}")),
        };
        if meta.file_type().is_symlink() {
            return Err("Refusing to delete symlinked profile directory".to_string());
        }
        let canon_root = std::fs::canonicalize(&profiles_root)
            .map_err(|e| format!("Failed canonicalizing profiles root: {e}"))?;
        let canon_profile = std::fs::canonicalize(&profile_dir)
            .map_err(|e| format!("Failed canonicalizing profile dir: {e}"))?;
        if !canon_profile.starts_with(&canon_root) || canon_profile == canon_root {
            return Err("Refusing to delete path outside safe-browser/profiles".to_string());
        }
        std::fs::remove_dir_all(&canon_profile)
            .map_err(|e| format!("Failed removing profile directory: {e}"))?;
        Ok(())
    }

    fn load_doc(&self) -> Result<StoredProfilesDoc, String> {
        let path = self.profiles_json_path();
        match std::fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("Corrupt safe-browser-profiles.json: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StoredProfilesDoc::default()),
            Err(e) => Err(format!("Failed reading safe-browser-profiles.json: {e}")),
        }
    }

    fn save_doc(&self, doc: &StoredProfilesDoc) -> Result<(), String> {
        ensure_private_dir(&self.root_dir)?;
        let bytes = serde_json::to_vec_pretty(doc)
            .map_err(|e| format!("Serialize safe-browser profiles failed: {e}"))?;
        write_atomic_0600_serialized(&self.profiles_json_path(), &bytes)
            .map_err(|e| format!("Write safe-browser-profiles.json failed: {e}"))
    }
}

fn ensure_not_symlink_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "Refusing symlinked safe-browser path '{}'",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Inspect path '{}' failed: {e}", path.display())),
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    ensure_not_symlink_if_exists(path)?;
    std::fs::create_dir_all(path)
        .map_err(|e| format!("Create directory '{}' failed: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Set 0700 permissions on '{}' failed: {e}", path.display()))?;
    }
    Ok(())
}

// ───────────────────────── Hardened Preferences & Launch Builder ─────────────────────────

/// Seed or merge hardened leak-prevention defaults into `<user_data_dir>/Default/Preferences`
/// while preserving existing profile bookmarks/tabs/settings.
pub fn seed_hardened_preferences(
    user_data_dir: &Path,
    profile: &SafeBrowserProfile,
) -> Result<PathBuf, String> {
    let default_dir = user_data_dir.join("Default");
    ensure_not_symlink_if_exists(&default_dir)?;
    ensure_private_dir(&default_dir)?;

    let prefs_path = default_dir.join("Preferences");
    ensure_not_symlink_if_exists(&prefs_path)?;

    let mut root: Value = match std::fs::read_to_string(&prefs_path) {
        Ok(raw) => serde_json::from_str::<Value>(&raw)
            .ok()
            .filter(|v| v.is_object())
            .unwrap_or_else(|| json!({})),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(format!("Failed reading Preferences: {e}")),
    };

    let locale = if profile.locale.trim().is_empty() {
        "en-US"
    } else {
        profile.locale.trim()
    };

    if let Some(obj) = root.as_object_mut() {
        ensure_object(obj, "webrtc").insert(
            "ip_handling_policy".to_string(),
            json!("disable_non_proxied_udp"),
        );
        ensure_object(obj, "dns_over_https").insert("mode".to_string(), json!("off"));
        ensure_object(obj, "intl").insert("accept_languages".to_string(), json!(locale));
        let prof_obj = ensure_object(obj, "profile");
        ensure_object(prof_obj, "default_content_setting_values")
            .insert("geolocation".to_string(), json!(2));
        ensure_object(obj, "sync").insert("requested".to_string(), json!(false));
    }

    let bytes = serde_json::to_vec_pretty(&root)
        .map_err(|e| format!("Serialize hardened Preferences failed: {e}"))?;
    write_atomic_0600_serialized(&prefs_path, &bytes)
        .map_err(|e| format!("Write hardened Preferences failed: {e}"))?;
    Ok(prefs_path)
}

fn ensure_object<'a>(
    parent: &'a mut serde_json::Map<String, Value>,
    key: &str,
) -> &'a mut serde_json::Map<String, Value> {
    let entry = parent.entry(key.to_string()).or_insert_with(|| json!({}));
    if !entry.is_object() {
        *entry = json!({});
    }
    entry.as_object_mut().expect("ensured JSON object")
}

/// Build the hardened Chromium launch command line & environment variables.
/// Strictly emits ZERO credentials/tokens in argv or env and validates loopback proxy address.
pub fn build_browser_launch_spec(
    browser_path: &Path,
    user_data_dir: &Path,
    proxy_addr: &str,
    profile: &SafeBrowserProfile,
) -> Result<BrowserLaunchSpec, String> {
    let parsed_proxy: std::net::SocketAddr = proxy_addr
        .trim()
        .parse()
        .map_err(|_| format!("Invalid loopback proxy_addr '{proxy_addr}'"))?;
    if !parsed_proxy.ip().is_loopback() || parsed_proxy.port() == 0 {
        return Err("Safe Browser proxy_addr must be a non-zero loopback address".to_string());
    }

    let locale = if profile.locale.trim().is_empty() {
        "en-US"
    } else {
        profile.locale.trim()
    };

    let mut args: Vec<OsString> = vec![
        format!("--user-data-dir={}", user_data_dir.display()).into(),
        format!("--proxy-server=http://{parsed_proxy}").into(),
        "--proxy-bypass-list=<-loopback>".into(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--enforce-webrtc-ip-permission-check".into(),
        "--disable-quic".into(),
        format!("--lang={locale}").into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-sync".into(),
        "--disable-background-networking".into(),
    ];

    let startup = validate_startup_url(&profile.startup_url)?;
    if !startup.is_empty() {
        args.push(startup.into());
    }

    let mut env = Vec::new();
    let tz = validate_timezone(&profile.timezone)?;
    if !tz.is_empty() {
        env.push(("TZ".to_string(), tz));
    }

    Ok(BrowserLaunchSpec {
        program: browser_path.to_path_buf(),
        args,
        env,
    })
}

// ───────────────────────── OS Process-Tree Supervisor ─────────────────────────

struct ProcessTreeKiller {
    #[cfg(target_os = "windows")]
    job_handle: isize,
    #[cfg(target_os = "macos")]
    pgid: u32,
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    pid: u32,
}

impl ProcessTreeKiller {
    fn terminate_tree(&mut self) {
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            if self.job_handle != 0 {
                let h = self.job_handle as HANDLE;
                unsafe {
                    TerminateJobObject(h, 0);
                    CloseHandle(h);
                }
                self.job_handle = 0;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if self.pgid != 0 {
                let pgid = self.pgid as i32;
                unsafe {
                    macos_kill(-pgid, MACOS_SIGTERM);
                }
                // Wait briefly for graceful browser profile flush before SIGKILL.
                for _ in 0..16 {
                    std::thread::sleep(Duration::from_millis(125));
                    let alive = unsafe { macos_kill(-pgid, 0) } == 0;
                    if !alive {
                        self.pgid = 0;
                        return;
                    }
                }
                unsafe {
                    macos_kill(-pgid, MACOS_SIGKILL);
                }
                self.pgid = 0;
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let _ = self.pid;
        }
    }
}

impl Drop for ProcessTreeKiller {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        if self.job_handle != 0 {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            unsafe {
                CloseHandle(self.job_handle as HANDLE);
            }
            self.job_handle = 0;
        }
        #[cfg(target_os = "macos")]
        if self.pgid != 0 {
            // Ensure an abandoned macOS browser process group (e.g. quit during attach)
            // is never orphaned if dropped without an explicit `terminate_tree()`.
            self.terminate_tree();
        }
    }
}

#[cfg(target_os = "macos")]
const MACOS_SIGTERM: i32 = 15;
#[cfg(target_os = "macos")]
const MACOS_SIGKILL: i32 = 9;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    #[link_name = "kill"]
    fn macos_kill(pid: i32, sig: i32) -> i32;
}

#[cfg(target_os = "windows")]
fn create_kill_on_close_job() -> Result<isize, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    let job: HANDLE = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(format!(
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(job) };
        return Err(format!("SetInformationJobObject failed: {err}"));
    }
    Ok(job as isize)
}

#[cfg(target_os = "windows")]
fn assign_child_to_job(job_handle: isize, child: &tokio::process::Child) -> Result<(), String> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

    let Some(raw_proc) = child.raw_handle() else {
        return Err("Spawned browser child missing Win32 process handle".to_string());
    };
    let ok = unsafe { AssignProcessToJobObject(job_handle as HANDLE, raw_proc as HANDLE) };
    if ok == 0 {
        return Err(format!(
            "AssignProcessToJobObject failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn spawn_supervised_browser(
    spec: &BrowserLaunchSpec,
) -> Result<(tokio::process::Child, u32, Arc<Mutex<ProcessTreeKiller>>), String> {
    let mut cmd = tokio::process::Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(target_os = "windows")]
    let job_handle = create_kill_on_close_job()?;

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            #[cfg(target_os = "windows")]
            {
                use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
                unsafe { CloseHandle(job_handle as HANDLE) };
            }
            return Err(format!(
                "Failed to launch browser '{}': {e}",
                spec.program.display()
            ));
        }
    };

    let pid = child.id().unwrap_or(0);

    #[cfg(target_os = "windows")]
    if let Err(e) = assign_child_to_job(job_handle, &child) {
        // Note: if the process exited immediately or nested job fails, clean up job & kill child.
        tracing::warn!(%e, pid, "safe-browser: AssignProcessToJobObject failed; terminating child");
        let _ = child.start_kill();
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        unsafe { CloseHandle(job_handle as HANDLE) };
        return Err(e);
    }

    let killer = Arc::new(Mutex::new(ProcessTreeKiller {
        #[cfg(target_os = "windows")]
        job_handle,
        #[cfg(target_os = "macos")]
        pgid: pid,
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        pid,
    }));

    Ok((child, pid, killer))
}

// ───────────────────────── Active Runtime Registry & Commands ─────────────────────────

struct ActiveBrowserEntry {
    profile_id: String,
    session_id: String,
    proxy_addr: String,
    exit_node_id: String,
    exit_name: String,
    exit_region: String,
    transport_protocol: String,
    browser_engine: String,
    pid: u32,
    started_at_ms: u64,
    lease_expires_at_ms: u64,
    underlay_bound: bool,
    verified_exit_ip: Option<String>,
    verified_exit_country: Option<String>,
    verified_exit_city: Option<String>,
    killer: Arc<Mutex<ProcessTreeKiller>>,
    stop_tx: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
struct SupervisorRegistry {
    active: HashMap<String, ActiveBrowserEntry>,
    /// In-flight browser launches (registered immediately after spawn, BEFORE awaiting
    /// daemon PID attach!) so `stop_all_safe_browsers()` during startup can never orphan
    /// a macOS process group or Windows job object.
    in_flight: HashMap<String, (String, Arc<Mutex<ProcessTreeKiller>>)>,
    /// Monotonic shutdown/sign-out fence bumped by `stop_all_safe_browsers()`.
    shutdown_epoch: u64,
    last_errors: HashMap<String, String>,
}

static SUPERVISOR: LazyLock<Mutex<SupervisorRegistry>> =
    LazyLock::new(|| Mutex::new(SupervisorRegistry::default()));

/// Synchronously terminate all running AND in-flight Safe Browser process trees and best-effort
/// delete their daemon sessions. Invoked on Desktop quit (`RunEvent::Exit`) and sign-out / account switch.
pub fn stop_all_safe_browsers() {
    let (drained, drained_in_flight): (
        Vec<ActiveBrowserEntry>,
        Vec<(String, String, Arc<Mutex<ProcessTreeKiller>>)>,
    ) = {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        reg.shutdown_epoch = reg.shutdown_epoch.saturating_add(1);
        let act = reg.active.drain().map(|(_, v)| v).collect();
        let inf = reg
            .in_flight
            .drain()
            .map(|(pid, (sid, k))| (pid, sid, k))
            .collect();
        (act, inf)
    };
    if drained.is_empty() && drained_in_flight.is_empty() {
        return;
    }
    let mut session_ids: Vec<String> = drained.iter().map(|e| e.session_id.clone()).collect();
    for mut entry in drained {
        if let Some(tx) = entry.stop_tx.take() {
            let _ = tx.send(());
        }
        entry
            .killer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminate_tree();
        tracing::info!(
            profile_id = %entry.profile_id,
            session_id = %entry.session_id,
            pid = entry.pid,
            "safe-browser: stopped supervised browser on quit/sign-out"
        );
    }
    for (profile_id, sid, killer) in drained_in_flight {
        killer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminate_tree();
        session_ids.push(sid.clone());
        tracing::info!(
            profile_id = %profile_id,
            session_id = %sid,
            "safe-browser: terminated in-flight browser startup on quit/sign-out"
        );
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            for sid in session_ids {
                let _ = crate::route_b_bridge::daemon_local_http_strict(
                    reqwest::Method::DELETE,
                    &format!("/api/local/safe-browser/sessions/{sid}"),
                    None,
                    3,
                )
                .await;
            }
        });
    }
}

pub fn get_capabilities() -> SafeBrowserCapabilities {
    let os = std::env::consts::OS.to_string();
    if !is_supported_platform() {
        return SafeBrowserCapabilities {
            supported: false,
            os,
            reason: Some(UNSUPPORTED_PLATFORM_ERR.to_string()),
            browsers: Vec::new(),
            default_browser: None,
            profiles_dir: None,
        };
    }
    let browsers = detect_installed_browsers();
    let default_browser = browsers.first().map(|b| b.engine.clone());
    let profiles_dir = SafeBrowserStore::default_root()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    SafeBrowserCapabilities {
        supported: true,
        os,
        reason: None,
        browsers,
        default_browser,
        profiles_dir,
    }
}

pub async fn list_exits() -> Result<Value, String> {
    require_supported_platform()?;
    crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::GET,
        "/api/local/safe-browser/exits",
        None,
        6,
    )
    .await
}

pub fn list_profiles() -> Result<Vec<SafeBrowserProfile>, String> {
    require_supported_platform()?;
    let store = SafeBrowserStore::open_default()?;
    store.list_profiles()
}

pub fn save_profile(req: SaveSafeBrowserProfileRequest) -> Result<SafeBrowserProfile, String> {
    require_supported_platform()?;
    let store = SafeBrowserStore::open_default()?;
    store.save_profile(req)
}

pub fn delete_profile(profile_id: &str) -> Result<Value, String> {
    require_supported_platform()?;
    let id = validate_profile_uuid(profile_id)?;
    {
        let reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        if reg.active.contains_key(&id) {
            return Err("Stop the running Safe Browser workspace before deleting it".to_string());
        }
    }
    let store = SafeBrowserStore::open_default()?;
    let removed = store.delete_profile(&id)?;
    {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        reg.last_errors.remove(&id);
    }
    Ok(json!({ "ok": true, "removed": removed }))
}

pub async fn start_profile(profile_id: &str) -> Result<SafeBrowserRuntimeStatus, String> {
    require_supported_platform()?;
    let id = validate_profile_uuid(profile_id)?;

    // Reject duplicate concurrent Start cleanly.
    {
        let reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = reg.active.get(&id) {
            return Ok(status_from_active(existing, None));
        }
    }

    let store = SafeBrowserStore::open_default()?;
    let profile = store.get_profile(&id)?;
    let (resolved_engine, browser_path) = resolve_browser_binary(&profile)?;
    let user_data_dir = store.ensure_contained_user_data_dir(&id)?;
    seed_hardened_preferences(&user_data_dir, &profile)?;

    // 1. Open pinned fixed-Exit loopback proxy session on local daemon.
    let create_body = json!({
        "profile_id": profile.id,
        "exit_node_id": profile.exit_node_id,
        "entry_node_id": profile.entry_node_id,
    });
    let session_val = match crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::POST,
        "/api/local/safe-browser/sessions",
        Some(&create_body),
        10,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            record_profile_error(&id, &e);
            return Err(e);
        }
    };

    let session_id = session_val
        .get("session_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Daemon returned session without session_id".to_string())?
        .to_string();
    let proxy_addr = session_val
        .get("proxy_addr")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Daemon returned session without proxy_addr".to_string())?
        .to_string();
    let exit_name = session_val
        .get("exit_name")
        .and_then(|v| v.as_str())
        .unwrap_or(&profile.exit_node_id)
        .to_string();
    let exit_region = session_val
        .get("exit_region")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let transport_protocol = session_val
        .get("transport_protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("pinned")
        .to_string();
    let lease_expires_at_ms = session_val
        .get("lease_expires_at_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| now_unix_ms() + 90_000);
    let underlay_bound = session_val
        .get("underlay_bound")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // 2. Build hardened launch spec and spawn supervised browser process tree.
    let launch_spec =
        match build_browser_launch_spec(&browser_path, &user_data_dir, &proxy_addr, &profile) {
            Ok(s) => s,
            Err(e) => {
                let _ = delete_daemon_session(&session_id).await;
                record_profile_error(&id, &e);
                return Err(e);
            }
        };

    let start_epoch = {
        let reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        reg.shutdown_epoch
    };

    let (mut child, pid, killer) = match spawn_supervised_browser(&launch_spec) {
        Ok(triple) => triple,
        Err(e) => {
            let _ = delete_daemon_session(&session_id).await;
            record_profile_error(&id, &e);
            return Err(e);
        }
    };

    // Register in-flight launch ownership BEFORE awaiting attach so quit/sign-out during
    // startup can NEVER orphan the spawned browser process tree!
    let cancelled_before_attach = {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        if reg.shutdown_epoch != start_epoch {
            true
        } else {
            reg.in_flight
                .insert(id.clone(), (session_id.clone(), Arc::clone(&killer)));
            false
        }
    };
    if cancelled_before_attach {
        killer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminate_tree();
        let _ = child.wait().await;
        let _ = delete_daemon_session(&session_id).await;
        return Err("Safe Browser launch cancelled by application quit or sign-out".to_string());
    }

    // 3. Attach root browser PID to daemon session for loopback peer verification.
    if pid > 0 {
        let _ = crate::route_b_bridge::daemon_local_http_strict(
            reqwest::Method::POST,
            &format!("/api/local/safe-browser/sessions/{session_id}/attach"),
            Some(&json!({ "pid": pid })),
            5,
        )
        .await;
    }

    let _ = store.touch_last_used(&id);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let started_at_ms = now_unix_ms();
    let entry = ActiveBrowserEntry {
        profile_id: id.clone(),
        session_id: session_id.clone(),
        proxy_addr: proxy_addr.clone(),
        exit_node_id: profile.exit_node_id.clone(),
        exit_name,
        exit_region,
        transport_protocol,
        browser_engine: resolved_engine,
        pid,
        started_at_ms,
        lease_expires_at_ms,
        underlay_bound,
        verified_exit_ip: None,
        verified_exit_country: None,
        verified_exit_city: None,
        killer: Arc::clone(&killer),
        stop_tx: Some(stop_tx),
    };
    let initial_status = status_from_active(&entry, None);

    let cancelled_during_attach = {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        reg.in_flight.remove(&id);
        if reg.shutdown_epoch != start_epoch {
            true
        } else {
            reg.last_errors.remove(&id);
            reg.active.insert(id.clone(), entry);
            false
        }
    };
    if cancelled_during_attach {
        killer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminate_tree();
        let _ = child.wait().await;
        let _ = delete_daemon_session(&session_id).await;
        return Err("Safe Browser launch cancelled by application quit or sign-out".to_string());
    }

    // 4. Spawn background 30 s lease renewal + child exit watcher.
    let watch_profile_id = id.clone();
    let watch_session_id = session_id.clone();
    let watch_killer = Arc::clone(&killer);
    tokio::spawn(async move {
        let mut renew_tick = tokio::time::interval(LEASE_RENEW_INTERVAL);
        renew_tick.tick().await; // skip immediate first tick
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => {
                    watch_killer.lock().unwrap_or_else(|e| e.into_inner()).terminate_tree();
                    let _ = child.wait().await;
                    break;
                }
                _ = child.wait() => {
                    // Browser closed by user -> tear down daemon proxy session immediately.
                    let removed = {
                        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
                        if reg.active.get(&watch_profile_id).is_some_and(|e| e.session_id == watch_session_id) {
                            reg.active.remove(&watch_profile_id)
                        } else {
                            None
                        }
                    };
                    if removed.is_some() {
                        watch_killer.lock().unwrap_or_else(|e| e.into_inner()).terminate_tree();
                        let _ = delete_daemon_session(&watch_session_id).await;
                    }
                    break;
                }
                _ = renew_tick.tick() => {
                    match crate::route_b_bridge::daemon_local_http_strict(
                        reqwest::Method::POST,
                        &format!("/api/local/safe-browser/sessions/{watch_session_id}/renew"),
                        None,
                        5,
                    )
                    .await
                    {
                        Ok(val) => {
                            if let Some(exp) = val.get("lease_expires_at_ms").and_then(|v| v.as_u64()) {
                                let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(ent) = reg.active.get_mut(&watch_profile_id)
                                    && ent.session_id == watch_session_id
                                {
                                    ent.lease_expires_at_ms = exp;
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                profile_id = %watch_profile_id,
                                session_id = %watch_session_id,
                                error = %e,
                                "safe-browser: daemon lease renewal failed/revoked; stopping browser fail-closed"
                            );
                            {
                                let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
                                if reg.active.get(&watch_profile_id).is_some_and(|ent| ent.session_id == watch_session_id) {
                                    reg.active.remove(&watch_profile_id);
                                    reg.last_errors.insert(watch_profile_id.clone(), format!("Blocked: {e}"));
                                }
                            }
                            watch_killer.lock().unwrap_or_else(|e| e.into_inner()).terminate_tree();
                            let _ = child.wait().await;
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(initial_status)
}

pub async fn stop_profile(profile_id: &str) -> Result<SafeBrowserRuntimeStatus, String> {
    require_supported_platform()?;
    let id = validate_profile_uuid(profile_id)?;
    let removed = {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        reg.last_errors.remove(&id);
        reg.active.remove(&id)
    };
    if let Some(mut entry) = removed {
        if let Some(tx) = entry.stop_tx.take() {
            let _ = tx.send(());
        }
        let killer = Arc::clone(&entry.killer);
        let _ = tokio::task::spawn_blocking(move || {
            killer.lock().unwrap_or_else(|e| e.into_inner()).terminate_tree();
        })
        .await;
        let _ = delete_daemon_session(&entry.session_id).await;
    }
    Ok(SafeBrowserRuntimeStatus::stopped(id, None))
}

pub async fn get_status(
    profile_id: Option<&str>,
) -> Result<Vec<SafeBrowserRuntimeStatus>, String> {
    require_supported_platform()?;
    let filter_id = match profile_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(validate_profile_uuid(raw)?),
        None => None,
    };

    let store = SafeBrowserStore::open_default()?;
    let profiles = store.list_profiles()?;
    let target_ids: Vec<String> = match filter_id {
        Some(id) => vec![id],
        None => profiles.into_iter().map(|p| p.id).collect(),
    };

    let active_snapshots: Vec<(String, String)> = {
        let reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        target_ids
            .iter()
            .filter_map(|pid| {
                reg.active
                    .get(pid)
                    .map(|ent| (pid.clone(), ent.session_id.clone()))
            })
            .collect()
    };

    // Fetch live daemon telemetry for active sessions outside the SUPERVISOR lock.
    let mut daemon_stats: HashMap<String, Result<Value, String>> = HashMap::new();
    for (pid, sid) in active_snapshots {
        let res = crate::route_b_bridge::daemon_local_http_strict(
            reqwest::Method::GET,
            &format!("/api/local/safe-browser/sessions/{sid}"),
            None,
            3,
        )
        .await;
        daemon_stats.insert(pid, res);
    }

    let mut out = Vec::with_capacity(target_ids.len());
    let mut to_kill: Vec<Arc<Mutex<ProcessTreeKiller>>> = Vec::new();
    {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        for pid in target_ids {
            if let Some(ent) = reg.active.get(&pid) {
                match daemon_stats.get(&pid) {
                    Some(Ok(val)) => {
                        out.push(status_from_active(ent, Some(val)));
                    }
                    Some(Err(err)) => {
                        // Daemon session vanished/revoked -> terminate browser fail-closed and report blocked.
                        let msg = format!("Blocked: {err}");
                        if let Some(mut dead) = reg.active.remove(&pid) {
                            if let Some(tx) = dead.stop_tx.take() {
                                let _ = tx.send(());
                            }
                            to_kill.push(Arc::clone(&dead.killer));
                        }
                        reg.last_errors.insert(pid.clone(), msg.clone());
                        out.push(SafeBrowserRuntimeStatus::stopped(pid, Some(msg)));
                    }
                    None => out.push(status_from_active(ent, None)),
                }
            } else {
                let err = reg.last_errors.get(&pid).cloned();
                out.push(SafeBrowserRuntimeStatus::stopped(pid, err));
            }
        }
    }
    for k in to_kill {
        let _ = tokio::task::spawn_blocking(move || {
            k.lock().unwrap_or_else(|e| e.into_inner()).terminate_tree();
        })
        .await;
    }
    Ok(out)
}

pub async fn probe_exit(profile_id: &str) -> Result<Value, String> {
    require_supported_platform()?;
    let id = validate_profile_uuid(profile_id)?;
    let session_id = {
        let reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        reg.active
            .get(&id)
            .map(|e| e.session_id.clone())
            .ok_or_else(|| "Start this Safe Browser workspace before probing its Exit IP".to_string())?
    };

    let res = crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::POST,
        &format!("/api/local/safe-browser/sessions/{session_id}/probe-exit"),
        None,
        12,
    )
    .await?;

    if let Some(ip) = res.get("exit_ip").and_then(|v| v.as_str()) {
        let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ent) = reg.active.get_mut(&id) {
            ent.verified_exit_ip = Some(ip.to_string());
            ent.verified_exit_country = res
                .get("country")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            ent.verified_exit_city = res
                .get("city")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }
    Ok(res)
}

async fn delete_daemon_session(session_id: &str) -> Result<Value, String> {
    crate::route_b_bridge::daemon_local_http_strict(
        reqwest::Method::DELETE,
        &format!("/api/local/safe-browser/sessions/{session_id}"),
        None,
        4,
    )
    .await
}

fn record_profile_error(profile_id: &str, err: &str) {
    let mut reg = SUPERVISOR.lock().unwrap_or_else(|e| e.into_inner());
    reg.last_errors
        .insert(profile_id.to_string(), err.to_string());
}

fn status_from_active(ent: &ActiveBrowserEntry, daemon_val: Option<&Value>) -> SafeBrowserRuntimeStatus {
    SafeBrowserRuntimeStatus {
        profile_id: ent.profile_id.clone(),
        state: "running".to_string(),
        session_id: Some(ent.session_id.clone()),
        proxy_addr: Some(ent.proxy_addr.clone()),
        exit_node_id: Some(ent.exit_node_id.clone()),
        exit_name: Some(ent.exit_name.clone()),
        exit_region: Some(ent.exit_region.clone()),
        transport_protocol: Some(ent.transport_protocol.clone()),
        browser_engine: Some(ent.browser_engine.clone()),
        pid: Some(ent.pid),
        started_at_ms: Some(ent.started_at_ms),
        lease_expires_at_ms: daemon_val
            .and_then(|v| v.get("lease_expires_at_ms").and_then(|x| x.as_u64()))
            .or(Some(ent.lease_expires_at_ms)),
        underlay_bound: daemon_val
            .and_then(|v| v.get("underlay_bound").and_then(|x| x.as_bool()))
            .unwrap_or(ent.underlay_bound),
        active_streams: daemon_val
            .and_then(|v| v.get("active_streams").and_then(|x| x.as_u64()))
            .unwrap_or(0),
        total_requests: daemon_val
            .and_then(|v| v.get("total_requests").and_then(|x| x.as_u64()))
            .unwrap_or(0),
        bytes_tx: daemon_val
            .and_then(|v| v.get("bytes_tx").and_then(|x| x.as_u64()))
            .unwrap_or(0),
        bytes_rx: daemon_val
            .and_then(|v| v.get("bytes_rx").and_then(|x| x.as_u64()))
            .unwrap_or(0),
        verified_exit_ip: daemon_val
            .and_then(|v| v.get("verified_exit_ip").and_then(|x| x.as_str()).map(str::to_string))
            .or_else(|| ent.verified_exit_ip.clone()),
        verified_exit_country: daemon_val
            .and_then(|v| v.get("verified_exit_country").and_then(|x| x.as_str()).map(str::to_string))
            .or_else(|| ent.verified_exit_country.clone()),
        verified_exit_city: daemon_val
            .and_then(|v| v.get("verified_exit_city").and_then(|x| x.as_str()).map(str::to_string))
            .or_else(|| ent.verified_exit_city.clone()),
        last_error: daemon_val
            .and_then(|v| v.get("last_error").and_then(|x| x.as_str()).map(str::to_string)),
    }
}

// ───────────────────────── Unit Tests ─────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(name: &str) -> SaveSafeBrowserProfileRequest {
        SaveSafeBrowserProfileRequest {
            id: None,
            name: name.to_string(),
            exit_node_id: "exit-jp-tokyo-01".to_string(),
            entry_node_id: None,
            browser_engine: BrowserEngine::Auto,
            custom_browser_path: None,
            timezone: "Asia/Tokyo".to_string(),
            locale: "en-US".to_string(),
            startup_url: "https://claude.ai".to_string(),
            color_tag: "blue".to_string(),
        }
    }

    #[test]
    fn profile_crud_atomic_persistence_and_path_containment() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SafeBrowserStore::with_root(tmp.path().join("safe-browser"));

        // 1. Create -> persists atomically & creates contained user-data dir.
        let created = store.save_profile(sample_req("Claude Tokyo")).unwrap();
        assert!(validate_profile_uuid(&created.id).is_ok());
        assert_eq!(created.startup_url, "https://claude.ai/");
        assert!(store.profiles_json_path().is_file());
        let user_data = store.ensure_contained_user_data_dir(&created.id).unwrap();
        assert!(user_data.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(store.profiles_json_path()).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            let ud_meta = std::fs::metadata(&user_data).unwrap();
            assert_eq!(ud_meta.permissions().mode() & 0o777, 0o700);
        }

        // 2. Update preserves id & created_at_ms.
        let mut update = sample_req("Claude Tokyo Updated");
        update.id = Some(created.id.clone());
        update.timezone = "America/Los_Angeles".to_string();
        let updated = store.save_profile(update).unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.created_at_ms, created.created_at_ms);
        assert_eq!(updated.name, "Claude Tokyo Updated");
        assert_eq!(store.list_profiles().unwrap().len(), 1);

        // 3. Path traversal ids MUST be rejected before touching the filesystem.
        for bad_id in [
            "../outside",
            "..\\outside",
            "a/b",
            "not-a-uuid",
            "00000000-0000-0000-0000-00000000000g",
        ] {
            assert!(store.ensure_contained_user_data_dir(bad_id).is_err(), "{bad_id}");
            assert!(store.delete_profile(bad_id).is_err(), "{bad_id}");
        }

        // 4. Invalid startup URLs (javascript:, http://, file://, creds) MUST fail closed.
        for bad_url in [
            "http://claude.ai",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://user:pass@claude.ai",
            "--remote-debugging-port=9222",
        ] {
            assert!(validate_startup_url(bad_url).is_err(), "{bad_url}");
        }

        // 5. Delete removes metadata AND contained profile directory cleanly.
        assert!(store.delete_profile(&created.id).unwrap());
        assert!(store.list_profiles().unwrap().is_empty());
        assert!(!store.profiles_root_dir().join(&created.id).exists());
    }

    #[test]
    fn symlink_profile_directory_is_refused_on_launch_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SafeBrowserStore::with_root(tmp.path().join("safe-browser"));
        let outside = tmp.path().join("outside-secret-dir");
        std::fs::create_dir_all(&outside).unwrap();
        let sentinel = outside.join("keep.txt");
        std::fs::write(&sentinel, b"do-not-delete").unwrap();

        let profiles_root = store.profiles_root_dir();
        std::fs::create_dir_all(&profiles_root).unwrap();
        let victim_id = generate_uuid_v4();
        let link_path = profiles_root.join(&victim_id);

        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&outside, &link_path).is_ok();

        if linked {
            assert!(
                store.ensure_contained_user_data_dir(&victim_id).is_err(),
                "must refuse symlinked profile dir on launch"
            );
            assert!(
                store.delete_contained_profile_dir(&victim_id).is_err(),
                "must refuse deleting symlinked profile dir"
            );
            assert!(sentinel.exists(), "outside target must remain untouched");
        }
    }

    #[test]
    fn launch_spec_and_hardened_preferences_prevent_leaks_with_zero_credentials_in_argv() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SafeBrowserStore::with_root(tmp.path().join("safe-browser"));
        let profile = store.save_profile(sample_req("Claude JP")).unwrap();
        let user_data = store.ensure_contained_user_data_dir(&profile.id).unwrap();

        // Pre-seed a custom user preference to verify merge preserves existing fields.
        let default_dir = user_data.join("Default");
        std::fs::create_dir_all(&default_dir).unwrap();
        std::fs::write(
            default_dir.join("Preferences"),
            br#"{"bookmark_bar":{"show_on_all_tabs":true},"dns_over_https":{"mode":"automatic"}}"#,
        )
        .unwrap();

        let prefs_path = seed_hardened_preferences(&user_data, &profile).unwrap();
        let prefs: Value =
            serde_json::from_str(&std::fs::read_to_string(&prefs_path).unwrap()).unwrap();
        assert_eq!(prefs["bookmark_bar"]["show_on_all_tabs"], true);
        assert_eq!(prefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp");
        assert_eq!(prefs["dns_over_https"]["mode"], "off");
        assert_eq!(prefs["intl"]["accept_languages"], "en-US");
        assert_eq!(prefs["profile"]["default_content_setting_values"]["geolocation"], 2);
        assert_eq!(prefs["sync"]["requested"], false);

        let browser = PathBuf::from(if cfg!(windows) {
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        } else {
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        });
        let spec = build_browser_launch_spec(&browser, &user_data, "127.0.0.1:43123", &profile)
            .expect("valid launch spec");
        let args_str: Vec<String> = spec
            .args
            .iter()
            .map(|a| a.to_string_lossy().to_string())
            .collect();

        assert!(args_str.iter().any(|a| a == "--proxy-server=http://127.0.0.1:43123"));
        assert!(args_str.iter().any(|a| a == "--proxy-bypass-list=<-loopback>"));
        assert!(args_str
            .iter()
            .any(|a| a == "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"));
        assert!(args_str
            .iter()
            .any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(args_str.iter().any(|a| a == "--enforce-webrtc-ip-permission-check"));
        assert!(args_str.iter().any(|a| a == "--disable-quic"));
        assert!(args_str.iter().any(|a| a.starts_with("--user-data-dir=")));
        assert!(args_str.iter().any(|a| a == "--lang=en-US"));
        assert!(args_str.iter().any(|a| a == "https://claude.ai/"));
        assert_eq!(spec.env, vec![("TZ".to_string(), "Asia/Tokyo".to_string())]);

        // ZERO credentials/tokens in argv or env!
        for a in &args_str {
            assert!(!a.contains("Bearer"), "credentials must never appear in argv");
            assert!(!a.contains('@'), "proxy credentials must never appear in argv: {a}");
        }

        // Non-loopback proxy address MUST be rejected fail-closed.
        assert!(build_browser_launch_spec(&browser, &user_data, "192.168.1.5:8080", &profile).is_err());
    }

    #[test]
    fn browser_detection_and_capabilities_respect_platform_gate() {
        let caps = get_capabilities();
        assert_eq!(caps.supported, is_supported_platform());
        if caps.supported {
            assert!(caps.reason.is_none());
            // Every detected browser must point to an existing absolute local file.
            for b in &caps.browsers {
                let p = Path::new(&b.path);
                assert!(p.is_absolute(), "detected path must be absolute: {}", b.path);
                assert!(p.is_file(), "detected browser must exist: {}", b.path);
            }
        } else {
            assert!(caps.browsers.is_empty());
            assert_eq!(
                caps.reason.as_deref(),
                Some(UNSUPPORTED_PLATFORM_ERR)
            );
        }
    }
}
