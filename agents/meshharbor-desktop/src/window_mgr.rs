// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-proof Two-Tier Tray Window Lifecycle Coordinator for `"main"`.
//!
//! Architecture (Pillar 1 — Tier 0 Silent Boot, Tier 1 Warm Hide, Tier 2 Safe Eviction):
//! - **Tier 0 Silent Boot**: `tauri.conf.json` declares `"windows": []`. Silent
//!   autostart (`StartupAction::Tray`) spawns **0 WebView2 / WKWebView / WebKitGTK**
//!   processes. `"main"` is created lazily on the first [`request_show`].
//! - **Message-passing coordinator**: a single actor task owns a strictly monotonic,
//!   never-reset `(instance_id, lifecycle_gen)` pair and phase state machine
//!   (`Absent | Creating | AwaitingReady | Visible | Minimized | HiddenWarm |
//!   Destroying | CoolingDown`), eliminating the `WEBVIEW_VIS_GEN` ABA hazard and
//!   avoiding any global async mutex held across `run_on_main_thread`.
//! - **Tier 1 Warm Hide (0–90 s)**: closing `"main"` hides the embedded webview
//!   (dropping WebView2 memory target to `LOW` without calling `TrySuspend`) and
//!   keeps the window warm for instant reopen. Minimizing pauses JS and sets `LOW`
//!   but is NEVER eligible for Tier 2 eviction (preserving taskbar/Dock icons).
//! - **Tier 2 Safe Eviction (> 90 s closed-to-tray)**: guarded by
//!   `MESHHARBOR_DESKTOP_MAIN_EVICT` (default ON) and serialized [`LeaseKind`]
//!   leases (`NativeDialog`, `EditorDirty`, `EditorSaving`, `ExportActive`,
//!   `LoginInteractive`, `AccountTransition`, `FirstRunInteractive`,
//!   `ConsentFallback`). Both `win.destroy()` and `WebviewWindowBuilder::build()`
//!   execute strictly inside `app.run_on_main_thread(...)`, enforcing a `>= 150 ms`
//!   post-`WindowEvent::Destroyed` cooldown before recreating `"main"`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime, WebviewUrl, WebviewWindowBuilder};
use tokio::sync::{Notify, mpsc, oneshot};

pub const MAIN_LABEL: &str = "main";
/// Default warm-hide dwell before Tier 2 eviction of a closed-to-tray `"main"`.
pub const EVICT_DELAY: Duration = Duration::from_secs(90);
/// Native backing color for Dark theme (`#0E151A`, matches `darkTheme.colors.background`).
const DARK_GROUND_COLOR: tauri::window::Color = tauri::window::Color(0x0E, 0x15, 0x1A, 0xFF);
/// Native backing color for Light theme (`#F5F7F9`, matches `lightTheme.colors.background`).
const LIGHT_GROUND_COLOR: tauri::window::Color = tauri::window::Color(0xF5, 0xF7, 0xF9, 0xFF);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedWindowAppearance {
    canonical_mode: &'static str,
    background: tauri::window::Color,
    native_theme: Option<tauri::Theme>,
}

/// Detect whether the host OS currently prefers Dark Mode for applications.
#[cfg(target_os = "windows")]
fn os_prefers_dark_mode() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let sub: Vec<u16> =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
            .encode_utf16()
            .collect();
    let name: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
    let mut data: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: `sub` and `name` are NUL-terminated UTF-16 buffers that outlive the call;
    // `data` and `size` describe a live DWORD output buffer.
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    // `AppsUseLightTheme == 0` means dark mode; absent defaults to light.
    rc == 0 && data == 0
}

/// Detect whether macOS currently prefers Dark Mode (`AppleInterfaceStyle == "Dark"`).
#[cfg(target_os = "macos")]
fn os_prefers_dark_mode() -> bool {
    use std::ffi::{c_char, c_void};
    type CFStringRef = *const c_void;
    type CFPropertyListRef = *const c_void;
    type CFIndex = isize;
    type CFTypeID = usize;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFPreferencesCurrentApplication: CFStringRef;
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> CFStringRef;
        fn CFPreferencesCopyAppValue(
            key: CFStringRef,
            application_id: CFStringRef,
        ) -> CFPropertyListRef;
        fn CFGetTypeID(cf: *const c_void) -> CFTypeID;
        fn CFStringGetTypeID() -> CFTypeID;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: u32,
        ) -> u8;
        fn CFRelease(cf: *const c_void);
    }
    // SAFETY: Standard macOS CoreFoundation ABI. Every created/copied CF object
    // is null-checked and released before return; `CFGetTypeID` verifies the
    // value is a `CFString` before `CFStringGetCString` reads into `buf`.
    unsafe {
        let key = CFStringCreateWithCString(
            std::ptr::null(),
            c"AppleInterfaceStyle".as_ptr(),
            K_CF_STRING_ENCODING_UTF8,
        );
        if key.is_null() {
            return false;
        }
        let val = CFPreferencesCopyAppValue(key, kCFPreferencesCurrentApplication);
        CFRelease(key);
        if val.is_null() {
            return false;
        }
        let is_dark = if CFGetTypeID(val) == CFStringGetTypeID() {
            let mut buf = [0u8; 32];
            if CFStringGetCString(
                val,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            ) != 0
            {
                let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                std::str::from_utf8(&buf[..nul])
                    .is_ok_and(|s| s.trim().eq_ignore_ascii_case("dark"))
            } else {
                false
            }
        } else {
            false
        };
        CFRelease(val);
        is_dark
    }
}

/// Lightweight dark-theme hint on Linux/other Unix without blocking D-Bus I/O.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn os_prefers_dark_mode() -> bool {
    std::env::var("GTK_THEME").ok().is_some_and(|v| {
        let lower = v.to_ascii_lowercase();
        lower.ends_with(":dark") || lower.ends_with("-dark")
    })
}

fn resolve_window_appearance_with(
    mode: &str,
    os_dark: impl FnOnce() -> bool,
) -> ResolvedWindowAppearance {
    let canonical = meshharbor_node_core::desktop_state::parse_ui_appearance(mode)
        .unwrap_or(meshharbor_node_core::desktop_state::DEFAULT_UI_APPEARANCE);
    match canonical {
        "dark" => ResolvedWindowAppearance {
            canonical_mode: "dark",
            background: DARK_GROUND_COLOR,
            native_theme: Some(tauri::Theme::Dark),
        },
        "light" => ResolvedWindowAppearance {
            canonical_mode: "light",
            background: LIGHT_GROUND_COLOR,
            native_theme: Some(tauri::Theme::Light),
        },
        _ => ResolvedWindowAppearance {
            canonical_mode: "system",
            background: if os_dark() {
                DARK_GROUND_COLOR
            } else {
                LIGHT_GROUND_COLOR
            },
            native_theme: None,
        },
    }
}

fn resolve_window_appearance(mode: &str) -> ResolvedWindowAppearance {
    resolve_window_appearance_with(mode, os_prefers_dark_mode)
}

/// Update the live `"main"` window's native backing background color and OS
/// window theme on the main thread so switching light/dark/system never
/// flashes mismatched backing surfaces or Windows titlebars.
pub(crate) fn apply_main_window_appearance<R: Runtime>(app: &AppHandle<R>, mode: &str) {
    let appearance = resolve_window_appearance(mode);
    let app_main = app.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(window) = app_main.get_webview_window(MAIN_LABEL) else {
            return;
        };
        let _ = window.set_background_color(Some(appearance.background));
        let _ = window.set_theme(appearance.native_theme);
    });
}
/// Post-`WindowEvent::Destroyed` cooldown (`>= 150 ms`) before `"main"` can be
/// recreated with `WebviewWindowBuilder::build()` — prevents duplicate-label and
/// WebView2/WKWebView teardown races (`0xc0000005`).
pub const DESTROY_COOLDOWN: Duration = Duration::from_millis(180);
/// Watchdog fallback so `"main"` still reveals if frontend boot never invokes
/// `cmd_window_ready`.
pub const READY_FALLBACK_TIMEOUT: Duration = Duration::from_millis(2500);
/// Safety watchdog if an OS window destroy never delivers `WindowEvent::Destroyed`.
const DESTROY_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MainPhase {
    Absent = 0,
    Creating = 1,
    AwaitingReady = 2,
    Visible = 3,
    Minimized = 4,
    HiddenWarm = 5,
    Destroying = 6,
    CoolingDown = 7,
}

impl MainPhase {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Absent,
            1 => Self::Creating,
            2 => Self::AwaitingReady,
            3 => Self::Visible,
            4 => Self::Minimized,
            5 => Self::HiddenWarm,
            6 => Self::Destroying,
            7 => Self::CoolingDown,
            _ => Self::Absent,
        }
    }
}

static MAIN_PHASE_ATOMIC: AtomicU8 = AtomicU8::new(MainPhase::Absent as u8);
static CURRENT_INSTANCE_ID_ATOMIC: AtomicU64 = AtomicU64::new(0);
static LEASE_WAKE: Notify = Notify::const_new();

fn set_phase_mirror(phase: MainPhase, instance_id: u64) {
    CURRENT_INSTANCE_ID_ATOMIC.store(instance_id, Ordering::Release);
    MAIN_PHASE_ATOMIC.store(phase as u8, Ordering::Release);
}

pub fn current_phase() -> MainPhase {
    MainPhase::from_u8(MAIN_PHASE_ATOMIC.load(Ordering::Acquire))
}

pub fn current_instance_id() -> u64 {
    CURRENT_INSTANCE_ID_ATOMIC.load(Ordering::Acquire)
}

/// Authoritative hidden state derived atomically from coordinator phase:
/// `Visible => false`; ALL other states (`Absent`, `Creating`, `AwaitingReady`,
/// `Minimized`, `HiddenWarm`, `Destroying`, `CoolingDown`) => `true`.
pub fn is_main_window_hidden() -> bool {
    current_phase() != MainPhase::Visible
}

/// Kill switch for Tier 2 `"main"` eviction (`MESHHARBOR_DESKTOP_MAIN_EVICT`).
/// Defaults to ON; `"0"`, `"false"`, or `"off"` (case-insensitive) disables it.
pub fn eviction_enabled() -> bool {
    eviction_enabled_from_env(std::env::var("MESHHARBOR_DESKTOP_MAIN_EVICT").ok().as_deref())
}

fn eviction_enabled_from_env(raw: Option<&str>) -> bool {
    match raw.map(str::trim) {
        Some(v)
            if v.eq_ignore_ascii_case("0")
                || v.eq_ignore_ascii_case("false")
                || v.eq_ignore_ascii_case("off") =>
        {
            false
        }
        _ => true,
    }
}

// ─── Serialized Lifecycle Leases ───────────────────────────────────────────

/// Reasons Tier 2 eviction of `"main"` must be deferred until safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseKind {
    NativeDialog,
    EditorDirty,
    EditorSaving,
    ExportActive,
    LoginInteractive,
    AccountTransition,
    FirstRunInteractive,
    ConsentFallback,
    VpnDraftDirty,
    SettingsDraftDirty,
    SshSessionActive,
    QuickDropActive,
    NativeViewerActive,
    PendingDialog,
}

impl LeaseKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "native_dialog" | "nativedialog" => Some(Self::NativeDialog),
            "editor_dirty" | "editordirty" => Some(Self::EditorDirty),
            "editor_saving" | "editorsaving" => Some(Self::EditorSaving),
            "export_active" | "exportactive" => Some(Self::ExportActive),
            "login_interactive" | "logininteractive" => Some(Self::LoginInteractive),
            "account_transition" | "accounttransition" => Some(Self::AccountTransition),
            "first_run_interactive" | "firstruninteractive" => Some(Self::FirstRunInteractive),
            "consent_fallback" | "consentfallback" => Some(Self::ConsentFallback),
            "vpn_draft_dirty" | "vpndraftdirty" => Some(Self::VpnDraftDirty),
            "settings_draft_dirty" | "settingsdraftdirty" => Some(Self::SettingsDraftDirty),
            "ssh_session_active" | "sshsessionactive" => Some(Self::SshSessionActive),
            "quick_drop_active" | "quickdropactive" => Some(Self::QuickDropActive),
            "native_viewer_active" | "nativevieweractive" => Some(Self::NativeViewerActive),
            "pending_dialog" | "pendingdialog" => Some(Self::PendingDialog),
            _ => None,
        }
    }
}

#[derive(Default)]
struct LeaseTable {
    next_id: u64,
    /// Rust-owned leases keyed by unique monotonic lease ID.
    rust_leases: HashMap<u64, LeaseKind>,
    /// Frontend-reported leases scoped to `(instance_id, doc_gen, kind)` so
    /// neither a destroyed webview nor an in-place document reload can leak
    /// stale leases across generations.
    client_leases: HashSet<(u64, u64, LeaseKind)>,
    /// Latest confirmed document generation per `"main"` `instance_id`.
    active_doc_gen: HashMap<u64, u64>,
    /// Monotonic document-generation allocator per `"main"` `instance_id` so
    /// in-place reloads never reuse a prior document generation (`N-P1-03`).
    next_doc_gen: HashMap<u64, u64>,
}

/// Allocate a strictly monotonic `doc_gen` for `instance_id` so reloads inside
/// an existing WebView never reuse `doc_gen = 1` leases (`N-P1-03`).
pub fn allocate_doc_gen(instance_id: u64) -> u64 {
    let mut tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let entry = tbl.next_doc_gen.entry(instance_id).or_insert(0);
    *entry = entry.saturating_add(1).max(1);
    *entry
}

static LEASE_TABLE: LazyLock<Mutex<LeaseTable>> = LazyLock::new(|| Mutex::new(LeaseTable::default()));

/// RAII handle for a Rust-owned lifecycle lease. Automatically releases on `Drop`.
#[derive(Debug)]
pub struct LeaseGuard {
    id: u64,
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if self.id != 0 {
            release_lease(self.id);
        }
    }
}

/// Acquire a Rust-owned lifecycle lease (e.g., `NativeDialog`, `ExportActive`,
/// `AccountTransition`, `EditorSaving`, `ConsentFallback`).
pub fn acquire_lease(kind: LeaseKind) -> LeaseGuard {
    let id = {
        let mut tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        tbl.next_id = tbl.next_id.saturating_add(1).max(1);
        let id = tbl.next_id;
        tbl.rust_leases.insert(id, kind);
        id
    };
    LEASE_WAKE.notify_one();
    LeaseGuard { id }
}

/// Release a previously acquired Rust-owned lease ID.
pub fn release_lease(id: u64) {
    let removed = {
        let mut tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        tbl.rust_leases.remove(&id).is_some()
    };
    if removed {
        LEASE_WAKE.notify_one();
    }
}

/// Set or clear a frontend-reported lifecycle lease bound to `(instance_id, doc_gen)`.
pub fn set_client_lease(
    kind: LeaseKind,
    active: bool,
    instance_id: Option<u64>,
    doc_gen: Option<u64>,
) {
    let effective_instance = instance_id.unwrap_or_else(current_instance_id);
    if effective_instance == 0 && active {
        return;
    }
    let effective_doc = doc_gen.unwrap_or(0);
    let changed = {
        let mut tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        if active {
            if doc_gen.is_some()
                && tbl
                    .active_doc_gen
                    .get(&effective_instance)
                    .is_some_and(|&cur| effective_doc < cur)
            {
                return;
            }
            tbl.client_leases
                .insert((effective_instance, effective_doc, kind))
        } else if instance_id.is_some() && doc_gen.is_some() {
            tbl.client_leases
                .remove(&(effective_instance, effective_doc, kind))
        } else if instance_id.is_some() {
            let before = tbl.client_leases.len();
            tbl.client_leases
                .retain(|&(inst, _, k)| !(inst == effective_instance && k == kind));
            tbl.client_leases.len() != before
        } else {
            let before = tbl.client_leases.len();
            tbl.client_leases.retain(|&(_, _, k)| k != kind);
            tbl.client_leases.len() != before
        }
    };
    if changed {
        LEASE_WAKE.notify_one();
    }
}

/// Retire all frontend-reported leases belonging to superseded documents within
/// `instance_id` (e.g., after an in-place page reload), preserving both
/// Rust-owned leases and any leases already acquired by `doc_gen`.
pub fn retire_prior_document_leases(instance_id: u64, doc_gen: u64) {
    if instance_id == 0 || doc_gen == 0 {
        return;
    }
    let changed = {
        let mut tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        let entry = tbl.active_doc_gen.entry(instance_id).or_insert(0);
        if doc_gen > *entry {
            *entry = doc_gen;
        }
        let active_gen = *entry;
        let before = tbl.client_leases.len();
        tbl.client_leases
            .retain(|&(inst, dg, _)| inst != instance_id || dg == active_gen);
        tbl.client_leases.len() != before
    };
    if changed {
        LEASE_WAKE.notify_one();
    }
}

/// Drop all frontend-reported leases belonging to a destroyed `"main"` instance.
pub fn clear_client_leases_for(instance_id: u64) {
    let changed = {
        let mut tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        tbl.active_doc_gen.remove(&instance_id);
        tbl.next_doc_gen.remove(&instance_id);
        let before = tbl.client_leases.len();
        tbl.client_leases.retain(|&(inst, _, _)| inst != instance_id);
        tbl.client_leases.len() != before
    };
    if changed {
        LEASE_WAKE.notify_one();
    }
}

/// Whether ANY eviction-blocking lease is currently held for `current_instance_id`.
pub fn has_active_leases(current_instance_id: u64) -> bool {
    let has_table_lease = {
        let tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
        !tbl.rust_leases.is_empty()
            || tbl
                .client_leases
                .iter()
                .any(|&(inst, _, _)| inst == current_instance_id)
    };
    if has_table_lease {
        return true;
    }
    // Belt-and-suspenders guard for active auth transitions coordinated in commands.rs.
    crate::commands::is_sign_out_in_progress() || crate::commands::active_auth_operation().is_some()
}

#[cfg(test)]
fn has_table_leases_only(current_instance_id: u64) -> bool {
    let tbl = LEASE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    !tbl.rust_leases.is_empty()
        || tbl
            .client_leases
            .iter()
            .any(|&(inst, _, _)| inst == current_instance_id)
}

// ─── Typed OpenIntent & Queued Actionable Payloads ─────────────────────────

/// Actionable payload queued across cold/warm `"main"` opens and replayed
/// deterministically once `cmd_window_ready` fires (or immediately if warm).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionPayload {
    OpenManageProfiles,
    UpdateCheckResult {
        payload: serde_json::Value,
    },
    RecordingError {
        wire_error: String,
    },
    ProfileRequiresSignin {
        profile_id: Option<String>,
        server_url: Option<String>,
    },
    ConsentFallback,
}

/// Typed intent passed to [`request_show`] by every caller that previously
/// called `app.get_webview_window("main")` directly.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenIntent {
    /// Optional SPA hash path (e.g. `"/overview"`, `"/vpn"`, `"/onboarding?focus=join"`).
    /// `None` preserves the current/last route without clobbering it.
    pub route: Option<String>,
    /// Optional actionable payload to deliver once `"main"` is ready.
    pub action: Option<ActionPayload>,
}

impl OpenIntent {
    /// Raise and focus `"main"` preserving its last/current route.
    pub fn raise() -> Self {
        Self::default()
    }

    /// Open `"main"` on an explicit SPA route (normalized to `/...`).
    pub fn route(path: impl Into<String>) -> Self {
        Self {
            route: sanitize_route(&path.into()),
            action: None,
        }
    }

    /// Second-instance or startup helper: open on `Some(view)` or raise as-is on `None`.
    pub fn show_or_route(view: Option<String>) -> Self {
        match view {
            Some(v) => Self::route(format!("/{v}")),
            None => Self::raise(),
        }
    }

    /// Open `"main"` and trigger the Manage Profiles modal cleanly even on cold boot.
    pub fn open_manage_profiles() -> Self {
        Self {
            route: None,
            action: Some(ActionPayload::OpenManageProfiles),
        }
    }

    /// Open `"main"` on `/overview` and replay a tray-initiated update check result.
    pub fn update_check_result(payload: serde_json::Value) -> Self {
        Self {
            route: Some("/overview".to_string()),
            action: Some(ActionPayload::UpdateCheckResult { payload }),
        }
    }

    /// Open `"main"` on `/recordings` and replay a tray recording toggle refusal.
    pub fn recording_error(wire_error: String) -> Self {
        Self {
            route: Some("/recordings".to_string()),
            action: Some(ActionPayload::RecordingError { wire_error }),
        }
    }

    /// Open `"main"` after a tray profile switch requires browser sign-in.
    pub fn profile_requires_signin(profile_id: Option<String>, server_url: Option<String>) -> Self {
        Self {
            route: Some("/overview".to_string()),
            action: Some(ActionPayload::ProfileRequiresSignin {
                profile_id,
                server_url,
            }),
        }
    }

    /// Cold-main fallback when the dedicated consent panel could not be created.
    pub fn consent_fallback() -> Self {
        Self {
            route: None,
            action: Some(ActionPayload::ConsentFallback),
        }
    }
}

/// Structured envelope delivered to `front/app.js` both as the return value of
/// `cmd_window_ready` and over `"meshharbor:window-intent"` when warm.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct WindowIntentDelivery {
    pub instance_id: u64,
    pub state_revision: u64,
    pub route: Option<String>,
    pub actions: Vec<ActionPayload>,
}

const ALLOWED_VIEWS: &[&str] = &[
    "overview",
    "devices",
    "sharing",
    "gpu",
    "vpn",
    "account",
    "quickdrop",
    "clipboard",
    "forwards",
    "alerts",
    "ssh",
    "public-ingress",
    "network",
    "recordings",
    "settings",
    "onboarding",
    "welcome",
];

/// Sanitize a SPA route path (such as `"/vpn"`, `"overview"`, `"/onboarding?focus=join"`).
/// Rejects control characters, scripts, and unknown views; always returns `"/<view>[?<query>]"`.
pub fn sanitize_route(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('#');
    let without_slash = trimmed.strip_prefix('/').unwrap_or(trimmed);
    if without_slash.is_empty() || without_slash.chars().any(char::is_control) {
        return None;
    }
    let (view, query) = match without_slash.split_once('?') {
        Some((v, q)) => (v, Some(q)),
        None => (without_slash, None),
    };
    if !ALLOWED_VIEWS.contains(&view) {
        return None;
    }
    if let Some(q) = query {
        // Keep query strictly URL-safe (no quotes/angle brackets/whitespace).
        if q.len() > 256
            || !q.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '=' | '&' | '-' | '_' | '.' | '%' | '+' | ':' | '/')
            })
        {
            return Some(format!("/{view}"));
        }
        if q.is_empty() {
            return Some(format!("/{view}"));
        }
        Some(format!("/{view}?{q}"))
    } else {
        Some(format!("/{view}"))
    }
}

// ─── Pure Core State Machine (exhaustively unit-testable) ──────────────────

const MAX_QUEUED_ACTIONS: usize = 16;

#[derive(Debug, Clone, PartialEq)]
enum CoordEffect {
    BuildMain {
        instance_id: u64,
        route: String,
    },
    ArmReadyFallback {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    RevealOnly {
        instance_id: u64,
    },
    RevealAndDeliver {
        delivery: WindowIntentDelivery,
    },
    FocusAndDeliver {
        delivery: WindowIntentDelivery,
    },
    ArmEvictTimer {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    DestroyMain {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    ArmCooldownTimer {
        lifecycle_gen: u64,
    },
    ClearClientLeases {
        instance_id: u64,
    },
    RetirePriorDocumentLeases {
        instance_id: u64,
        doc_gen: u64,
    },
}

#[derive(Debug)]
struct CoreStateMachine {
    phase: MainPhase,
    /// Strictly monotonic across the entire process lifetime; never reset.
    instance_id: u64,
    /// Strictly monotonic across every phase transition; never reset.
    lifecycle_gen: u64,
    /// Strictly monotonic revision bumped on every intent / action enqueue.
    state_revision: u64,
    /// True ONLY once the current `"main"` document has installed its JS
    /// listeners and completed `cmd_window_ready`. Native visibility via the
    /// ready-fallback watchdog reveals the window WITHOUT setting `js_ready`,
    /// preserving queued routes and actions until JS is actually ready.
    js_ready: bool,
    /// Last sanitized route visited or explicitly requested.
    last_route: String,
    /// Explicit route waiting to be applied on cold ready (cleared after delivery).
    pending_route: Option<String>,
    /// Queued actionable payloads awaiting delivery to `"main"`.
    queued_actions: VecDeque<ActionPayload>,
    /// Set when `request_show` arrives during `Destroying` or `CoolingDown`.
    reopen_after_cooldown: bool,
    /// Set when the 90 s eviction timer fired while a lease was held so clearing
    /// the last lease re-arms eviction cleanly.
    eviction_deferred_by_lease: bool,
}

impl Default for CoreStateMachine {
    fn default() -> Self {
        Self {
            phase: MainPhase::Absent,
            instance_id: 0,
            lifecycle_gen: 0,
            state_revision: 0,
            js_ready: false,
            last_route: "/overview".to_string(),
            pending_route: None,
            queued_actions: VecDeque::new(),
            reopen_after_cooldown: false,
            eviction_deferred_by_lease: false,
        }
    }
}

impl CoreStateMachine {
    fn bump_gen(&mut self) -> u64 {
        self.lifecycle_gen = self.lifecycle_gen.saturating_add(1);
        self.lifecycle_gen
    }

    fn effective_cold_route(&self) -> String {
        if let Some(ref route) = self.pending_route {
            return route.clone();
        }
        // If the user finished the first-run tour before eviction, avoid reopening
        // onto `/welcome` on a plain raise.
        if self.last_route == "/welcome"
            && meshharbor_node_core::desktop_state::load().first_run_done
        {
            return "/overview".to_string();
        }
        self.last_route.clone()
    }

    fn enqueue_intent(&mut self, intent: OpenIntent) {
        self.state_revision = self.state_revision.saturating_add(1);
        if let Some(route) = intent.route.and_then(|r| sanitize_route(&r)) {
            self.last_route = route.clone();
            self.pending_route = Some(route);
        }
        if let Some(action) = intent.action {
            // Coalesce idempotent/latest-wins actions so rapid clicks stay bounded.
            match &action {
                ActionPayload::OpenManageProfiles => {
                    self.queued_actions
                        .retain(|a| !matches!(a, ActionPayload::OpenManageProfiles));
                }
                ActionPayload::UpdateCheckResult { .. } => {
                    self.queued_actions
                        .retain(|a| !matches!(a, ActionPayload::UpdateCheckResult { .. }));
                }
                ActionPayload::RecordingError { .. } => {
                    self.queued_actions
                        .retain(|a| !matches!(a, ActionPayload::RecordingError { .. }));
                }
                ActionPayload::ProfileRequiresSignin { .. } => {
                    self.queued_actions
                        .retain(|a| !matches!(a, ActionPayload::ProfileRequiresSignin { .. }));
                }
                ActionPayload::ConsentFallback => {
                    self.queued_actions
                        .retain(|a| !matches!(a, ActionPayload::ConsentFallback));
                }
            }
            if self.queued_actions.len() >= MAX_QUEUED_ACTIONS {
                self.queued_actions.pop_front();
            }
            self.queued_actions.push_back(action);
        }
    }

    fn take_delivery(&mut self) -> WindowIntentDelivery {
        WindowIntentDelivery {
            instance_id: self.instance_id,
            state_revision: self.state_revision,
            route: self.pending_route.take(),
            actions: self.queued_actions.drain(..).collect(),
        }
    }

    fn action_variant_matches(a: &ActionPayload, b: &ActionPayload) -> bool {
        std::mem::discriminant(a) == std::mem::discriminant(b)
    }

    /// Requeue an undelivered `WindowIntentDelivery` (on missing window, scheduling
    /// failure, or `emit_to` error) without clobbering newer intents already queued.
    fn requeue_delivery(&mut self, delivery: WindowIntentDelivery) {
        if let Some(route) = delivery.route
            && self.pending_route.is_none()
        {
            if let Some(clean) = sanitize_route(&route) {
                self.pending_route = Some(clean);
            }
        }
        for action in delivery.actions.into_iter().rev() {
            let superseded = self
                .queued_actions
                .iter()
                .any(|newer| Self::action_variant_matches(newer, &action));
            if !superseded {
                if self.queued_actions.len() >= MAX_QUEUED_ACTIONS {
                    self.queued_actions.pop_back();
                }
                self.queued_actions.push_front(action);
            }
        }
    }

    fn on_delivery_failed(
        &mut self,
        instance_id: u64,
        delivery: WindowIntentDelivery,
        window_missing: bool,
    ) -> Vec<CoordEffect> {
        if self.instance_id != instance_id {
            return Vec::new();
        }
        self.requeue_delivery(delivery);
        if window_missing {
            return self.on_window_missing(instance_id);
        }
        // Main-thread dispatch/emit failed while window exists: mark JS unready so
        // the next ready notification or show retries delivery cleanly.
        self.js_ready = false;
        Vec::new()
    }

    fn on_report_route(&mut self, raw_route: &str) {
        if let Some(clean) = sanitize_route(raw_route) {
            self.last_route = clean;
        }
    }

    fn on_request_show(&mut self, intent: OpenIntent) -> Vec<CoordEffect> {
        self.enqueue_intent(intent);
        self.eviction_deferred_by_lease = false;
        match self.phase {
            MainPhase::Absent => {
                self.instance_id = self.instance_id.saturating_add(1);
                self.js_ready = false;
                self.bump_gen();
                self.phase = MainPhase::Creating;
                let route = self.effective_cold_route();
                vec![CoordEffect::BuildMain {
                    instance_id: self.instance_id,
                    route,
                }]
            }
            MainPhase::Creating | MainPhase::AwaitingReady => {
                // Intent & queued payloads stay buffered until `on_window_ready`.
                Vec::new()
            }
            MainPhase::Visible => {
                if self.js_ready {
                    let delivery = self.take_delivery();
                    vec![CoordEffect::FocusAndDeliver { delivery }]
                } else {
                    // Window was revealed natively by the watchdog before JS finished
                    // wiring listeners: focus the window, keep route/actions queued.
                    vec![CoordEffect::RevealOnly {
                        instance_id: self.instance_id,
                    }]
                }
            }
            MainPhase::Minimized | MainPhase::HiddenWarm => {
                self.bump_gen();
                self.phase = MainPhase::Visible;
                if self.js_ready {
                    let delivery = self.take_delivery();
                    vec![CoordEffect::RevealAndDeliver { delivery }]
                } else {
                    vec![CoordEffect::RevealOnly {
                        instance_id: self.instance_id,
                    }]
                }
            }
            MainPhase::Destroying | MainPhase::CoolingDown => {
                // Never build while destroying or cooling down; reopen cleanly once
                // the post-Destroyed cooldown elapses (or immediately if aborted by lease).
                self.reopen_after_cooldown = true;
                Vec::new()
            }
        }
    }

    fn on_build_finished(&mut self, instance_id: u64, ok: bool) -> Vec<CoordEffect> {
        if self.phase != MainPhase::Creating || self.instance_id != instance_id {
            return Vec::new();
        }
        if ok {
            let lgen = self.bump_gen();
            self.phase = MainPhase::AwaitingReady;
            vec![CoordEffect::ArmReadyFallback {
                instance_id,
                lifecycle_gen: lgen,
            }]
        } else {
            self.bump_gen();
            self.phase = MainPhase::Absent;
            self.js_ready = false;
            Vec::new()
        }
    }

    fn on_window_ready(
        &mut self,
        reported_instance_id: Option<u64>,
        doc_gen: Option<u64>,
    ) -> (WindowIntentDelivery, Vec<CoordEffect>) {
        if let Some(id) = reported_instance_id
            && id != self.instance_id
        {
            return (WindowIntentDelivery::default(), Vec::new());
        }
        let mut effects = Vec::new();
        if let Some(dg) = doc_gen.filter(|&g| g > 0)
            && self.instance_id > 0
            && matches!(
                self.phase,
                MainPhase::AwaitingReady | MainPhase::Creating | MainPhase::Visible
            )
        {
            effects.push(CoordEffect::RetirePriorDocumentLeases {
                instance_id: self.instance_id,
                doc_gen: dg,
            });
        }
        match self.phase {
            MainPhase::AwaitingReady | MainPhase::Creating => {
                self.bump_gen();
                self.phase = MainPhase::Visible;
                self.js_ready = true;
                let delivery = self.take_delivery();
                let inst = self.instance_id;
                effects.push(CoordEffect::RevealOnly { instance_id: inst });
                (delivery, effects)
            }
            MainPhase::Visible => {
                // Page reload, late ready after watchdog reveal, or duplicate ready:
                // mark JS ready, retire any superseded-document leases, and drain
                // queued routes/actions without hiding or flickering.
                self.js_ready = true;
                let delivery = self.take_delivery();
                (delivery, effects)
            }
            MainPhase::HiddenWarm | MainPhase::Minimized => {
                // N-P1-01: window was hidden/minimized before its first JS-ready
                // notification (or reloaded while hidden). Mark `js_ready = true`
                // and retire prior-document leases, while RETAINING pending route
                // and queued actions until the window is reopened or restored.
                self.js_ready = true;
                if let Some(dg) = doc_gen.filter(|&g| g > 0)
                    && self.instance_id > 0
                {
                    effects.push(CoordEffect::RetirePriorDocumentLeases {
                        instance_id: self.instance_id,
                        doc_gen: dg,
                    });
                }
                (
                    WindowIntentDelivery {
                        instance_id: self.instance_id,
                        state_revision: 0,
                        route: None,
                        actions: Vec::new(),
                    },
                    effects,
                )
            }
            _ => (WindowIntentDelivery::default(), effects),
        }
    }

    fn on_ready_fallback_timeout(
        &mut self,
        instance_id: u64,
        lifecycle_gen: u64,
    ) -> Vec<CoordEffect> {
        if self.phase != MainPhase::AwaitingReady
            || self.instance_id != instance_id
            || self.lifecycle_gen != lifecycle_gen
        {
            return Vec::new();
        }
        self.bump_gen();
        self.phase = MainPhase::Visible;
        // Reveal natively so the user isn't stuck staring at no window, but DO NOT
        // consume `pending_route` / `queued_actions` until `cmd_window_ready` confirms
        // JS listeners are installed!
        vec![CoordEffect::RevealOnly { instance_id }]
    }

    fn on_close_requested(&mut self, evict_enabled: bool) -> Vec<CoordEffect> {
        match self.phase {
            MainPhase::Visible
            | MainPhase::Minimized
            | MainPhase::AwaitingReady
            | MainPhase::Creating
            | MainPhase::HiddenWarm => {
                let lgen = self.bump_gen();
                self.phase = MainPhase::HiddenWarm;
                self.eviction_deferred_by_lease = false;
                if evict_enabled {
                    vec![CoordEffect::ArmEvictTimer {
                        instance_id: self.instance_id,
                        lifecycle_gen: lgen,
                    }]
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    /// Minimizing pauses JS and sets WebView2 LOW memory target, but is NEVER
    /// eligible for Tier 2 eviction (keeps the OS taskbar/Dock icon intact).
    fn on_minimized(&mut self) -> Vec<CoordEffect> {
        match self.phase {
            MainPhase::Visible | MainPhase::AwaitingReady => {
                self.bump_gen();
                self.phase = MainPhase::Minimized;
                self.eviction_deferred_by_lease = false;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_restored(&mut self) -> Vec<CoordEffect> {
        match self.phase {
            MainPhase::Minimized | MainPhase::HiddenWarm => {
                self.bump_gen();
                self.phase = MainPhase::Visible;
                self.eviction_deferred_by_lease = false;
                if self.js_ready
                    && (self.pending_route.is_some() || !self.queued_actions.is_empty())
                {
                    let delivery = self.take_delivery();
                    return vec![CoordEffect::FocusAndDeliver { delivery }];
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn on_evict_timer(
        &mut self,
        timer_instance_id: u64,
        timer_gen: u64,
        evict_enabled: bool,
        lease_held: bool,
    ) -> Vec<CoordEffect> {
        if !evict_enabled
            || self.phase != MainPhase::HiddenWarm
            || self.instance_id != timer_instance_id
            || self.lifecycle_gen != timer_gen
            || self.reopen_after_cooldown
        {
            return Vec::new();
        }
        if lease_held {
            self.eviction_deferred_by_lease = true;
            return Vec::new();
        }
        let lgen = self.bump_gen();
        self.phase = MainPhase::Destroying;
        self.eviction_deferred_by_lease = false;
        vec![CoordEffect::DestroyMain {
            instance_id: self.instance_id,
            lifecycle_gen: lgen,
        }]
    }

    fn on_leases_changed(&mut self, evict_enabled: bool, lease_held: bool) -> Vec<CoordEffect> {
        if !lease_held
            && self.eviction_deferred_by_lease
            && self.phase == MainPhase::HiddenWarm
            && evict_enabled
        {
            self.eviction_deferred_by_lease = false;
            let lgen = self.bump_gen();
            return vec![CoordEffect::ArmEvictTimer {
                instance_id: self.instance_id,
                lifecycle_gen: lgen,
            }];
        }
        Vec::new()
    }

    fn on_destroyed(&mut self) -> Vec<CoordEffect> {
        if self.phase == MainPhase::Absent || self.phase == MainPhase::CoolingDown {
            return Vec::new();
        }
        let dead_instance = self.instance_id;
        let lgen = self.bump_gen();
        self.phase = MainPhase::CoolingDown;
        self.js_ready = false;
        self.eviction_deferred_by_lease = false;
        vec![
            CoordEffect::ClearClientLeases {
                instance_id: dead_instance,
            },
            CoordEffect::ArmCooldownTimer { lifecycle_gen: lgen },
        ]
    }

    fn on_window_missing(&mut self, expected_instance_id: u64) -> Vec<CoordEffect> {
        if self.instance_id != expected_instance_id {
            return Vec::new();
        }
        if matches!(
            self.phase,
            MainPhase::Visible | MainPhase::Minimized | MainPhase::HiddenWarm | MainPhase::AwaitingReady
        ) {
            let dead = self.instance_id;
            self.instance_id = self.instance_id.saturating_add(1);
            self.js_ready = false;
            self.bump_gen();
            self.phase = MainPhase::Creating;
            let route = self.effective_cold_route();
            return vec![
                CoordEffect::ClearClientLeases { instance_id: dead },
                CoordEffect::BuildMain {
                    instance_id: self.instance_id,
                    route,
                },
            ];
        }
        Vec::new()
    }

    fn on_destroy_aborted_by_lease(
        &mut self,
        instance_id: u64,
        lifecycle_gen: u64,
        evict_enabled: bool,
        lease_held: bool,
    ) -> Vec<CoordEffect> {
        if self.phase != MainPhase::Destroying
            || self.instance_id != instance_id
            || self.lifecycle_gen != lifecycle_gen
        {
            return Vec::new();
        }
        // P1-4: atomically consume any reopen request that arrived while `Destroying`
        // so it is never stranded when destruction is aborted by a lease.
        if self.reopen_after_cooldown {
            self.reopen_after_cooldown = false;
            self.eviction_deferred_by_lease = false;
            self.bump_gen();
            self.phase = MainPhase::Visible;
            if self.js_ready {
                let delivery = self.take_delivery();
                return vec![CoordEffect::RevealAndDeliver { delivery }];
            }
            return vec![CoordEffect::RevealOnly {
                instance_id: self.instance_id,
            }];
        }
        let lgen = self.bump_gen();
        self.phase = MainPhase::HiddenWarm;
        if lease_held {
            self.eviction_deferred_by_lease = true;
            Vec::new()
        } else {
            self.eviction_deferred_by_lease = false;
            if evict_enabled {
                vec![CoordEffect::ArmEvictTimer {
                    instance_id: self.instance_id,
                    lifecycle_gen: lgen,
                }]
            } else {
                Vec::new()
            }
        }
    }

    fn on_destroy_failed(
        &mut self,
        instance_id: u64,
        lifecycle_gen: u64,
        still_visible: bool,
        minimized: bool,
        evict_enabled: bool,
        lease_held: bool,
    ) -> Vec<CoordEffect> {
        if self.phase != MainPhase::Destroying
            || self.instance_id != instance_id
            || self.lifecycle_gen != lifecycle_gen
        {
            return Vec::new();
        }
        // Drain any reopen request queued while destruction was attempted so
        // the window is never stranded in `Destroying` with pending opens.
        if self.reopen_after_cooldown {
            self.reopen_after_cooldown = false;
            self.eviction_deferred_by_lease = false;
            self.bump_gen();
            self.phase = MainPhase::Visible;
            if self.js_ready {
                let delivery = self.take_delivery();
                return vec![CoordEffect::RevealAndDeliver { delivery }];
            }
            return vec![CoordEffect::RevealOnly {
                instance_id: self.instance_id,
            }];
        }
        if minimized {
            self.bump_gen();
            self.phase = MainPhase::Minimized;
            self.eviction_deferred_by_lease = false;
            return Vec::new();
        }
        if still_visible {
            self.bump_gen();
            self.phase = MainPhase::Visible;
            self.eviction_deferred_by_lease = false;
            return Vec::new();
        }
        let lgen = self.bump_gen();
        self.phase = MainPhase::HiddenWarm;
        if lease_held {
            self.eviction_deferred_by_lease = true;
            Vec::new()
        } else {
            self.eviction_deferred_by_lease = false;
            if evict_enabled {
                vec![CoordEffect::ArmEvictTimer {
                    instance_id: self.instance_id,
                    lifecycle_gen: lgen,
                }]
            } else {
                Vec::new()
            }
        }
    }

    fn on_destroy_watchdog(&mut self, instance_id: u64, lifecycle_gen: u64) -> Vec<CoordEffect> {
        if self.phase != MainPhase::Destroying
            || self.instance_id != instance_id
            || self.lifecycle_gen != lifecycle_gen
        {
            return Vec::new();
        }
        self.on_destroyed()
    }

    fn on_cooldown_elapsed(&mut self, cooldown_gen: u64) -> Vec<CoordEffect> {
        if self.phase != MainPhase::CoolingDown || self.lifecycle_gen != cooldown_gen {
            return Vec::new();
        }
        if self.reopen_after_cooldown {
            self.reopen_after_cooldown = false;
            self.instance_id = self.instance_id.saturating_add(1);
            self.js_ready = false;
            self.bump_gen();
            self.phase = MainPhase::Creating;
            let route = self.effective_cold_route();
            vec![CoordEffect::BuildMain {
                instance_id: self.instance_id,
                route,
            }]
        } else {
            self.bump_gen();
            self.phase = MainPhase::Absent;
            self.js_ready = false;
            Vec::new()
        }
    }
}

// ─── Coordinator Actor & Managed Tauri Handle ──────────────────────────────

enum CoordMsg {
    RequestShow(OpenIntent),
    BuildFinished {
        instance_id: u64,
        ok: bool,
    },
    WindowReady {
        instance_id: Option<u64>,
        doc_gen: Option<u64>,
        reply: oneshot::Sender<WindowIntentDelivery>,
    },
    ReadyFallbackTimeout {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    CloseRequested,
    Minimized,
    Restored,
    EvictTimer {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    Destroyed,
    DestroyAbortedByLease {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    DestroyFailed {
        instance_id: u64,
        lifecycle_gen: u64,
        visible: bool,
        minimized: bool,
    },
    DestroyWatchdog {
        instance_id: u64,
        lifecycle_gen: u64,
    },
    CooldownElapsed {
        lifecycle_gen: u64,
    },
    ReportRoute(String),
    WindowMissing {
        instance_id: u64,
    },
    DeliveryFailed {
        instance_id: u64,
        delivery: WindowIntentDelivery,
        window_missing: bool,
    },
}

/// Managed Tauri state handle (`app.manage(WindowMgr::start(...))`) for routing
/// all `"main"` window lifecycle events through the single coordinator actor.
pub struct WindowMgr<R: Runtime> {
    tx: mpsc::UnboundedSender<CoordMsg>,
    _runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> WindowMgr<R> {
    pub fn start(app: &AppHandle<R>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let app_handle = app.clone();
        let tx_loop = tx.clone();
        set_phase_mirror(MainPhase::Absent, 0);
        tauri::async_runtime::spawn(async move {
            run_coordinator_loop(app_handle, tx_loop, rx).await;
        });
        Self {
            tx,
            _runtime: PhantomData,
        }
    }
}

async fn run_coordinator_loop<R: Runtime>(
    app: AppHandle<R>,
    tx: mpsc::UnboundedSender<CoordMsg>,
    mut rx: mpsc::UnboundedReceiver<CoordMsg>,
) {
    let mut sm = CoreStateMachine::default();
    set_phase_mirror(sm.phase, sm.instance_id);

    loop {
        let effects = tokio::select! {
            maybe_msg = rx.recv() => {
                let Some(msg) = maybe_msg else {
                    break;
                };
                match msg {
                    CoordMsg::RequestShow(intent) => sm.on_request_show(intent),
                    CoordMsg::BuildFinished { instance_id, ok } => {
                        sm.on_build_finished(instance_id, ok)
                    }
                    CoordMsg::WindowReady {
                        instance_id,
                        doc_gen,
                        reply,
                    } => {
                        let (delivery, eff) = sm.on_window_ready(instance_id, doc_gen);
                        let _ = reply.send(delivery);
                        eff
                    }
                    CoordMsg::ReadyFallbackTimeout {
                        instance_id,
                        lifecycle_gen,
                    } => sm.on_ready_fallback_timeout(instance_id, lifecycle_gen),
                    CoordMsg::CloseRequested => sm.on_close_requested(eviction_enabled()),
                    CoordMsg::Minimized => sm.on_minimized(),
                    CoordMsg::Restored => sm.on_restored(),
                    CoordMsg::EvictTimer {
                        instance_id,
                        lifecycle_gen,
                    } => sm.on_evict_timer(
                        instance_id,
                        lifecycle_gen,
                        eviction_enabled(),
                        has_active_leases(sm.instance_id),
                    ),
                    CoordMsg::Destroyed => sm.on_destroyed(),
                    CoordMsg::DestroyAbortedByLease {
                        instance_id,
                        lifecycle_gen,
                    } => sm.on_destroy_aborted_by_lease(
                        instance_id,
                        lifecycle_gen,
                        eviction_enabled(),
                        has_active_leases(sm.instance_id),
                    ),
                    CoordMsg::DestroyFailed {
                        instance_id,
                        lifecycle_gen,
                        visible,
                        minimized,
                    } => sm.on_destroy_failed(
                        instance_id,
                        lifecycle_gen,
                        visible,
                        minimized,
                        eviction_enabled(),
                        has_active_leases(sm.instance_id),
                    ),
                    CoordMsg::DestroyWatchdog {
                        instance_id,
                        lifecycle_gen,
                    } => {
                        if let Some(win) = app.get_webview_window(MAIN_LABEL) {
                            let minimized = win.is_minimized().unwrap_or(false);
                            let visible = !minimized && win.is_visible().unwrap_or(false);
                            tracing::warn!(
                                instance_id,
                                visible,
                                minimized,
                                "window_mgr: destroy watchdog saw live main window; recovering from Destroying"
                            );
                            sm.on_destroy_failed(
                                instance_id,
                                lifecycle_gen,
                                visible,
                                minimized,
                                eviction_enabled(),
                                has_active_leases(sm.instance_id),
                            )
                        } else {
                            sm.on_destroy_watchdog(instance_id, lifecycle_gen)
                        }
                    }
                    CoordMsg::CooldownElapsed { lifecycle_gen } => {
                        sm.on_cooldown_elapsed(lifecycle_gen)
                    }
                    CoordMsg::ReportRoute(route) => {
                        sm.on_report_route(&route);
                        Vec::new()
                    }
                    CoordMsg::WindowMissing { instance_id } => sm.on_window_missing(instance_id),
                    CoordMsg::DeliveryFailed {
                        instance_id,
                        delivery,
                        window_missing,
                    } => sm.on_delivery_failed(instance_id, delivery, window_missing),
                }
            }
            _ = LEASE_WAKE.notified() => {
                sm.on_leases_changed(eviction_enabled(), has_active_leases(sm.instance_id))
            }
        };

        set_phase_mirror(sm.phase, sm.instance_id);
        for effect in effects {
            execute_effect(&app, &tx, effect);
        }
    }
}

fn execute_effect<R: Runtime>(
    app: &AppHandle<R>,
    tx: &mpsc::UnboundedSender<CoordMsg>,
    effect: CoordEffect,
) {
    match effect {
        CoordEffect::BuildMain { instance_id, route } => {
            let app_main = app.clone();
            let tx_main = tx.clone();
            let url_str = format!("index.html#{route}");
            tauri::async_runtime::spawn(async move {
                let appearance = tokio::task::spawn_blocking(|| {
                    let saved = meshharbor_node_core::desktop_state::ui_appearance();
                    resolve_window_appearance(&saved)
                })
                .await
                .unwrap_or_else(|_| resolve_window_appearance_with("system", || false));
                let init_script = format!(
                    "window.__MH_MAIN_INSTANCE_ID__ = {instance_id};\n\
window.__MH_INITIAL_APPEARANCE__ = \"{}\";\n\
(function(){{try{{var m=\"{}\";var t=(m==='dark'||m==='light')?m:(localStorage.getItem('meshharbor-theme')||(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'));var r=document.documentElement;if(r){{r.setAttribute('data-mh-theme',t);r.style.backgroundColor=t==='dark'?'#0E151A':'#F5F7F9';r.style.colorScheme=t;}}}}catch(_){{}}}})();",
                    appearance.canonical_mode, appearance.canonical_mode
                );
                let app_build = app_main.clone();
                let tx_build = tx_main.clone();
                let scheduled = app_main.run_on_main_thread(move || {
                    if app_build.get_webview_window(MAIN_LABEL).is_some() {
                        tracing::warn!(
                            instance_id,
                            "window_mgr: main window already present during build"
                        );
                        let _ = tx_build.send(CoordMsg::BuildFinished {
                            instance_id,
                            ok: true,
                        });
                        return;
                    }
                    let built = WebviewWindowBuilder::new(
                        &app_build,
                        MAIN_LABEL,
                        WebviewUrl::App(url_str.into()),
                    )
                    .title("MeshHarbor")
                    .inner_size(1100.0, 740.0)
                    .min_inner_size(640.0, 480.0)
                    .resizable(true)
                    .decorations(true)
                    .visible(false)
                    .background_color(appearance.background)
                    .theme(appearance.native_theme)
                    .initialization_script(init_script)
                    .build();
                    match built {
                        Ok(win) => {
                            #[cfg(target_os = "linux")]
                            crate::web_proxy::apply_to_webview_window(&win);
                            #[cfg(not(target_os = "linux"))]
                            let _ = win;
                            tracing::info!(instance_id, %route, "window_mgr: built main window lazily");
                            let _ = tx_build.send(CoordMsg::BuildFinished {
                                instance_id,
                                ok: true,
                            });
                        }
                        Err(err) => {
                            tracing::error!(instance_id, %err, "window_mgr: failed to build main window");
                            let _ = tx_build.send(CoordMsg::BuildFinished {
                                instance_id,
                                ok: false,
                            });
                        }
                    }
                });
                if let Err(err) = scheduled {
                    tracing::error!(instance_id, %err, "window_mgr: failed to schedule main window build");
                    let _ = tx_main.send(CoordMsg::BuildFinished {
                        instance_id,
                        ok: false,
                    });
                }
            });
        }
        CoordEffect::ArmReadyFallback {
            instance_id,
            lifecycle_gen,
        } => {
            let tx_timer = tx.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(READY_FALLBACK_TIMEOUT).await;
                let _ = tx_timer.send(CoordMsg::ReadyFallbackTimeout {
                    instance_id,
                    lifecycle_gen,
                });
            });
        }
        CoordEffect::RevealOnly { instance_id } => {
            let app_main = app.clone();
            let tx_main = tx.clone();
            let _ = app.run_on_main_thread(move || {
                let Some(window) = app_main.get_webview_window(MAIN_LABEL) else {
                    let _ = tx_main.send(CoordMsg::WindowMissing { instance_id });
                    return;
                };
                let _ = window.unminimize();
                crate::show_webview_window(&window);
                let _ = window.set_focus();
            });
        }
        CoordEffect::RevealAndDeliver { delivery } | CoordEffect::FocusAndDeliver { delivery } => {
            let app_main = app.clone();
            let tx_main = tx.clone();
            let instance_id = delivery.instance_id;
            let delivery_for_sched_err = delivery.clone();
            let scheduled = app.run_on_main_thread(move || {
                let Some(window) = app_main.get_webview_window(MAIN_LABEL) else {
                    let _ = tx_main.send(CoordMsg::DeliveryFailed {
                        instance_id,
                        delivery,
                        window_missing: true,
                    });
                    return;
                };
                let _ = window.unminimize();
                crate::show_webview_window(&window);
                let _ = window.set_focus();
                if delivery.route.is_some() || !delivery.actions.is_empty() {
                    if let Err(err) =
                        app_main.emit_to(MAIN_LABEL, "meshharbor:window-intent", &delivery)
                    {
                        tracing::warn!(
                            instance_id,
                            %err,
                            "window_mgr: failed to emit warm window-intent; requeuing delivery"
                        );
                        let _ = tx_main.send(CoordMsg::DeliveryFailed {
                            instance_id,
                            delivery,
                            window_missing: false,
                        });
                    }
                }
            });
            if let Err(err) = scheduled {
                tracing::warn!(
                    instance_id,
                    %err,
                    "window_mgr: failed to schedule warm window-intent delivery; requeuing"
                );
                let _ = tx.send(CoordMsg::DeliveryFailed {
                    instance_id,
                    delivery: delivery_for_sched_err,
                    window_missing: false,
                });
            }
        }
        CoordEffect::ArmEvictTimer {
            instance_id,
            lifecycle_gen,
        } => {
            let tx_timer = tx.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(EVICT_DELAY).await;
                let _ = tx_timer.send(CoordMsg::EvictTimer {
                    instance_id,
                    lifecycle_gen,
                });
            });
        }
        CoordEffect::DestroyMain {
            instance_id,
            lifecycle_gen,
        } => {
            let app_main = app.clone();
            let tx_main = tx.clone();
            let scheduled = app.run_on_main_thread(move || {
                let Some(window) = app_main.get_webview_window(MAIN_LABEL) else {
                    let _ = tx_main.send(CoordMsg::Destroyed);
                    return;
                };
                // Final lease check right before destroy on the main thread.
                if has_active_leases(instance_id) {
                    tracing::debug!(instance_id, "window_mgr: lease acquired before destroy; aborting eviction");
                    let _ = tx_main.send(CoordMsg::DestroyAbortedByLease {
                        instance_id,
                        lifecycle_gen,
                    });
                    return;
                }
                tracing::info!(instance_id, "window_mgr: Tier 2 evicting idle hidden main window");
                if let Err(err) = window.destroy() {
                    tracing::warn!(instance_id, %err, "window_mgr: main window destroy failed");
                    if let Some(still_alive) = app_main.get_webview_window(MAIN_LABEL) {
                        let minimized = still_alive.is_minimized().unwrap_or(false);
                        let visible = !minimized && still_alive.is_visible().unwrap_or(false);
                        let _ = tx_main.send(CoordMsg::DestroyFailed {
                            instance_id,
                            lifecycle_gen,
                            visible,
                            minimized,
                        });
                    } else {
                        let _ = tx_main.send(CoordMsg::Destroyed);
                    }
                }
            });
            if scheduled.is_err() {
                if let Some(still_alive) = app.get_webview_window(MAIN_LABEL) {
                    let minimized = still_alive.is_minimized().unwrap_or(false);
                    let visible = !minimized && still_alive.is_visible().unwrap_or(false);
                    let _ = tx.send(CoordMsg::DestroyFailed {
                        instance_id,
                        lifecycle_gen,
                        visible,
                        minimized,
                    });
                } else {
                    let _ = tx.send(CoordMsg::Destroyed);
                }
            }
            let tx_watch = tx.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(DESTROY_WATCHDOG_TIMEOUT).await;
                let _ = tx_watch.send(CoordMsg::DestroyWatchdog {
                    instance_id,
                    lifecycle_gen,
                });
            });
        }
        CoordEffect::ArmCooldownTimer { lifecycle_gen } => {
            let tx_timer = tx.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(DESTROY_COOLDOWN).await;
                let _ = tx_timer.send(CoordMsg::CooldownElapsed { lifecycle_gen });
            });
        }
        CoordEffect::ClearClientLeases { instance_id } => {
            clear_client_leases_for(instance_id);
        }
        CoordEffect::RetirePriorDocumentLeases {
            instance_id,
            doc_gen,
        } => {
            retire_prior_document_leases(instance_id, doc_gen);
        }
    }
}

// ─── Early Single-Instance Activation Queue (P1-1) ─────────────────────────

static HAS_PENDING_ACTIVATIONS: AtomicBool = AtomicBool::new(false);

/// Builder-managed queue registered BEFORE `tauri-plugin-single-instance` so
/// second-instance activations arriving before `.setup()` installs [`WindowMgr`]
/// are buffered and drained in FIFO order instead of discarded.
#[derive(Default)]
pub struct PendingActivations {
    queue: Mutex<VecDeque<OpenIntent>>,
}

impl PendingActivations {
    pub fn push(&self, intent: OpenIntent) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_QUEUED_ACTIONS {
            q.pop_front();
        }
        q.push_back(intent);
        HAS_PENDING_ACTIVATIONS.store(true, Ordering::Release);
    }

    pub fn drain_all(&self) -> Vec<OpenIntent> {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let drained: Vec<OpenIntent> = q.drain(..).collect();
        HAS_PENDING_ACTIVATIONS.store(false, Ordering::Release);
        drained
    }
}

/// Drain any early activations buffered before [`WindowMgr`] was installed.
pub fn drain_pending_activations<R: Runtime>(app: &AppHandle<R>) {
    let Some(mgr) = app.try_state::<WindowMgr<R>>() else {
        return;
    };
    let Some(pending) = app.try_state::<PendingActivations>() else {
        return;
    };
    for intent in pending.drain_all() {
        let _ = mgr.tx.send(CoordMsg::RequestShow(intent));
    }
}

// ─── Public Coordinator Entrypoints ────────────────────────────────────────

/// Request showing/focusing `"main"` (creating it lazily if absent, or reopening
/// automatically after any active destroy/cooldown completes). Buffers early
/// single-instance activations in [`PendingActivations`] if called before `.setup()`.
pub fn request_show<R: Runtime>(app: &AppHandle<R>, intent: OpenIntent) -> bool {
    if let Some(mgr) = app.try_state::<WindowMgr<R>>() {
        if HAS_PENDING_ACTIVATIONS.load(Ordering::Acquire)
            && let Some(pending) = app.try_state::<PendingActivations>()
        {
            for early in pending.drain_all() {
                let _ = mgr.tx.send(CoordMsg::RequestShow(early));
            }
        }
        return mgr.tx.send(CoordMsg::RequestShow(intent)).is_ok();
    }
    if let Some(pending) = app.try_state::<PendingActivations>() {
        pending.push(intent);
        return true;
    }
    false
}

/// Notify the coordinator that `"main"` received `CloseRequested` (after
/// `api.prevent_close()` and hiding attached webviews).
pub fn notify_close_requested<R: Runtime>(app: &AppHandle<R>) {
    if let Some(mgr) = app.try_state::<WindowMgr<R>>() {
        let _ = mgr.tx.send(CoordMsg::CloseRequested);
    }
}

/// Notify the coordinator that `"main"` was minimized (NOT eviction-eligible).
pub fn notify_minimized<R: Runtime>(app: &AppHandle<R>) {
    if let Some(mgr) = app.try_state::<WindowMgr<R>>() {
        let _ = mgr.tx.send(CoordMsg::Minimized);
    }
}

/// Notify the coordinator that `"main"` was restored / focused while visible.
pub fn notify_restored<R: Runtime>(app: &AppHandle<R>) {
    if let Some(mgr) = app.try_state::<WindowMgr<R>>() {
        let _ = mgr.tx.send(CoordMsg::Restored);
    }
}

/// Notify the coordinator that `"main"` received `WindowEvent::Destroyed`.
pub fn notify_destroyed<R: Runtime>(app: &AppHandle<R>) {
    if let Some(mgr) = app.try_state::<WindowMgr<R>>() {
        let _ = mgr.tx.send(CoordMsg::Destroyed);
    }
}

/// Fetch the live `"main"` window strictly for attaching a native dialog parent
/// while a `LeaseKind::NativeDialog` guard is held. Never creates a window.
pub fn live_main_window_for_dialog<R: Runtime>(
    app: &AppHandle<R>,
    _lease: &LeaseGuard,
) -> Option<tauri::WebviewWindow<R>> {
    app.get_webview_window(MAIN_LABEL)
}

// ─── Tauri IPC Commands ────────────────────────────────────────────────────

/// Invoked by `front/app.js` once `DOMContentLoaded` + shell wiring finish.
/// Validates `instance_id`, retires superseded-document client leases for `doc_gen`,
/// reveals `"main"` with zero white flash, and returns any queued route/actionable
/// payloads deterministically.
#[tauri::command]
pub async fn cmd_window_ready(
    app: tauri::AppHandle,
    instance_id: Option<u64>,
    doc_gen: Option<u64>,
) -> WindowIntentDelivery {
    let Some(mgr) = app.try_state::<WindowMgr<tauri::Wry>>() else {
        return WindowIntentDelivery::default();
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    if mgr
        .tx
        .send(CoordMsg::WindowReady {
            instance_id,
            doc_gen,
            reply: reply_tx,
        })
        .is_err()
    {
        return WindowIntentDelivery::default();
    }
    reply_rx.await.unwrap_or_default()
}

/// Report the active SPA route so Tier 2 eviction + recreation restores where
/// the user left off.
#[tauri::command]
pub fn cmd_report_main_route(app: tauri::AppHandle, route: String) {
    if let Some(mgr) = app.try_state::<WindowMgr<tauri::Wry>>() {
        let _ = mgr.tx.send(CoordMsg::ReportRoute(route));
    }
}

/// Allocate a monotonically increasing document generation for `instance_id`
/// so in-place WebView reloads never reuse prior document leases (`N-P1-03`).
#[tauri::command]
pub fn cmd_allocate_doc_gen(instance_id: Option<u64>) -> u64 {
    let eff = instance_id.unwrap_or_else(current_instance_id);
    allocate_doc_gen(eff)
}

/// Report a frontend-owned lifecycle lease (`editor_dirty`, `editor_saving`,
/// `login_interactive`, `first_run_interactive`, `consent_fallback`,
/// `vpn_draft_dirty`, `settings_draft_dirty`) scoped to `(instance_id, doc_gen)`.
#[tauri::command]
pub fn cmd_set_lifecycle_lease(
    kind: String,
    active: bool,
    instance_id: Option<u64>,
    doc_gen: Option<u64>,
) {
    if let Some(parsed) = LeaseKind::parse(&kind) {
        set_client_lease(parsed, active, instance_id, doc_gen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_route_allows_known_views_and_rejects_injection() {
        assert_eq!(sanitize_route("/overview"), Some("/overview".into()));
        assert_eq!(sanitize_route("vpn"), Some("/vpn".into()));
        assert_eq!(
            sanitize_route("#/onboarding?focus=join"),
            Some("/onboarding?focus=join".into())
        );
        assert_eq!(
            sanitize_route("/onboarding?leave=abcdef0123456789abcdef01"),
            Some("/onboarding?leave=abcdef0123456789abcdef01".into())
        );
        assert_eq!(sanitize_route("/evil"), None);
        assert_eq!(sanitize_route("/overview\nalert(1)"), None);
        // Unsafe query characters are stripped down to the safe base view.
        assert_eq!(
            sanitize_route("/onboarding?x=<script>"),
            Some("/onboarding".into())
        );
    }

    #[test]
    fn eviction_env_defaults_on_and_honors_kill_switch() {
        assert!(eviction_enabled_from_env(None));
        assert!(eviction_enabled_from_env(Some("1")));
        assert!(eviction_enabled_from_env(Some("true")));
        assert!(!eviction_enabled_from_env(Some("0")));
        assert!(!eviction_enabled_from_env(Some("false")));
        assert!(!eviction_enabled_from_env(Some("OFF")));
    }

    #[test]
    fn cold_boot_to_ready_evict_and_reopen_during_cooldown_is_monotonic_and_race_free() {
        let mut sm = CoreStateMachine::default();
        assert_eq!(sm.phase, MainPhase::Absent);
        assert_eq!(sm.instance_id, 0);

        // 1. Cold open with ManageProfiles action -> Creating (instance 1).
        let eff = sm.on_request_show(OpenIntent::open_manage_profiles());
        assert_eq!(sm.phase, MainPhase::Creating);
        assert_eq!(sm.instance_id, 1);
        assert_eq!(
            eff,
            vec![CoordEffect::BuildMain {
                instance_id: 1,
                route: "/overview".into(),
            }]
        );

        // 2. Build completes -> AwaitingReady.
        let eff = sm.on_build_finished(1, true);
        assert_eq!(sm.phase, MainPhase::AwaitingReady);
        assert!(matches!(
            eff.as_slice(),
            [CoordEffect::ArmReadyFallback { instance_id: 1, .. }]
        ));

        // 3. Stale instance_id ready is rejected.
        let (stale_deliv, stale_eff) = sm.on_window_ready(Some(999), Some(1));
        assert!(stale_deliv.actions.is_empty());
        assert!(stale_eff.is_empty());
        assert_eq!(sm.phase, MainPhase::AwaitingReady);

        // 4. Matching instance_id ready -> Visible & replays queued ManageProfiles!
        let (deliv, eff) = sm.on_window_ready(Some(1), Some(1));
        assert_eq!(sm.phase, MainPhase::Visible);
        assert_eq!(deliv.instance_id, 1);
        assert_eq!(deliv.actions, vec![ActionPayload::OpenManageProfiles]);
        assert!(matches!(
            eff.as_slice(),
            [
                CoordEffect::RetirePriorDocumentLeases {
                    instance_id: 1,
                    doc_gen: 1
                },
                CoordEffect::RevealOnly { instance_id: 1 }
            ]
        ));

        // 5. User navigates to /vpn then minimizes -> Minimized, NO eviction timer!
        sm.on_report_route("/vpn");
        let min_eff = sm.on_minimized();
        assert_eq!(sm.phase, MainPhase::Minimized);
        assert!(min_eff.is_empty(), "minimized must NOT arm Tier 2 eviction");

        // 6. Restore -> Visible.
        let _ = sm.on_restored();
        assert_eq!(sm.phase, MainPhase::Visible);

        // 7. Close-to-tray -> HiddenWarm + arms eviction timer.
        let close_eff = sm.on_close_requested(true);
        assert_eq!(sm.phase, MainPhase::HiddenWarm);
        let (ev_inst, ev_gen) = match close_eff.as_slice() {
            [CoordEffect::ArmEvictTimer {
                instance_id,
                lifecycle_gen,
            }] => (*instance_id, *lifecycle_gen),
            other => panic!("expected ArmEvictTimer, got {other:?}"),
        };
        assert_eq!(ev_inst, 1);

        // 8. Evict timer fires while a lease is held -> blocked & deferred!
        let blocked = sm.on_evict_timer(ev_inst, ev_gen, true, true);
        assert!(blocked.is_empty());
        assert_eq!(sm.phase, MainPhase::HiddenWarm);
        assert!(sm.eviction_deferred_by_lease);

        // 9. Lease releases -> re-arms eviction timer with a strictly newer gen!
        let rearmed = sm.on_leases_changed(true, false);
        let (ev_inst2, ev_gen2) = match rearmed.as_slice() {
            [CoordEffect::ArmEvictTimer {
                instance_id,
                lifecycle_gen,
            }] => (*instance_id, *lifecycle_gen),
            other => panic!("expected re-armed ArmEvictTimer, got {other:?}"),
        };
        assert_eq!(ev_inst2, 1);
        assert!(ev_gen2 > ev_gen);

        // 10. Stale timer from ev_gen is ignored (no ABA!).
        assert!(sm.on_evict_timer(ev_inst, ev_gen, true, false).is_empty());
        assert_eq!(sm.phase, MainPhase::HiddenWarm);

        // 11. Fresh timer fires with no leases -> Destroying!
        let dest = sm.on_evict_timer(ev_inst2, ev_gen2, true, false);
        assert_eq!(sm.phase, MainPhase::Destroying);
        assert!(matches!(
            dest.as_slice(),
            [CoordEffect::DestroyMain { instance_id: 1, .. }]
        ));

        // 12. User clicks tray WHILE Destroying -> queues reopen, does NOT build yet!
        let during_dest = sm.on_request_show(OpenIntent::raise());
        assert!(during_dest.is_empty());
        assert!(sm.reopen_after_cooldown);

        // 13. Destroyed event arrives -> clears client leases + enters CoolingDown.
        let cd_eff = sm.on_destroyed();
        assert_eq!(sm.phase, MainPhase::CoolingDown);
        let cd_gen = match cd_eff.as_slice() {
            [
                CoordEffect::ClearClientLeases { instance_id: 1 },
                CoordEffect::ArmCooldownTimer { lifecycle_gen },
            ] => *lifecycle_gen,
            other => panic!("expected ClearClientLeases + ArmCooldownTimer, got {other:?}"),
        };

        // 14. Cooldown elapses -> recreates `"main"` with instance_id == 2 on last route `/vpn`!
        let rebuild = sm.on_cooldown_elapsed(cd_gen);
        assert_eq!(sm.phase, MainPhase::Creating);
        assert_eq!(sm.instance_id, 2, "instance_id must be monotonic and never reset");
        assert_eq!(
            rebuild,
            vec![CoordEffect::BuildMain {
                instance_id: 2,
                route: "/vpn".into(),
            }]
        );
    }

    #[test]
    fn lease_table_guards_rust_and_document_scoped_client_leases() {
        let g = acquire_lease(LeaseKind::NativeDialog);
        assert!(has_table_leases_only(1));
        drop(g);

        // P0-1: VPN and Settings dirty leases are independently owned.
        set_client_lease(LeaseKind::VpnDraftDirty, true, Some(42), Some(1));
        set_client_lease(LeaseKind::SettingsDraftDirty, true, Some(42), Some(1));
        assert!(has_table_leases_only(42));
        set_client_lease(LeaseKind::SettingsDraftDirty, false, Some(42), Some(1));
        assert!(
            has_table_leases_only(42),
            "releasing Settings draft lease must NOT drop VPN draft lease"
        );
        set_client_lease(LeaseKind::VpnDraftDirty, false, Some(42), Some(1));
        assert!(!has_table_leases_only(42));

        // P1-28: Reloading a leased document (doc_gen 1 -> doc_gen 2) retires
        // prior-document client leases while preserving new-document leases.
        set_client_lease(LeaseKind::EditorDirty, true, Some(42), Some(1));
        set_client_lease(LeaseKind::FirstRunInteractive, true, Some(42), Some(2));
        retire_prior_document_leases(42, 2);
        assert!(
            has_table_leases_only(42),
            "doc_gen 2 lease must survive retirement of doc_gen 1"
        );
        // Late stale lease from doc_gen 1 must be rejected.
        set_client_lease(LeaseKind::EditorDirty, true, Some(42), Some(1));
        set_client_lease(LeaseKind::FirstRunInteractive, false, Some(42), Some(2));
        assert!(
            !has_table_leases_only(42),
            "retired doc_gen 1 leases must not pin eviction after reload"
        );
        clear_client_leases_for(42);
    }

    #[test]
    fn watchdog_reveal_preserves_queued_navigation_until_js_ready_p1_2() {
        let mut sm = CoreStateMachine::default();
        let _ = sm.on_request_show(OpenIntent::open_manage_profiles());
        let build_eff = sm.on_build_finished(1, true);
        let ready_gen = match build_eff.as_slice() {
            [CoordEffect::ArmReadyFallback { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected ArmReadyFallback, got {other:?}"),
        };

        // Watchdog fires before JS finishes wiring listeners -> reveals natively
        // without consuming queued actions!
        let wd_eff = sm.on_ready_fallback_timeout(1, ready_gen);
        assert_eq!(sm.phase, MainPhase::Visible);
        assert!(!sm.js_ready);
        assert_eq!(wd_eff, vec![CoordEffect::RevealOnly { instance_id: 1 }]);

        // Additional intent arriving during Visible-but-unready interval stays queued!
        let mid_eff = sm.on_request_show(OpenIntent::route("/vpn"));
        assert_eq!(mid_eff, vec![CoordEffect::RevealOnly { instance_id: 1 }]);

        // Eventual cmd_window_ready delivers ALL queued route + actions!
        let (delivery, _) = sm.on_window_ready(Some(1), Some(1));
        assert!(sm.js_ready);
        assert_eq!(delivery.route.as_deref(), Some("/vpn"));
        assert_eq!(delivery.actions, vec![ActionPayload::OpenManageProfiles]);
    }

    #[test]
    fn destroy_aborted_by_lease_atomically_consumes_pending_reopen_p1_4() {
        let mut sm = CoreStateMachine::default();
        let _ = sm.on_request_show(OpenIntent::route("/overview"));
        let _ = sm.on_build_finished(1, true);
        let _ = sm.on_window_ready(Some(1), Some(1));
        let close_eff = sm.on_close_requested(true);
        let ev_gen = match close_eff.as_slice() {
            [CoordEffect::ArmEvictTimer { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected ArmEvictTimer, got {other:?}"),
        };
        let dest_eff = sm.on_evict_timer(1, ev_gen, true, false);
        let dest_gen = match dest_eff.as_slice() {
            [CoordEffect::DestroyMain { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected DestroyMain, got {other:?}"),
        };
        assert_eq!(sm.phase, MainPhase::Destroying);

        // Consent fallback requests main window while Destroying.
        let req_eff = sm.on_request_show(OpenIntent::consent_fallback());
        assert!(req_eff.is_empty());
        assert!(sm.reopen_after_cooldown);

        // Main-thread destroy aborts because ConsentFallback lease is held ->
        // must immediately consume reopen_after_cooldown and reveal window!
        let abort_eff = sm.on_destroy_aborted_by_lease(1, dest_gen, true, true);
        assert_eq!(sm.phase, MainPhase::Visible);
        assert!(!sm.reopen_after_cooldown);
        assert!(matches!(
            abort_eff.as_slice(),
            [CoordEffect::RevealAndDeliver { delivery }]
                if delivery.actions == vec![ActionPayload::ConsentFallback]
        ));
    }

    #[test]
    fn pending_activations_buffers_fifo_before_coordinator_install_p1_1() {
        let pending = PendingActivations::default();
        pending.push(OpenIntent::route("/vpn"));
        pending.push(OpenIntent::route("/devices"));
        let drained = pending.drain_all();
        assert_eq!(
            drained,
            vec![OpenIntent::route("/vpn"), OpenIntent::route("/devices")]
        );
        assert!(pending.drain_all().is_empty());
    }

    #[test]
    fn destroy_failed_restores_actual_phase_and_drains_queued_reopen() {
        // Case A: destroy fails while a reopen intent is queued -> reveals & delivers immediately.
        let mut sm = CoreStateMachine::default();
        let _ = sm.on_request_show(OpenIntent::route("/overview"));
        let _ = sm.on_build_finished(1, true);
        let _ = sm.on_window_ready(Some(1), Some(1));
        let close_eff = sm.on_close_requested(true);
        let ev_gen = match close_eff.as_slice() {
            [CoordEffect::ArmEvictTimer { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected ArmEvictTimer, got {other:?}"),
        };
        let dest_eff = sm.on_evict_timer(1, ev_gen, true, false);
        let dest_gen = match dest_eff.as_slice() {
            [CoordEffect::DestroyMain { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected DestroyMain, got {other:?}"),
        };
        assert_eq!(sm.phase, MainPhase::Destroying);

        // User requests /vpn while Destroying.
        assert!(sm.on_request_show(OpenIntent::route("/vpn")).is_empty());
        assert!(sm.reopen_after_cooldown);

        // Window destruction fails while window is still alive -> recovers to Visible & delivers /vpn.
        let rec_eff = sm.on_destroy_failed(1, dest_gen, false, false, true, false);
        assert_eq!(sm.phase, MainPhase::Visible);
        assert!(!sm.reopen_after_cooldown);
        assert!(matches!(
            rec_eff.as_slice(),
            [CoordEffect::RevealAndDeliver { delivery }]
                if delivery.route.as_deref() == Some("/vpn")
        ));

        // Case B: destroy fails with no queued reopen while hidden -> restores HiddenWarm & re-arms eviction.
        let close_eff2 = sm.on_close_requested(true);
        let ev_gen2 = match close_eff2.as_slice() {
            [CoordEffect::ArmEvictTimer { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected ArmEvictTimer, got {other:?}"),
        };
        let dest_eff2 = sm.on_evict_timer(1, ev_gen2, true, false);
        let dest_gen2 = match dest_eff2.as_slice() {
            [CoordEffect::DestroyMain { lifecycle_gen, .. }] => *lifecycle_gen,
            other => panic!("expected DestroyMain, got {other:?}"),
        };
        let rec_hidden = sm.on_destroy_failed(1, dest_gen2, false, false, true, false);
        assert_eq!(sm.phase, MainPhase::HiddenWarm);
        assert!(matches!(
            rec_hidden.as_slice(),
            [CoordEffect::ArmEvictTimer { instance_id: 1, .. }]
        ));
    }

    #[test]
    fn hidden_ready_sets_js_ready_and_retains_pending_intents_until_reopen_or_restore_n_p1_01() {
        let mut sm = CoreStateMachine::default();
        let _ = sm.on_request_show(OpenIntent::open_manage_profiles());
        let _ = sm.on_build_finished(1, true);
        // Window is hidden to tray BEFORE first cmd_window_ready arrives.
        let _ = sm.on_close_requested(true);
        assert_eq!(sm.phase, MainPhase::HiddenWarm);
        assert!(!sm.js_ready);

        // Matching ready arrives while HiddenWarm -> marks js_ready = true, retires
        // prior doc leases, does NOT pop open, and retains queued ManageProfiles!
        let (hidden_deliv, hidden_eff) = sm.on_window_ready(Some(1), Some(2));
        assert!(sm.js_ready);
        assert_eq!(sm.phase, MainPhase::HiddenWarm);
        assert!(hidden_deliv.actions.is_empty());
        assert_eq!(
            hidden_eff,
            vec![CoordEffect::RetirePriorDocumentLeases {
                instance_id: 1,
                doc_gen: 2
            }]
        );

        // Subsequent reopen delivers the retained ManageProfiles action immediately!
        let reopen_eff = sm.on_request_show(OpenIntent::raise());
        assert_eq!(sm.phase, MainPhase::Visible);
        assert!(matches!(
            reopen_eff.as_slice(),
            [CoordEffect::RevealAndDeliver { delivery }]
                if delivery.actions == vec![ActionPayload::OpenManageProfiles]
        ));

        // Same invariant for Minimized -> ready -> OS restore!
        let _ = sm.on_minimized();
        sm.js_ready = false;
        sm.enqueue_intent(OpenIntent::route("/vpn"));
        let _ = sm.on_window_ready(Some(1), Some(3));
        assert!(sm.js_ready);
        let restore_eff = sm.on_restored();
        assert_eq!(sm.phase, MainPhase::Visible);
        assert!(matches!(
            restore_eff.as_slice(),
            [CoordEffect::FocusAndDeliver { delivery }]
                if delivery.route.as_deref() == Some("/vpn")
        ));
    }

    #[test]
    fn delivery_failure_requeues_route_and_actions_across_missing_window_and_emit_err_n_p1_02() {
        let mut sm = CoreStateMachine::default();
        let _ = sm.on_request_show(OpenIntent::route("/overview"));
        let _ = sm.on_build_finished(1, true);
        let _ = sm.on_window_ready(Some(1), Some(1));

        // Warm show drains delivery for /vpn + ManageProfiles.
        let eff = sm.on_request_show(OpenIntent {
            route: Some("/vpn".into()),
            action: Some(ActionPayload::OpenManageProfiles),
        });
        let drained = match eff.as_slice() {
            [CoordEffect::FocusAndDeliver { delivery }] => delivery.clone(),
            other => panic!("expected FocusAndDeliver, got {other:?}"),
        };
        assert_eq!(drained.route.as_deref(), Some("/vpn"));
        assert_eq!(drained.actions, vec![ActionPayload::OpenManageProfiles]);

        // Native window vanished -> DeliveryFailed requeues route + action and rebuilds on /vpn!
        let rebuild = sm.on_delivery_failed(1, drained, true);
        assert_eq!(sm.phase, MainPhase::Creating);
        assert_eq!(sm.instance_id, 2);
        assert_eq!(
            rebuild,
            vec![
                CoordEffect::ClearClientLeases { instance_id: 1 },
                CoordEffect::BuildMain {
                    instance_id: 2,
                    route: "/vpn".into(),
                }
            ]
        );
        let _ = sm.on_build_finished(2, true);
        let (cold_deliv, _) = sm.on_window_ready(Some(2), Some(1));
        assert_eq!(cold_deliv.route.as_deref(), Some("/vpn"));
        assert_eq!(cold_deliv.actions, vec![ActionPayload::OpenManageProfiles]);
    }

    #[test]
    fn allocate_doc_gen_is_strictly_monotonic_per_window_instance_n_p1_03() {
        clear_client_leases_for(777);
        let d1 = allocate_doc_gen(777);
        let d2 = allocate_doc_gen(777);
        let d3 = allocate_doc_gen(777);
        assert_eq!((d1, d2, d3), (1, 2, 3));
        clear_client_leases_for(777);
        assert_eq!(allocate_doc_gen(777), 1);
        clear_client_leases_for(777);
    }

    #[test]
    fn window_appearance_resolution_matches_dark_light_and_system_themes() {
        let dark = resolve_window_appearance_with("dark", || false);
        assert_eq!(dark.canonical_mode, "dark");
        assert_eq!(dark.background, DARK_GROUND_COLOR);
        assert_eq!(dark.native_theme, Some(tauri::Theme::Dark));

        let light = resolve_window_appearance_with("  LIGHT ", || true);
        assert_eq!(light.canonical_mode, "light");
        assert_eq!(light.background, LIGHT_GROUND_COLOR);
        assert_eq!(light.native_theme, Some(tauri::Theme::Light));

        let sys_dark = resolve_window_appearance_with("system", || true);
        assert_eq!(sys_dark.canonical_mode, "system");
        assert_eq!(sys_dark.background, DARK_GROUND_COLOR);
        assert_eq!(sys_dark.native_theme, None);

        let sys_light = resolve_window_appearance_with("system", || false);
        assert_eq!(sys_light.canonical_mode, "system");
        assert_eq!(sys_light.background, LIGHT_GROUND_COLOR);
        assert_eq!(sys_light.native_theme, None);

        // Invalid saved values fall back safely to system mode.
        let invalid = resolve_window_appearance_with("neon", || true);
        assert_eq!(invalid.canonical_mode, "system");
        assert_eq!(invalid.background, DARK_GROUND_COLOR);
        assert_eq!(invalid.native_theme, None);
    }
}
