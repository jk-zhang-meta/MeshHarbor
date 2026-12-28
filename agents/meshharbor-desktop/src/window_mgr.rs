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
/// Bounded fallback wait for macOS AppKit `NSWindowDidExitFullScreenNotification`.
/// If macOS never completes fullscreen exit in time, close-to-hide is cancelled
/// and the window stays visible (never force-hidden into a black Fullscreen Space).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub const FULLSCREEN_EXIT_FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);
/// Native backing color for Dark theme (`#141416`, Apple HIG dark window ground).
const DARK_GROUND_COLOR: tauri::window::Color = tauri::window::Color(0x14, 0x14, 0x16, 0xFF);
/// Native backing color for Light theme (`#F5F5F7`, Apple HIG light window ground).
const LIGHT_GROUND_COLOR: tauri::window::Color = tauri::window::Color(0xF5, 0xF5, 0xF7, 0xFF);

fn color_to_css_hex(color: tauri::window::Color) -> String {
    format!("#{:02x}{:02x}{:02x}", color.0, color.1, color.2)
}

fn build_main_init_script(instance_id: u64, appearance: ResolvedWindowAppearance) -> String {
    let dark_hex = color_to_css_hex(DARK_GROUND_COLOR);
    let light_hex = color_to_css_hex(LIGHT_GROUND_COLOR);
    let native_fallback = if appearance.background == DARK_GROUND_COLOR {
        "dark"
    } else {
        "light"
    };
    format!(
        "window.__MH_MAIN_INSTANCE_ID__ = {instance_id};\n\
window.__MH_INITIAL_APPEARANCE__ = \"{}\";\n\
(function(){{try{{var m=\"{}\";var t=(m==='dark'||m==='light')?m:(window.matchMedia?((window.matchMedia('(prefers-color-scheme: dark)').matches)?'dark':'light'):'{native_fallback}');var r=document.documentElement;if(r){{r.setAttribute('data-mh-theme',t);r.style.backgroundColor=t==='dark'?'{dark_hex}':'{light_hex}';r.style.colorScheme=t;}}}}catch(_){{}}}})();",
        appearance.canonical_mode, appearance.canonical_mode
    )
}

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
    #[allow(dead_code)]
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
    #[allow(dead_code)]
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
    "game-boost",
    "safe-browser",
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
                let init_script = build_main_init_script(instance_id, appearance);
                let app_build = app_main.clone();
                let tx_build = tx_main.clone();
                let scheduled = app_main.run_on_main_thread(move || {
                    if let Some(existing) = app_build.get_webview_window(MAIN_LABEL) {
                        tracing::warn!(
                            instance_id,
                            "window_mgr: main window already present during build"
                        );
                        #[cfg(target_os = "macos")]
                        mac_fullscreen::install_for_main_window(&app_build, &existing, instance_id);
                        #[cfg(not(target_os = "macos"))]
                        let _ = existing;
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
                            #[cfg(target_os = "macos")]
                            mac_fullscreen::install_for_main_window(&app_build, &win, instance_id);
                            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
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
                // Final main-thread verification before Tier 2 destroy: check
                // matching phase & instance, leases, actual invisibility, and
                // macOS native fullscreen / pending fullscreen-close state.
                let minimized = window.is_minimized().unwrap_or(false);
                let visible = !minimized && window.is_visible().unwrap_or(false);
                let fullscreen_active_or_pending = is_main_fullscreen_or_closing(&window);
                match evaluate_tier2_destroy_gate(
                    current_phase(),
                    current_instance_id(),
                    instance_id,
                    has_active_leases(instance_id),
                    visible,
                    minimized,
                    fullscreen_active_or_pending,
                ) {
                    Tier2DestroyGate::Proceed => {}
                    Tier2DestroyGate::AbortByLease => {
                        tracing::debug!(
                            instance_id,
                            "window_mgr: lease acquired before destroy; aborting eviction"
                        );
                        let _ = tx_main.send(CoordMsg::DestroyAbortedByLease {
                            instance_id,
                            lifecycle_gen,
                        });
                        return;
                    }
                    Tier2DestroyGate::SkipStale => {
                        tracing::debug!(
                            instance_id,
                            "window_mgr: skipping stale Tier 2 destroy on main thread"
                        );
                        return;
                    }
                    Tier2DestroyGate::AbortStillActive { visible, minimized } => {
                        tracing::warn!(
                            instance_id,
                            visible,
                            minimized,
                            fullscreen_active_or_pending,
                            "window_mgr: refusing Tier 2 destroy while main window is visible, minimized, or in fullscreen transition"
                        );
                        let _ = tx_main.send(CoordMsg::DestroyFailed {
                            instance_id,
                            lifecycle_gen,
                            visible,
                            minimized,
                        });
                        return;
                    }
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

// ─── macOS Native Fullscreen Close-to-Hide Coordinator ─────────────────────
//
// On macOS, calling `[NSWindow orderOut:]` (`window.hide()`) while a window is
// in a native Fullscreen Space (`NSWindowStyleMask::FullScreen`) or mid-exit
// hides the content WITHOUT dismantling the Fullscreen Space, stranding the
// user on a pitch-black empty desktop Space.
//
// Critically, locked `tao 0.35.3` clears its cached `is_fullscreen()` state
// SYNCHRONOUSLY inside `window.set_fullscreen(false)` BEFORE AppKit's
// asynchronous `toggleFullScreen:` animation finishes. Therefore we observe
// AppKit's authoritative `NSNotificationCenter` fullscreen notifications on
// the exact `NSWindow` (without replacing Tao's delegate), keep both `NSWindow`
// and `WKWebView` visible during exit, cancel any pending hide synchronously
// on explicit show/reopen/destroy via a monotonic generation fence, and cancel
// (leaving content visible — never force-hiding) if the 3 s fallback expires.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeFullscreenPhase {
    Windowed,
    Entering,
    Fullscreen,
    Exiting,
}

impl NativeFullscreenPhase {
    pub(crate) fn is_active_or_transitioning(self) -> bool {
        !matches!(self, Self::Windowed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) enum NativeFullscreenEvent {
    WillEnter,
    DidEnter,
    WillExit,
    DidExit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingFullscreenClose {
    pub(crate) instance_id: u64,
    pub(crate) native_window_id: usize,
    pub(crate) visibility_gen: u64,
    pub(crate) exit_requested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) enum MacFullscreenAction {
    /// Window is already windowed and not transitioning -> hide immediately.
    HideImmediately,
    /// Issue `window.set_fullscreen(false)` once and arm the single 3 s fallback.
    RequestFullscreenExitAndArmFallback {
        instance_id: u64,
        native_window_id: usize,
        visibility_gen: u64,
    },
    /// Already entering or exiting fullscreen -> keep visible and wait with 3 s fallback.
    WaitAndArmFallback {
        instance_id: u64,
        native_window_id: usize,
        visibility_gen: u64,
    },
    /// `DidExit` matched `(instance_id, native_window_id, visibility_gen)` ->
    /// execute deferred hide on the main thread after rechecking generation fence.
    CompleteDeferredHide {
        instance_id: u64,
        native_window_id: usize,
        visibility_gen: u64,
    },
    /// 3 s fallback elapsed or exit request failed -> cancel closing and reveal
    /// content; NEVER force-hide or arm Tier 2 eviction.
    CancelAndReveal {
        instance_id: u64,
        native_window_id: usize,
    },
    Noop,
}

#[derive(Debug)]
struct MacFullscreenCloseMachine {
    instance_id: u64,
    native_window_id: usize,
    /// Strictly monotonic across the process lifetime; never reset.
    visibility_gen: u64,
    phase: NativeFullscreenPhase,
    pending_close: Option<PendingFullscreenClose>,
}

impl Default for MacFullscreenCloseMachine {
    fn default() -> Self {
        Self {
            instance_id: 0,
            native_window_id: 0,
            visibility_gen: 0,
            phase: NativeFullscreenPhase::Windowed,
            pending_close: None,
        }
    }
}

impl MacFullscreenCloseMachine {
    fn bump_visibility_gen(&mut self) -> u64 {
        self.visibility_gen = self.visibility_gen.saturating_add(1).max(1);
        self.visibility_gen
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn attach(&mut self, instance_id: u64, native_window_id: usize, initially_fullscreen: bool) {
        self.bump_visibility_gen();
        self.instance_id = instance_id;
        self.native_window_id = native_window_id;
        self.phase = if initially_fullscreen {
            NativeFullscreenPhase::Fullscreen
        } else {
            NativeFullscreenPhase::Windowed
        };
        self.pending_close = None;
    }

    fn detach(&mut self, instance_id: u64) {
        if instance_id == 0 || self.instance_id == instance_id {
            self.bump_visibility_gen();
            self.instance_id = 0;
            self.native_window_id = 0;
            self.phase = NativeFullscreenPhase::Windowed;
            self.pending_close = None;
        }
    }

    /// Synchronously cancel any pending fullscreen close on explicit user/app
    /// show or Dock reopen. Does NOT alter `phase` (an in-flight exit animation
    /// still finishes cleanly, and its late `DidExit` becomes a no-op).
    /// Returns `true` if an active pending close was cancelled.
    fn invalidate_pending_close(&mut self) -> bool {
        self.bump_visibility_gen();
        self.pending_close.take().is_some()
    }

    fn is_fullscreen_or_closing(&self) -> bool {
        self.phase.is_active_or_transitioning() || self.pending_close.is_some()
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn on_close_requested(
        &mut self,
        instance_id: u64,
        native_window_id: usize,
        native_style_fullscreen: bool,
        tao_is_fullscreen: bool,
    ) -> MacFullscreenAction {
        if self.instance_id == 0 {
            self.instance_id = instance_id;
            self.native_window_id = native_window_id;
        } else if self.instance_id != instance_id || self.native_window_id != native_window_id {
            return MacFullscreenAction::Noop;
        }

        if self.phase == NativeFullscreenPhase::Windowed
            && (native_style_fullscreen || tao_is_fullscreen)
        {
            self.phase = NativeFullscreenPhase::Fullscreen;
        }

        if self.phase == NativeFullscreenPhase::Windowed
            && !native_style_fullscreen
            && !tao_is_fullscreen
        {
            self.pending_close = None;
            return MacFullscreenAction::HideImmediately;
        }

        // Duplicate close while already closing for this window instance -> no-op.
        if let Some(pending) = self.pending_close
            && pending.instance_id == instance_id
            && pending.native_window_id == native_window_id
        {
            return MacFullscreenAction::Noop;
        }

        let vis_gen = self.bump_visibility_gen();
        match self.phase {
            NativeFullscreenPhase::Fullscreen => {
                self.pending_close = Some(PendingFullscreenClose {
                    instance_id,
                    native_window_id,
                    visibility_gen: vis_gen,
                    exit_requested: true,
                });
                MacFullscreenAction::RequestFullscreenExitAndArmFallback {
                    instance_id,
                    native_window_id,
                    visibility_gen: vis_gen,
                }
            }
            NativeFullscreenPhase::Entering => {
                self.pending_close = Some(PendingFullscreenClose {
                    instance_id,
                    native_window_id,
                    visibility_gen: vis_gen,
                    exit_requested: false,
                });
                MacFullscreenAction::WaitAndArmFallback {
                    instance_id,
                    native_window_id,
                    visibility_gen: vis_gen,
                }
            }
            NativeFullscreenPhase::Exiting => {
                self.pending_close = Some(PendingFullscreenClose {
                    instance_id,
                    native_window_id,
                    visibility_gen: vis_gen,
                    exit_requested: true,
                });
                MacFullscreenAction::WaitAndArmFallback {
                    instance_id,
                    native_window_id,
                    visibility_gen: vis_gen,
                }
            }
            NativeFullscreenPhase::Windowed => MacFullscreenAction::HideImmediately,
        }
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn on_native_event(
        &mut self,
        instance_id: u64,
        native_window_id: usize,
        event: NativeFullscreenEvent,
    ) -> MacFullscreenAction {
        if self.instance_id != instance_id || self.native_window_id != native_window_id {
            return MacFullscreenAction::Noop;
        }
        match event {
            NativeFullscreenEvent::WillEnter => {
                self.phase = NativeFullscreenPhase::Entering;
                MacFullscreenAction::Noop
            }
            NativeFullscreenEvent::DidEnter => {
                self.phase = NativeFullscreenPhase::Fullscreen;
                if let Some(pending) = self.pending_close
                    && pending.instance_id == instance_id
                    && pending.native_window_id == native_window_id
                    && pending.visibility_gen == self.visibility_gen
                    && !pending.exit_requested
                {
                    // Bump generation so the Entering-phase fallback timer becomes
                    // stale and the exit phase gets a full 3 s budget.
                    let exit_gen = self.bump_visibility_gen();
                    self.pending_close = Some(PendingFullscreenClose {
                        instance_id,
                        native_window_id,
                        visibility_gen: exit_gen,
                        exit_requested: true,
                    });
                    return MacFullscreenAction::RequestFullscreenExitAndArmFallback {
                        instance_id,
                        native_window_id,
                        visibility_gen: exit_gen,
                    };
                }
                MacFullscreenAction::Noop
            }
            NativeFullscreenEvent::WillExit => {
                self.phase = NativeFullscreenPhase::Exiting;
                MacFullscreenAction::Noop
            }
            NativeFullscreenEvent::DidExit => {
                self.phase = NativeFullscreenPhase::Windowed;
                if let Some(pending) = self.pending_close.take()
                    && pending.instance_id == instance_id
                    && pending.native_window_id == native_window_id
                    && pending.visibility_gen == self.visibility_gen
                {
                    return MacFullscreenAction::CompleteDeferredHide {
                        instance_id,
                        native_window_id,
                        visibility_gen: pending.visibility_gen,
                    };
                }
                MacFullscreenAction::Noop
            }
        }
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn is_pending_close_still_active(
        &self,
        live_instance_id: u64,
        live_native_window_id: usize,
        expected_instance_id: u64,
        expected_native_window_id: usize,
        expected_visibility_gen: u64,
    ) -> bool {
        live_instance_id == expected_instance_id
            && self.instance_id == expected_instance_id
            && live_native_window_id != 0
            && live_native_window_id == expected_native_window_id
            && self.native_window_id == expected_native_window_id
            && self.visibility_gen == expected_visibility_gen
            && self.pending_close.is_some_and(|p| {
                p.instance_id == expected_instance_id
                    && p.native_window_id == expected_native_window_id
                    && p.visibility_gen == expected_visibility_gen
            })
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn confirm_deferred_hide_ready(
        &self,
        live_instance_id: u64,
        live_native_window_id: usize,
        expected_instance_id: u64,
        expected_native_window_id: usize,
        expected_visibility_gen: u64,
        live_native_style_fullscreen: bool,
    ) -> bool {
        live_instance_id == expected_instance_id
            && self.instance_id == expected_instance_id
            && live_native_window_id != 0
            && live_native_window_id == expected_native_window_id
            && self.native_window_id == expected_native_window_id
            && self.visibility_gen == expected_visibility_gen
            && self.phase == NativeFullscreenPhase::Windowed
            && self.pending_close.is_none()
            && !live_native_style_fullscreen
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn on_fallback_timeout(
        &mut self,
        instance_id: u64,
        native_window_id: usize,
        visibility_gen: u64,
        live_native_style_fullscreen: bool,
    ) -> MacFullscreenAction {
        let matches_pending = self.pending_close.is_some_and(|p| {
            p.instance_id == instance_id
                && p.native_window_id == native_window_id
                && p.visibility_gen == visibility_gen
        });
        if !matches_pending
            || self.instance_id != instance_id
            || self.native_window_id != native_window_id
            || self.visibility_gen != visibility_gen
        {
            return MacFullscreenAction::Noop;
        }
        self.pending_close = None;
        self.bump_visibility_gen();
        self.phase = if live_native_style_fullscreen {
            NativeFullscreenPhase::Fullscreen
        } else {
            NativeFullscreenPhase::Windowed
        };
        MacFullscreenAction::CancelAndReveal {
            instance_id,
            native_window_id,
        }
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    fn on_exit_request_failed(
        &mut self,
        instance_id: u64,
        native_window_id: usize,
        visibility_gen: u64,
        live_native_style_fullscreen: bool,
    ) -> MacFullscreenAction {
        self.on_fallback_timeout(
            instance_id,
            native_window_id,
            visibility_gen,
            live_native_style_fullscreen,
        )
    }
}

static MAC_FULLSCREEN_CLOSE: LazyLock<Mutex<MacFullscreenCloseMachine>> =
    LazyLock::new(|| Mutex::new(MacFullscreenCloseMachine::default()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier2DestroyGate {
    Proceed,
    AbortByLease,
    SkipStale,
    AbortStillActive { visible: bool, minimized: bool },
}

fn evaluate_tier2_destroy_gate(
    current_phase: MainPhase,
    current_instance_id: u64,
    target_instance_id: u64,
    has_lease: bool,
    is_visible: bool,
    is_minimized: bool,
    fullscreen_active_or_pending: bool,
) -> Tier2DestroyGate {
    if current_phase != MainPhase::Destroying || current_instance_id != target_instance_id {
        return Tier2DestroyGate::SkipStale;
    }
    if has_lease {
        return Tier2DestroyGate::AbortByLease;
    }
    if fullscreen_active_or_pending {
        return Tier2DestroyGate::AbortStillActive {
            visible: true,
            minimized: false,
        };
    }
    if is_visible || is_minimized {
        return Tier2DestroyGate::AbortStillActive {
            visible: is_visible,
            minimized: is_minimized,
        };
    }
    Tier2DestroyGate::Proceed
}

fn is_main_fullscreen_or_closing<R: Runtime>(window: &tauri::WebviewWindow<R>) -> bool {
    if MAC_FULLSCREEN_CLOSE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_fullscreen_or_closing()
    {
        return true;
    }
    #[cfg(target_os = "macos")]
    if window
        .ns_window()
        .ok()
        .is_some_and(mac_fullscreen::native_window_is_fullscreen)
    {
        return true;
    }
    window.is_fullscreen().unwrap_or(false)
}

/// Synchronously invalidate any in-flight macOS fullscreen-close hide.
/// Must be called on explicit show/reopen ingress (`request_show`,
/// `show_webview_window`, macOS `RunEvent::Reopen`) — NOT on fullscreen
/// `Focused` / `Resized` events. Returns `true` if a pending close was cancelled.
pub fn invalidate_pending_fullscreen_close() -> bool {
    MAC_FULLSCREEN_CLOSE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .invalidate_pending_close()
}

#[cfg(target_os = "macos")]
mod mac_fullscreen {
    use std::cell::RefCell;
    use std::ffi::c_void;

    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, NSObject, NSObjectProtocol};
    use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{
        NSWindow, NSWindowDidEnterFullScreenNotification, NSWindowDidExitFullScreenNotification,
        NSWindowStyleMask, NSWindowWillEnterFullScreenNotification,
        NSWindowWillExitFullScreenNotification,
    };
    use objc2_foundation::{NSNotification, NSNotificationCenter};
    use tauri::{AppHandle, Manager, Runtime};

    use super::{
        FULLSCREEN_EXIT_FALLBACK_TIMEOUT, MAC_FULLSCREEN_CLOSE, MAIN_LABEL, MacFullscreenAction,
        NativeFullscreenEvent, current_instance_id, notify_close_requested,
    };

    struct ObserverIvars {
        dispatch: Box<dyn Fn(NativeFullscreenEvent)>,
    }

    define_class!(
        // SAFETY:
        // - Superclass `NSObject` has no subclassing invariants.
        // - `MacFullscreenObserver` does not implement `Drop`.
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        #[ivars = ObserverIvars]
        struct MacFullscreenObserver;

        unsafe impl NSObjectProtocol for MacFullscreenObserver {}

        impl MacFullscreenObserver {
            #[unsafe(method(mhWindowWillEnterFullScreen:))]
            fn on_will_enter(&self, _notification: Option<&NSNotification>) {
                (self.ivars().dispatch)(NativeFullscreenEvent::WillEnter);
            }

            #[unsafe(method(mhWindowDidEnterFullScreen:))]
            fn on_did_enter(&self, _notification: Option<&NSNotification>) {
                (self.ivars().dispatch)(NativeFullscreenEvent::DidEnter);
            }

            #[unsafe(method(mhWindowWillExitFullScreen:))]
            fn on_will_exit(&self, _notification: Option<&NSNotification>) {
                (self.ivars().dispatch)(NativeFullscreenEvent::WillExit);
            }

            #[unsafe(method(mhWindowDidExitFullScreen:))]
            fn on_did_exit(&self, _notification: Option<&NSNotification>) {
                (self.ivars().dispatch)(NativeFullscreenEvent::DidExit);
            }
        }
    );

    impl MacFullscreenObserver {
        fn new(
            mtm: MainThreadMarker,
            dispatch: Box<dyn Fn(NativeFullscreenEvent)>,
        ) -> Retained<Self> {
            let this = Self::alloc(mtm).set_ivars(ObserverIvars { dispatch });
            // SAFETY: `NSObject`'s designated initializer `init` has no preconditions.
            unsafe { msg_send![super(this), init] }
        }
    }

    struct ActiveObserver {
        instance_id: u64,
        native_window_id: usize,
        observer: Retained<MacFullscreenObserver>,
    }

    impl Drop for ActiveObserver {
        fn drop(&mut self) {
            let center = NSNotificationCenter::defaultCenter();
            let observer_obj: &AnyObject = AsRef::<AnyObject>::as_ref(&*self.observer);
            // SAFETY: `observer_obj` was registered with `defaultCenter` on the main thread
            // and is still live until `ActiveObserver` finishes dropping.
            unsafe {
                center.removeObserver(observer_obj);
            }
        }
    }

    thread_local! {
        static ACTIVE_OBSERVER: RefCell<Option<ActiveObserver>> = const { RefCell::new(None) };
    }

    pub(super) fn native_window_is_fullscreen(ptr: *mut c_void) -> bool {
        if ptr.is_null() {
            return false;
        }
        // SAFETY: Called strictly on the main thread with a live `NSWindow` pointer
        // returned by Tauri for `"main"`.
        let ns_window = unsafe { &*ptr.cast::<NSWindow>() };
        ns_window
            .styleMask()
            .contains(NSWindowStyleMask::FullScreen)
    }

    /// Install AppKit fullscreen notification observers for `"main"` on the main
    /// thread without replacing Tao's `NSWindowDelegate`.
    pub(super) fn install_for_main_window<R: Runtime>(
        app: &AppHandle<R>,
        window: &tauri::WebviewWindow<R>,
        instance_id: u64,
    ) {
        let Ok(ptr) = window.ns_window() else {
            return;
        };
        install_for_ns_window(app, ptr, instance_id);
    }

    pub(super) fn ensure_installed_for_ns_window<R: Runtime>(
        app: &AppHandle<R>,
        ns_window_ptr: *mut c_void,
        instance_id: u64,
    ) -> bool {
        if ns_window_ptr.is_null() {
            return false;
        }
        let native_window_id = ns_window_ptr as usize;
        let already = ACTIVE_OBSERVER.with(|slot| {
            slot.borrow().as_ref().is_some_and(|obs| {
                obs.instance_id == instance_id && obs.native_window_id == native_window_id
            })
        });
        if already {
            return true;
        }
        install_for_ns_window(app, ns_window_ptr, instance_id)
    }

    fn install_for_ns_window<R: Runtime>(
        app: &AppHandle<R>,
        ns_window_ptr: *mut c_void,
        instance_id: u64,
    ) -> bool {
        if ns_window_ptr.is_null() {
            return false;
        }
        let Some(mtm) = MainThreadMarker::new() else {
            return false;
        };
        let native_window_id = ns_window_ptr as usize;
        let initially_fullscreen = native_window_is_fullscreen(ns_window_ptr);

        // Detach any prior observer outside any lock / `RefCell` borrow.
        let prior = ACTIVE_OBSERVER.with(|slot| slot.borrow_mut().take());
        drop(prior);

        MAC_FULLSCREEN_CLOSE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .attach(instance_id, native_window_id, initially_fullscreen);

        let app_cb = app.clone();
        let observer = MacFullscreenObserver::new(
            mtm,
            Box::new(move |event| {
                let action = MAC_FULLSCREEN_CLOSE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_native_event(instance_id, native_window_id, event);
                dispatch_action_after_notification(&app_cb, action);
            }),
        );

        let center = NSNotificationCenter::defaultCenter();
        let observer_obj: &AnyObject = AsRef::<AnyObject>::as_ref(&*observer);
        // SAFETY: `ns_window_ptr` is the live `NSWindow` pointer owned by `"main"` on
        // the main thread.
        let ns_window = unsafe { &*ns_window_ptr.cast::<NSWindow>() };
        let window_obj: &AnyObject = AsRef::<AnyObject>::as_ref(ns_window);

        // SAFETY:
        // - `observer_obj` implements all four `mhWindow*FullScreen:` selectors via `define_class!`.
        // - `window_obj` is the live `NSWindow` for `"main"`.
        // - All four notification names are valid AppKit `NSNotificationName` statics.
        // - `ActiveObserver::drop` unregisters `observer_obj` before deallocation.
        unsafe {
            center.addObserver_selector_name_object(
                observer_obj,
                sel!(mhWindowWillEnterFullScreen:),
                Some(NSWindowWillEnterFullScreenNotification),
                Some(window_obj),
            );
            center.addObserver_selector_name_object(
                observer_obj,
                sel!(mhWindowDidEnterFullScreen:),
                Some(NSWindowDidEnterFullScreenNotification),
                Some(window_obj),
            );
            center.addObserver_selector_name_object(
                observer_obj,
                sel!(mhWindowWillExitFullScreen:),
                Some(NSWindowWillExitFullScreenNotification),
                Some(window_obj),
            );
            center.addObserver_selector_name_object(
                observer_obj,
                sel!(mhWindowDidExitFullScreen:),
                Some(NSWindowDidExitFullScreenNotification),
                Some(window_obj),
            );
        }

        let replaced = ACTIVE_OBSERVER.with(|slot| {
            slot.borrow_mut().replace(ActiveObserver {
                instance_id,
                native_window_id,
                observer,
            })
        });
        drop(replaced);
        true
    }

    pub(super) fn detach_on_main_thread(instance_id: u64) {
        if MainThreadMarker::new().is_some() {
            let old = ACTIVE_OBSERVER.with(|slot| {
                let mut borrow = slot.borrow_mut();
                let should_take = instance_id == 0
                    || borrow
                        .as_ref()
                        .is_some_and(|obs| obs.instance_id == instance_id);
                if should_take { borrow.take() } else { None }
            });
            drop(old);
        }
        MAC_FULLSCREEN_CLOSE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .detach(instance_id);
    }

    pub(super) fn handle_close_request<R: Runtime>(
        app: &AppHandle<R>,
        ns_window_ptr: *mut c_void,
        tao_is_fullscreen: bool,
        hide_now: impl FnOnce() -> bool,
    ) {
        let instance_id = current_instance_id();
        let native_window_id = ns_window_ptr as usize;
        let native_fs = native_window_is_fullscreen(ns_window_ptr);

        if !ensure_installed_for_ns_window(app, ns_window_ptr, instance_id) {
            // Observer could not be attached: never force-hide while fullscreen.
            if native_fs || tao_is_fullscreen {
                tracing::warn!(
                    instance_id,
                    "window_mgr: skipping hide because macOS fullscreen observer could not attach"
                );
                return;
            }
            if hide_now() {
                notify_close_requested(app);
            }
            return;
        }

        let action = MAC_FULLSCREEN_CLOSE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_close_requested(instance_id, native_window_id, native_fs, tao_is_fullscreen);

        match action {
            MacFullscreenAction::HideImmediately => {
                if hide_now() {
                    notify_close_requested(app);
                }
            }
            other => execute_deferred_action_on_main(app, other),
        }
    }

    /// Schedule follow-up actions from inside AppKit notification callbacks onto
    /// a subsequent main-loop turn (hopping via `tauri::async_runtime::spawn` so
    /// `run_on_main_thread` queues onto the event loop instead of running
    /// synchronously inside the AppKit notification stack). This guarantees
    /// Tao's delegate (`restore_state_from_fullscreen`) and AppKit notification
    /// delivery always finish completely before we invoke `set_fullscreen(false)`
    /// or `orderOut:`, while still rechecking the generation fence before acting.
    fn dispatch_action_after_notification<R: Runtime>(
        app: &AppHandle<R>,
        action: MacFullscreenAction,
    ) {
        if matches!(action, MacFullscreenAction::Noop) {
            return;
        }
        let app_async = app.clone();
        tauri::async_runtime::spawn(async move {
            let app_main = app_async.clone();
            let _ = app_async.run_on_main_thread(move || {
                execute_deferred_action_on_main(&app_main, action);
            });
        });
    }

    fn execute_deferred_action_on_main<R: Runtime>(
        app: &AppHandle<R>,
        action: MacFullscreenAction,
    ) {
        match action {
            MacFullscreenAction::Noop | MacFullscreenAction::HideImmediately => {}
            MacFullscreenAction::RequestFullscreenExitAndArmFallback {
                instance_id,
                native_window_id,
                visibility_gen,
            } => {
                let Some(win) = app.get_webview_window(MAIN_LABEL) else {
                    return;
                };
                let live_ptr = win.ns_window().ok().map(|p| p as usize).unwrap_or(0);
                let live_instance = current_instance_id();
                let still_pending = MAC_FULLSCREEN_CLOSE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_pending_close_still_active(
                        live_instance,
                        live_ptr,
                        instance_id,
                        native_window_id,
                        visibility_gen,
                    );
                if !still_pending {
                    return;
                }
                spawn_fallback_timer(app.clone(), instance_id, native_window_id, visibility_gen);
                if let Err(err) = win.set_fullscreen(false) {
                    tracing::warn!(
                        instance_id,
                        %err,
                        "window_mgr: set_fullscreen(false) failed during macOS close-to-hide; cancelling close"
                    );
                    let live_fs = native_window_is_fullscreen(live_ptr as *mut c_void);
                    let cancel_action = MAC_FULLSCREEN_CLOSE
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .on_exit_request_failed(
                            instance_id,
                            native_window_id,
                            visibility_gen,
                            live_fs,
                        );
                    execute_deferred_action_on_main(app, cancel_action);
                }
            }
            MacFullscreenAction::WaitAndArmFallback {
                instance_id,
                native_window_id,
                visibility_gen,
            } => {
                let Some(win) = app.get_webview_window(MAIN_LABEL) else {
                    return;
                };
                let live_ptr = win.ns_window().ok().map(|p| p as usize).unwrap_or(0);
                let live_instance = current_instance_id();
                let still_pending = MAC_FULLSCREEN_CLOSE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_pending_close_still_active(
                        live_instance,
                        live_ptr,
                        instance_id,
                        native_window_id,
                        visibility_gen,
                    );
                if still_pending {
                    spawn_fallback_timer(
                        app.clone(),
                        instance_id,
                        native_window_id,
                        visibility_gen,
                    );
                }
            }
            MacFullscreenAction::CompleteDeferredHide {
                instance_id,
                native_window_id,
                visibility_gen,
            } => {
                let Some(win) = app.get_webview_window(MAIN_LABEL) else {
                    return;
                };
                let live_ptr = win
                    .ns_window()
                    .ok()
                    .unwrap_or(std::ptr::null_mut());
                let live_native_id = live_ptr as usize;
                let live_instance = current_instance_id();
                let live_fs = native_window_is_fullscreen(live_ptr);

                let confirmed = MAC_FULLSCREEN_CLOSE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .confirm_deferred_hide_ready(
                        live_instance,
                        live_native_id,
                        instance_id,
                        native_window_id,
                        visibility_gen,
                        live_fs,
                    );
                if !confirmed {
                    tracing::debug!(
                        instance_id,
                        visibility_gen,
                        "window_mgr: skipping deferred macOS hide (cancelled or generation changed)"
                    );
                    return;
                }

                let hide_ok = crate::hide_webview_window_raw(&win);
                let still_visible = win.is_visible().unwrap_or(false);
                if hide_ok && !still_visible {
                    notify_close_requested(app);
                } else {
                    tracing::warn!(
                        instance_id,
                        hide_ok,
                        still_visible,
                        "window_mgr: deferred macOS hide did not conceal main window; keeping Visible"
                    );
                }
            }
            MacFullscreenAction::CancelAndReveal {
                instance_id,
                native_window_id,
            } => {
                tracing::warn!(
                    instance_id,
                    "window_mgr: macOS fullscreen exit did not finish before fallback; cancelling close and keeping main visible"
                );
                if let Some(win) = app.get_webview_window(MAIN_LABEL) {
                    let live_ptr = win.ns_window().ok().map(|p| p as usize).unwrap_or(0);
                    if current_instance_id() == instance_id && live_ptr == native_window_id {
                        crate::show_webview_window(&win);
                        let _ = win.set_focus();
                    }
                }
            }
        }
    }

    fn spawn_fallback_timer<R: Runtime>(
        app: AppHandle<R>,
        instance_id: u64,
        native_window_id: usize,
        visibility_gen: u64,
    ) {
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(FULLSCREEN_EXIT_FALLBACK_TIMEOUT).await;
            let app_main = app.clone();
            let _ = app.run_on_main_thread(move || {
                let live_fs = app_main
                    .get_webview_window(MAIN_LABEL)
                    .and_then(|w| w.ns_window().ok())
                    .is_some_and(native_window_is_fullscreen);
                let action = MAC_FULLSCREEN_CLOSE
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_fallback_timeout(instance_id, native_window_id, visibility_gen, live_fs);
                execute_deferred_action_on_main(&app_main, action);
            });
        });
    }
}

/// Handle `WindowEvent::CloseRequested` for `"main"` (called after `api.prevent_close()`).
/// On macOS, if the window is in or transitioning native fullscreen, keeps both
/// `NSWindow` and `WKWebView` visible, requests fullscreen exit via AppKit, and
/// completes the hide + `HiddenWarm` transition only after `DidExitFullScreen`.
pub fn handle_main_close_requested<R: Runtime>(window: &tauri::Window<R>) {
    #[cfg(target_os = "macos")]
    {
        let ns_ptr = window.ns_window().ok().unwrap_or(std::ptr::null_mut());
        let tao_fs = window.is_fullscreen().unwrap_or(false);
        mac_fullscreen::handle_close_request(window.app_handle(), ns_ptr, tao_fs, || {
            crate::hide_attached_webviews(window);
            let ok = window.hide().is_ok();
            ok && !window.is_visible().unwrap_or(false)
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        crate::hide_attached_webviews(window);
        let _ = window.hide();
        notify_close_requested(window.app_handle());
    }
}

/// Route `hide_webview_window` for `"main"` through the exact same fullscreen
/// gate so no caller can ever call `orderOut:` while in a native Fullscreen Space.
pub fn handle_main_webview_hide_requested<R: Runtime>(window: &tauri::WebviewWindow<R>) {
    #[cfg(target_os = "macos")]
    {
        let ns_ptr = window.ns_window().ok().unwrap_or(std::ptr::null_mut());
        let tao_fs = window.is_fullscreen().unwrap_or(false);
        mac_fullscreen::handle_close_request(window.app_handle(), ns_ptr, tao_fs, || {
            let ok = crate::hide_webview_window_raw(window);
            ok && !window.is_visible().unwrap_or(false)
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        if window.is_fullscreen().unwrap_or(false) {
            tracing::debug!("window_mgr: skipping hide_webview_window while main is fullscreen");
            return;
        }
        let _ = crate::hide_webview_window_raw(window);
    }
}

/// Clean up any native fullscreen observers during process exit (`RunEvent::Exit`).
pub fn on_app_exit_cleanup() {
    #[cfg(target_os = "macos")]
    mac_fullscreen::detach_on_main_thread(0);
    #[cfg(not(target_os = "macos"))]
    MAC_FULLSCREEN_CLOSE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .detach(0);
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
    invalidate_pending_fullscreen_close();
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
    let dead_instance = current_instance_id();
    #[cfg(target_os = "macos")]
    {
        if objc2::MainThreadMarker::new().is_some() {
            mac_fullscreen::detach_on_main_thread(dead_instance);
        } else {
            MAC_FULLSCREEN_CLOSE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .detach(dead_instance);
            let _ = app.run_on_main_thread(move || {
                mac_fullscreen::detach_on_main_thread(dead_instance);
            });
        }
    }
    #[cfg(not(target_os = "macos"))]
    MAC_FULLSCREEN_CLOSE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .detach(dead_instance);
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
        assert_eq!(DARK_GROUND_COLOR, tauri::window::Color(0x14, 0x14, 0x16, 0xFF));
        assert_eq!(LIGHT_GROUND_COLOR, tauri::window::Color(0xF5, 0xF5, 0xF7, 0xFF));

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

        // First-paint init script uses Apple HIG colors derived from constants
        // and never lets stale localStorage override system mode.
        let script_sys_dark = build_main_init_script(7, sys_dark);
        assert!(script_sys_dark.contains("#141416"), "{script_sys_dark}");
        assert!(script_sys_dark.contains("#f5f5f7"), "{script_sys_dark}");
        assert!(
            !script_sys_dark.contains("localStorage.getItem('meshharbor-theme')"),
            "system mode must follow OS preference, not stale localStorage"
        );
        assert!(script_sys_dark.contains(":'dark'"), "{script_sys_dark}");

        let script_sys_light = build_main_init_script(8, sys_light);
        assert!(script_sys_light.contains("#141416"), "{script_sys_light}");
        assert!(script_sys_light.contains("#f5f5f7"), "{script_sys_light}");
        assert!(script_sys_light.contains(":'light'"), "{script_sys_light}");
    }

    #[test]
    fn macos_fullscreen_close_hides_immediately_when_windowed() {
        let mut sm = MacFullscreenCloseMachine::default();
        sm.attach(1, 0x1000, false);

        assert_eq!(
            sm.on_close_requested(1, 0x1000, false, false),
            MacFullscreenAction::HideImmediately
        );
        assert!(!sm.is_fullscreen_or_closing());
    }

    #[test]
    fn macos_fullscreen_close_defers_hide_until_did_exit_and_passes_fence() {
        let mut sm = MacFullscreenCloseMachine::default();
        sm.attach(1, 0x1000, false);

        assert_eq!(
            sm.on_native_event(1, 0x1000, NativeFullscreenEvent::WillEnter),
            MacFullscreenAction::Noop
        );
        assert_eq!(
            sm.on_native_event(1, 0x1000, NativeFullscreenEvent::DidEnter),
            MacFullscreenAction::Noop
        );
        assert!(sm.is_fullscreen_or_closing());

        // Clicking Close in native fullscreen requests exit once and does NOT hide yet.
        assert_eq!(FULLSCREEN_EXIT_FALLBACK_TIMEOUT, Duration::from_secs(3));
        let vis_gen = match sm.on_close_requested(1, 0x1000, true, true) {
            MacFullscreenAction::RequestFullscreenExitAndArmFallback {
                instance_id: 1,
                native_window_id: 0x1000,
                visibility_gen,
            } => visibility_gen,
            other => panic!("expected RequestFullscreenExitAndArmFallback, got {other:?}"),
        };
        assert!(sm.is_pending_close_still_active(1, 0x1000, 1, 0x1000, vis_gen));

        // Fullscreen-generated Resized / Focused (`on_restored` while still Visible)
        // are NOT show intent and must NOT cancel the pending fullscreen close.
        let mut coord = CoreStateMachine::default();
        let _ = coord.on_request_show(OpenIntent::route("/overview"));
        let _ = coord.on_build_finished(1, true);
        let _ = coord.on_window_ready(Some(1), Some(1));
        assert!(coord.on_restored().is_empty());
        assert!(sm.is_pending_close_still_active(1, 0x1000, 1, 0x1000, vis_gen));

        // Duplicate close while exit is in flight is a no-op (never toggles twice).
        assert_eq!(
            sm.on_close_requested(1, 0x1000, true, false),
            MacFullscreenAction::Noop
        );

        // Tao clears `tao_is_fullscreen` early, and WillExit fires: still NOT hidden!
        assert_eq!(
            sm.on_native_event(1, 0x1000, NativeFullscreenEvent::WillExit),
            MacFullscreenAction::Noop
        );
        assert!(sm.is_fullscreen_or_closing());

        // AppKit DidExit completes -> triggers deferred hide with exact generation fence.
        assert_eq!(
            sm.on_native_event(1, 0x1000, NativeFullscreenEvent::DidExit),
            MacFullscreenAction::CompleteDeferredHide {
                instance_id: 1,
                native_window_id: 0x1000,
                visibility_gen: vis_gen,
            }
        );
        assert!(sm.confirm_deferred_hide_ready(1, 0x1000, 1, 0x1000, vis_gen, false));
        // Still refused if live NSWindowStyleMask::FullScreen is somehow still set.
        assert!(!sm.confirm_deferred_hide_ready(1, 0x1000, 1, 0x1000, vis_gen, true));
        // Stale fallback timer after successful DidExit is a no-op.
        assert_eq!(
            sm.on_fallback_timeout(1, 0x1000, vis_gen, false),
            MacFullscreenAction::Noop
        );
    }

    #[test]
    fn macos_fullscreen_close_cancelled_by_reopen_or_show_mid_exit() {
        let mut sm = MacFullscreenCloseMachine::default();
        sm.attach(2, 0x2000, true);

        let vis_gen = match sm.on_close_requested(2, 0x2000, true, true) {
            MacFullscreenAction::RequestFullscreenExitAndArmFallback { visibility_gen, .. } => {
                visibility_gen
            }
            other => panic!("expected RequestFullscreenExitAndArmFallback, got {other:?}"),
        };
        assert_eq!(
            sm.on_native_event(2, 0x2000, NativeFullscreenEvent::WillExit),
            MacFullscreenAction::Noop
        );

        // User clicks Dock / tray icon mid-exit -> cancels pending close synchronously!
        assert!(sm.invalidate_pending_close());
        assert!(!sm.is_pending_close_still_active(2, 0x2000, 2, 0x2000, vis_gen));

        // Late DidExit and stale fallback timer must BOTH be no-ops (never hide reopened window!).
        assert_eq!(
            sm.on_native_event(2, 0x2000, NativeFullscreenEvent::DidExit),
            MacFullscreenAction::Noop
        );
        assert!(!sm.confirm_deferred_hide_ready(2, 0x2000, 2, 0x2000, vis_gen, false));
        assert_eq!(
            sm.on_fallback_timeout(2, 0x2000, vis_gen, false),
            MacFullscreenAction::Noop
        );
        assert!(!sm.is_fullscreen_or_closing());
    }

    #[test]
    fn macos_fullscreen_close_during_entry_waits_for_did_enter_then_exits_once() {
        let mut sm = MacFullscreenCloseMachine::default();
        sm.attach(3, 0x3000, false);

        assert_eq!(
            sm.on_native_event(3, 0x3000, NativeFullscreenEvent::WillEnter),
            MacFullscreenAction::Noop
        );

        // Close requested mid-entry: waits for DidEnter without calling set_fullscreen yet.
        let enter_gen = match sm.on_close_requested(3, 0x3000, false, true) {
            MacFullscreenAction::WaitAndArmFallback {
                instance_id: 3,
                native_window_id: 0x3000,
                visibility_gen,
            } => visibility_gen,
            other => panic!("expected WaitAndArmFallback, got {other:?}"),
        };
        // Duplicate close while Entering is a no-op.
        assert_eq!(
            sm.on_close_requested(3, 0x3000, false, true),
            MacFullscreenAction::Noop
        );

        // DidEnter fires -> NOW requests fullscreen exit once with a strictly newer gen!
        let exit_gen = match sm.on_native_event(3, 0x3000, NativeFullscreenEvent::DidEnter) {
            MacFullscreenAction::RequestFullscreenExitAndArmFallback {
                instance_id: 3,
                native_window_id: 0x3000,
                visibility_gen,
            } => visibility_gen,
            other => panic!("expected RequestFullscreenExitAndArmFallback, got {other:?}"),
        };
        assert!(exit_gen > enter_gen);

        // Earlier Entering-phase fallback timer is stale and ignored.
        assert_eq!(
            sm.on_fallback_timeout(3, 0x3000, enter_gen, true),
            MacFullscreenAction::Noop
        );

        // WillExit + DidExit completes the deferred hide cleanly.
        assert_eq!(
            sm.on_native_event(3, 0x3000, NativeFullscreenEvent::WillExit),
            MacFullscreenAction::Noop
        );
        assert_eq!(
            sm.on_native_event(3, 0x3000, NativeFullscreenEvent::DidExit),
            MacFullscreenAction::CompleteDeferredHide {
                instance_id: 3,
                native_window_id: 0x3000,
                visibility_gen: exit_gen,
            }
        );
    }

    #[test]
    fn macos_fullscreen_stale_instance_and_missing_notification_fallback_and_failed_exit() {
        let mut sm = MacFullscreenCloseMachine::default();
        sm.attach(4, 0x4000, true);

        // Stale instance or stale NSWindow notifications are ignored.
        assert_eq!(
            sm.on_native_event(3, 0x4000, NativeFullscreenEvent::DidExit),
            MacFullscreenAction::Noop
        );
        assert_eq!(
            sm.on_native_event(4, 0x9999, NativeFullscreenEvent::DidExit),
            MacFullscreenAction::Noop
        );

        // Missing DidExit notification: 3s fallback cancels close & reveals (NEVER hides!).
        let gen1 = match sm.on_close_requested(4, 0x4000, true, true) {
            MacFullscreenAction::RequestFullscreenExitAndArmFallback { visibility_gen, .. } => {
                visibility_gen
            }
            other => panic!("expected RequestFullscreenExitAndArmFallback, got {other:?}"),
        };
        assert_eq!(
            sm.on_fallback_timeout(4, 0x4000, gen1, true),
            MacFullscreenAction::CancelAndReveal {
                instance_id: 4,
                native_window_id: 0x4000,
            }
        );
        // Late DidExit arriving after fallback cancelled close MUST NOT hide!
        assert_eq!(
            sm.on_native_event(4, 0x4000, NativeFullscreenEvent::DidExit),
            MacFullscreenAction::Noop
        );

        // Re-enter fullscreen and simulate set_fullscreen(false) returning Err:
        // immediately cancels and reveals without hiding.
        sm.attach(5, 0x5000, true);
        let gen2 = match sm.on_close_requested(5, 0x5000, true, true) {
            MacFullscreenAction::RequestFullscreenExitAndArmFallback { visibility_gen, .. } => {
                visibility_gen
            }
            other => panic!("expected RequestFullscreenExitAndArmFallback, got {other:?}"),
        };
        assert_eq!(
            sm.on_exit_request_failed(5, 0x5000, gen2, true),
            MacFullscreenAction::CancelAndReveal {
                instance_id: 5,
                native_window_id: 0x5000,
            }
        );
        assert!(!sm.confirm_deferred_hide_ready(5, 0x5000, 5, 0x5000, gen2, false));
    }

    #[test]
    fn tier2_destroy_gate_blocks_eviction_during_fullscreen_transition_or_visible_window() {
        // Stale phase / instance mismatch -> SkipStale.
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Visible, 1, 1, false, false, false, false),
            Tier2DestroyGate::SkipStale
        );
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Destroying, 2, 1, false, false, false, false),
            Tier2DestroyGate::SkipStale
        );
        // Lease held -> AbortByLease.
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Destroying, 1, 1, true, false, false, false),
            Tier2DestroyGate::AbortByLease
        );
        // Native fullscreen or pending fullscreen-close -> AbortStillActive (NEVER destroy!).
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Destroying, 1, 1, false, false, false, true),
            Tier2DestroyGate::AbortStillActive {
                visible: true,
                minimized: false,
            }
        );
        // Window still visible or minimized -> AbortStillActive.
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Destroying, 1, 1, false, true, false, false),
            Tier2DestroyGate::AbortStillActive {
                visible: true,
                minimized: false,
            }
        );
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Destroying, 1, 1, false, false, true, false),
            Tier2DestroyGate::AbortStillActive {
                visible: false,
                minimized: true,
            }
        );
        // Truly hidden, matching instance, no lease, no fullscreen -> Proceed.
        assert_eq!(
            evaluate_tier2_destroy_gate(MainPhase::Destroying, 1, 1, false, false, false, false),
            Tier2DestroyGate::Proceed
        );
    }
}
