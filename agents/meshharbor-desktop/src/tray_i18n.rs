// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Tray and desktop-companion UI language (`en` and `zh-CN`).
//!
//! Resolution order matches the web UI (`ui/src/plugins/i18n.ts`):
//! 1. Saved explicit choice (`"en"` or `"zh-CN"`) in per-user `desktop-state.json`.
//! 2. OS UI locale: any `zh*` (`zh`, `zh-CN`, `zh-Hans`, `zh-TW`, …) → `zh-CN`;
//!    everything else → `en`.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use meshharbor_node_core::desktop_state;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Runtime};

/// Supported UI languages for the desktop companion and tray menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    En,
    ZhCn,
}

impl Lang {
    /// Canonical BCP-47 code persisted in state and exchanged with webviews.
    pub const fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::ZhCn => "zh-CN",
        }
    }

    /// Parse a saved/explicit language choice (`"en"` or `"zh-CN"`).
    pub fn parse_saved(raw: &str) -> Option<Self> {
        let norm = raw.trim().replace('_', "-").to_ascii_lowercase();
        match norm.as_str() {
            "en" => Some(Lang::En),
            "zh-cn" => Some(Lang::ZhCn),
            _ => None,
        }
    }

    /// Map any OS locale tag (`zh`, `zh-CN`, `zh_CN.UTF-8`, `zh-TW`, `en_US.UTF-8`, …)
    /// to a supported language: any `zh*` → `ZhCn`, everything else → `En`.
    pub fn from_locale_tag(tag: &str) -> Self {
        let norm = tag.trim().replace('_', "-").to_ascii_lowercase();
        let primary = norm.split(['.', '@', ';', ' ']).next().unwrap_or("");
        if primary == "zh" || primary.starts_with("zh-") {
            Lang::ZhCn
        } else {
            Lang::En
        }
    }
}

/// Sentinel values for the cached language atomic (`0` = uninitialized).
const CACHE_UNSET: u8 = 0;
const CACHE_EN: u8 = 1;
const CACHE_ZH_CN: u8 = 2;

static CURRENT_LANG: AtomicU8 = AtomicU8::new(CACHE_UNSET);
static LANG_GENERATION: AtomicU64 = AtomicU64::new(0);

fn encode_lang(lang: Lang) -> u8 {
    match lang {
        Lang::En => CACHE_EN,
        Lang::ZhCn => CACHE_ZH_CN,
    }
}

fn decode_lang(v: u8) -> Option<Lang> {
    match v {
        CACHE_EN => Some(Lang::En),
        CACHE_ZH_CN => Some(Lang::ZhCn),
        _ => None,
    }
}

/// Resolve the effective language from an optional saved choice and an OS fallback.
pub fn resolve_lang(saved: Option<&str>, os_lang: Lang) -> Lang {
    saved.and_then(Lang::parse_saved).unwrap_or(os_lang)
}

/// Map a Win32 UI `LANGID` to a supported language.
/// Primary language ID (`lang_id & 0x03ff`) `0x04` is `LANG_CHINESE`, covering
/// `zh-CN`, `zh-TW`, `zh-HK`, `zh-SG`, `zh-Hans`, and `zh-Hant`.
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn lang_from_win32_langid(lang_id: u16) -> Lang {
    const LANG_CHINESE: u16 = 0x04;
    if (lang_id & 0x03ff) == LANG_CHINESE {
        Lang::ZhCn
    } else {
        Lang::En
    }
}

/// Pick the POSIX/gettext locale tag from standard environment variables:
/// `LC_ALL` → `LANGUAGE` (first colon-separated item) → `LC_MESSAGES` → `LANG`.
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub fn detect_locale_from_env(
    lc_all: Option<&str>,
    language: Option<&str>,
    lc_messages: Option<&str>,
    lang: Option<&str>,
) -> Option<String> {
    let clean = |v: Option<&str>| -> Option<String> {
        let s = v?.trim();
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    if let Some(v) = clean(lc_all) {
        return Some(v);
    }
    if let Some(list) = clean(language)
        && let Some(first) = list.split(':').map(str::trim).find(|s| !s.is_empty())
    {
        return Some(first.to_string());
    }
    if let Some(v) = clean(lc_messages) {
        return Some(v);
    }
    clean(lang)
}

#[cfg(not(target_os = "windows"))]
fn env_locale_tag() -> Option<String> {
    let lc_all = std::env::var("LC_ALL").ok();
    let language = std::env::var("LANGUAGE").ok();
    let lc_messages = std::env::var("LC_MESSAGES").ok();
    let lang = std::env::var("LANG").ok();
    detect_locale_from_env(
        lc_all.as_deref(),
        language.as_deref(),
        lc_messages.as_deref(),
        lang.as_deref(),
    )
}

#[cfg(target_os = "windows")]
pub fn detect_os_lang() -> Lang {
    // SAFETY: `GetUserDefaultUILanguage` takes no pointers and returns the
    // current user's Win32 UI LANGID.
    let lang_id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    lang_from_win32_langid(lang_id)
}

#[cfg(target_os = "macos")]
pub fn detect_os_lang() -> Lang {
    if let Some(tag) = env_locale_tag() {
        return Lang::from_locale_tag(&tag);
    }
    use std::ffi::{c_char, c_void};
    type CFArrayRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFIndex = isize;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFLocaleCopyPreferredLanguages() -> CFArrayRef;
        fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: u32,
        ) -> u8;
        fn CFRelease(cf: *const c_void);
    }
    // SAFETY: Standard macOS CoreFoundation ABI. `langs` is checked for null
    // and released once before return; `buf` is a live buffer of `buf.len()`.
    unsafe {
        let langs = CFLocaleCopyPreferredLanguages();
        if langs.is_null() {
            return Lang::En;
        }
        let result = if CFArrayGetCount(langs) > 0 {
            let first = CFArrayGetValueAtIndex(langs, 0) as CFStringRef;
            let mut buf = [0u8; 64];
            if !first.is_null()
                && CFStringGetCString(
                    first,
                    buf.as_mut_ptr().cast::<c_char>(),
                    buf.len() as CFIndex,
                    K_CF_STRING_ENCODING_UTF8,
                ) != 0
            {
                let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                std::str::from_utf8(&buf[..nul])
                    .map(Lang::from_locale_tag)
                    .unwrap_or(Lang::En)
            } else {
                Lang::En
            }
        } else {
            Lang::En
        };
        CFRelease(langs);
        result
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn detect_os_lang() -> Lang {
    env_locale_tag()
        .map(|tag| Lang::from_locale_tag(&tag))
        .unwrap_or(Lang::En)
}

/// Active language for the tray and companion (cached after first load).
pub fn current_lang() -> Lang {
    if let Some(lang) = decode_lang(CURRENT_LANG.load(Ordering::Acquire)) {
        return lang;
    }
    let state = desktop_state::load();
    let lang = resolve_lang(state.ui_language.as_deref(), detect_os_lang());
    CURRENT_LANG.store(encode_lang(lang), Ordering::Release);
    lang
}

/// Monotonic counter bumped whenever the language changes at runtime.
pub fn language_generation() -> u64 {
    LANG_GENERATION.load(Ordering::Acquire)
}

/// Update the in-memory language cache and bump the generation counter.
pub fn set_cached_lang(lang: Lang) {
    CURRENT_LANG.store(encode_lang(lang), Ordering::Release);
    LANG_GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// Payload returned by `get_ui_language` and `set_ui_language`.
#[derive(Debug, Clone, Serialize)]
pub struct UiLanguageView {
    /// Active effective language (`"en"` or `"zh-CN"`).
    pub language: &'static str,
    /// Saved explicit choice, or `None` when following the OS locale.
    pub saved: Option<&'static str>,
}

/// Return the companion's effective UI language and whether it was saved explicitly.
#[tauri::command]
pub async fn get_ui_language() -> UiLanguageView {
    tokio::task::spawn_blocking(|| {
        let state = desktop_state::load();
        let saved = state.ui_language.as_deref().and_then(Lang::parse_saved);
        let effective = saved.unwrap_or_else(detect_os_lang);
        CURRENT_LANG.store(encode_lang(effective), Ordering::Release);
        UiLanguageView {
            language: effective.code(),
            saved: saved.map(Lang::code),
        }
    })
    .await
    .unwrap_or_else(|_| {
        let effective = current_lang();
        UiLanguageView {
            language: effective.code(),
            saved: None,
        }
    })
}

/// Save an explicit UI language (`"en"` or `"zh-CN"`), refresh the tray menu
/// immediately, and broadcast the change to every open webview.
#[tauri::command]
pub async fn set_ui_language<R: Runtime>(
    app: AppHandle<R>,
    language: String,
) -> Result<UiLanguageView, String> {
    let lang = Lang::parse_saved(&language).ok_or_else(|| {
        format!("unsupported language: {language} (expected \"en\" or \"zh-CN\")")
    })?;
    tokio::task::spawn_blocking(move || {
        desktop_state::update(|state| {
            state.ui_language = Some(lang.code().to_string());
        })
        .map_err(|e| format!("saving the desktop state: {e}"))
    })
    .await
    .map_err(|e| format!("task join: {e}"))??;
    set_cached_lang(lang);
    let app_main = app.clone();
    let _ = app.run_on_main_thread(move || {
        crate::tray::refresh_language(&app_main);
    });
    let _ = app.emit("meshharbor:language", lang.code());
    Ok(UiLanguageView {
        language: lang.code(),
        saved: Some(lang.code()),
    })
}

// ─── Localized tray & dialog strings ────────────────────────────────────────

pub const fn app_name(_lang: Lang) -> &'static str {
    "MeshHarbor"
}

pub const fn login_ellipsis(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Sign in…",
        Lang::ZhCn => "登录…",
    }
}

pub const fn sign_in_again_ellipsis(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Sign in again…",
        Lang::ZhCn => "需要重新登录…",
    }
}

#[allow(dead_code)]
pub const fn sign_in_ellipsis(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Sign in…",
        Lang::ZhCn => "登录账号…",
    }
}

#[allow(dead_code)]
pub const fn switch_account(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Switch account…",
        Lang::ZhCn => "切换账号…",
    }
}

pub const fn accounts_submenu(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Accounts",
        Lang::ZhCn => "账号",
    }
}

#[allow(dead_code)]
pub const fn active_label(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Active",
        Lang::ZhCn => "当前",
    }
}

pub const fn add_account_ellipsis(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Add Account…",
        Lang::ZhCn => "添加账号…",
    }
}

pub const fn manage_profiles_ellipsis(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Manage Profiles…",
        Lang::ZhCn => "管理账号资料…",
    }
}

pub const fn sign_out_account(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Sign Out",
        Lang::ZhCn => "退出登录",
    }
}

pub const fn invited_only(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Guest Access",
        Lang::ZhCn => "访客访问",
    }
}

pub fn guest_access_count(lang: Lang, count: usize) -> String {
    match lang {
        Lang::En => format!("Guest Access · {count}"),
        Lang::ZhCn => format!("访客访问 · {count}"),
    }
}

pub const fn join_invite(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Join with Invite Code…",
        Lang::ZhCn => "使用邀请码加入…",
    }
}

pub const fn network_devices(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Network devices",
        Lang::ZhCn => "网络中的设备",
    }
}

pub const fn invitations(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Invitations",
        Lang::ZhCn => "邀请",
    }
}

pub const fn open_meshharbor(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Open MeshHarbor",
        Lang::ZhCn => "打开 MeshHarbor",
    }
}

pub const fn open_globe(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Network Map",
        Lang::ZhCn => "网络地图",
    }
}

pub const fn admin_console(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Admin console…",
        Lang::ZhCn => "管理控制台…",
    }
}

pub const fn start_recording(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Start recording",
        Lang::ZhCn => "开始录制",
    }
}

pub fn stop_recording(lang: Lang, elapsed: &str) -> String {
    match lang {
        Lang::En => format!("Stop recording ({elapsed})"),
        Lang::ZhCn => format!("停止录制 ({elapsed})"),
    }
}

pub fn tooltip_recording(lang: Lang, elapsed: &str) -> String {
    match lang {
        Lang::En => format!("MeshHarbor — recording {elapsed}"),
        Lang::ZhCn => format!("MeshHarbor — 正在录制 {elapsed}"),
    }
}

pub fn tooltip_remote_recording(lang: Lang, who: &str, elapsed: &str) -> String {
    match lang {
        Lang::En => format!("MeshHarbor — {who} is recording, {elapsed}"),
        Lang::ZhCn => format!("MeshHarbor — {who} 正在录制，{elapsed}"),
    }
}

pub const fn keep_busy_off(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Keep busy: off",
        Lang::ZhCn => "保持活跃：关",
    }
}

pub const fn keep_busy_unavailable(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Keep busy: unavailable",
        Lang::ZhCn => "保持活跃：不可用",
    }
}

pub const fn start_keep_busy(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Start keep busy",
        Lang::ZhCn => "开启保持活跃",
    }
}

pub const fn keep_busy_pattern_fallback(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Pattern",
        Lang::ZhCn => "默认模式",
    }
}

pub fn stop_keep_busy(lang: Lang, pattern: &str, phase: &str) -> String {
    match lang {
        Lang::En => format!("Stop keep busy ({pattern} · {phase})"),
        Lang::ZhCn => format!("停止保持活跃（{pattern} · {phase}）"),
    }
}

pub const fn onboarding(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Onboarding…",
        Lang::ZhCn => "设备接入…",
    }
}

pub const fn welcome_tour(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Welcome tour…",
        Lang::ZhCn => "欢迎引导…",
    }
}

pub const fn check_updates(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Check for Updates",
        Lang::ZhCn => "检查更新",
    }
}

/// Format a version or feed tag (`"7.0.0"`, `"agent-v7.0.0"`, `"7.1.0"`,
/// `"7.1.2"`) using MeshHarbor's generation display style (`"v7"`, `"v7.1"`,
/// `"v7.1.2"`), while preserving legacy `0.x.y` strings (`"0.4.217"`).
pub fn format_display_version(raw: &str) -> String {
    let s = raw.trim();
    let s = s
        .strip_prefix("agent-v")
        .or_else(|| s.strip_prefix("AGENT-V"))
        .unwrap_or(s);
    let s = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s)
        .trim();
    if s.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && !parts[0].starts_with('0')
    {
        if parts[1] == "0" && parts[2] == "0" {
            return format!("v{}", parts[0]);
        }
        if parts[2] == "0" && !parts[1].starts_with('0') {
            return format!("v{}.{}", parts[0], parts[1]);
        }
        return format!("v{s}");
    }
    if (parts.len() == 1 || parts.len() == 2)
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && !parts[0].starts_with('0')
    {
        return format!("v{s}");
    }
    s.to_string()
}

pub fn update_ready(lang: Lang, version: &str) -> String {
    let ver = format_display_version(version);
    match lang {
        Lang::En => format!("Update Ready ({ver}) — Install"),
        Lang::ZhCn => format!("有新版本（{ver}）· 点击升级"),
    }
}

pub fn update_available(lang: Lang, version: &str) -> String {
    let ver = format_display_version(version);
    match lang {
        Lang::En => format!("Update Available ({ver})"),
        Lang::ZhCn => format!("发现新版本（{ver}）"),
    }
}

pub const fn open_logs(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Open Logs Folder",
        Lang::ZhCn => "打开日志文件夹",
    }
}

pub const fn quit(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Quit",
        Lang::ZhCn => "退出",
    }
}

pub const fn choose_exposed_features(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Choose exposed features…",
        Lang::ZhCn => "选择开放的功能…",
    }
}

pub const fn no_devices_yet(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "No devices yet",
        Lang::ZhCn => "暂无设备",
    }
}

pub fn approve_in_browser(lang: Lang, code: &str) -> String {
    match lang {
        Lang::En => format!("Approve in your browser — code {code}"),
        Lang::ZhCn => format!("请在浏览器中批准 — 验证码 {code}"),
    }
}

pub const fn working(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Working…",
        Lang::ZhCn => "处理中…",
    }
}

pub fn failed(lang: Lang, err: &str) -> String {
    match lang {
        Lang::En => format!("Failed: {err}"),
        Lang::ZhCn => format!("失败：{err}"),
    }
}

pub const fn not_signed_in(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Not signed in",
        Lang::ZhCn => "未登录",
    }
}

pub const fn an_organization(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "an organization",
        Lang::ZhCn => "某个组织",
    }
}

pub fn format_remaining(lang: Lang, access_until_ms: i64, now_ms: i64) -> String {
    match lang {
        Lang::En => meshharbor_node_core::device_invite::remaining_words(access_until_ms, now_ms),
        Lang::ZhCn => {
            let mins = (access_until_ms - now_ms).max(0) / 60_000;
            if mins < 1 {
                "不足 1 分钟".to_string()
            } else if mins < 60 {
                format!("{mins} 分钟")
            } else if mins < 24 * 60 {
                let h = mins / 60;
                let m = mins % 60;
                if m == 0 {
                    format!("{h} 小时")
                } else {
                    format!("{h} 小时 {m} 分钟")
                }
            } else {
                let d = mins / (24 * 60);
                let h = (mins / 60) % 24;
                if h == 0 {
                    format!("{d} 天")
                } else {
                    format!("{d} 天 {h} 小时")
                }
            }
        }
    }
}

pub fn temporary_device_left(lang: Lang, left: &str) -> String {
    match lang {
        Lang::En => format!("Temporary device · {left} left"),
        Lang::ZhCn => format!("临时设备 · 剩余 {left}"),
    }
}

pub fn managed_by_left(lang: Lang, inviter: &str, left: &str) -> String {
    match lang {
        Lang::En => format!("Managed by {inviter} · {left} left"),
        Lang::ZhCn => format!("由 {inviter} 管理 · 剩余 {left}"),
    }
}

pub fn invitations_next_ends(lang: Lang, count: usize, left: &str) -> String {
    match lang {
        Lang::En => format!("{count} invitations · next ends in {left}"),
        Lang::ZhCn => format!("{count} 个邀请 · 最早于 {left} 后到期"),
    }
}

pub const fn service_not_running(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "MeshHarbor service is not running",
        Lang::ZhCn => "MeshHarbor 服务未运行",
    }
}

pub const fn no_address_yet(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "no address yet",
        Lang::ZhCn => "暂无地址",
    }
}

pub fn device_status_offline(lang: Lang, name: &str, ip: &str) -> String {
    match lang {
        Lang::En => format!("{name} · {ip} (offline)"),
        Lang::ZhCn => format!("{name} · {ip}（离线）"),
    }
}

pub fn signed_in_status(
    lang: Lang,
    email: Option<&str>,
    device: &str,
    ip: &str,
    connected: bool,
) -> String {
    match email.map(str::trim).filter(|s| !s.is_empty()) {
        Some(email) => {
            if connected {
                format!("{email} · {device} ({ip})")
            } else {
                match lang {
                    Lang::En => format!("{email} · {device} ({ip}, offline)"),
                    Lang::ZhCn => format!("{email} · {device}（{ip}，离线）"),
                }
            }
        }
        None => {
            if connected {
                format!("{device} · {ip}")
            } else {
                device_status_offline(lang, device, ip)
            }
        }
    }
}

pub const fn reauth_required_plain(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Sign in again",
        Lang::ZhCn => "需要重新登录",
    }
}

pub fn reauth_status_org(lang: Lang, org: &str) -> String {
    let org = org.trim();
    if org.is_empty() {
        return reauth_required_plain(lang).to_string();
    }
    match lang {
        Lang::En => format!("Sign in again — {org}"),
        Lang::ZhCn => format!("需要重新登录 — {org}"),
    }
}

pub const fn profile_signed_out_caption(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Signed out",
        Lang::ZhCn => "已退出登录",
    }
}

pub const fn no_saved_accounts(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "No saved accounts",
        Lang::ZhCn => "暂无已保存账号",
    }
}

#[allow(dead_code)]
pub fn switching_to(lang: Lang, account: &str) -> String {
    match lang {
        Lang::En => format!("Switching to {account}…"),
        Lang::ZhCn => format!("正在切换到 {account}…"),
    }
}

pub const fn signed_out_reload_pending(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Signed out locally; device service reload is still pending.",
        Lang::ZhCn => "已在本地退出登录；设备服务仍在等待重新加载。",
    }
}

pub fn profile_menu_label(
    lang: Lang,
    display: &str,
    server_host: Option<&str>,
    active: bool,
    credential_state: &str,
) -> String {
    profile_menu_label_with_tenant(lang, display, server_host, None, active, credential_state)
}

pub fn profile_menu_label_with_tenant(
    lang: Lang,
    display: &str,
    server_host: Option<&str>,
    tenant_or_org: Option<&str>,
    active: bool,
    credential_state: &str,
) -> String {
    let mut base = match server_host.map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) => format!("{display} ({h})"),
        None => display.to_string(),
    };
    if let Some(org) = tenant_or_org.map(str::trim).filter(|o| !o.is_empty()) {
        base = format!("{base} · {org}");
    }
    if active {
        format!("✓ {base} — {}", active_label(lang))
    } else if credential_state == "reauthRequired" {
        format!("{base} — {}", reauth_required_plain(lang))
    } else if credential_state == "signedOut" {
        format!("{base} — {}", profile_signed_out_caption(lang))
    } else {
        base
    }
}

pub fn gui_error_summary(lang: Lang, err: &crate::error_map::GuiError) -> String {
    use crate::error_map::*;
    match err.code.as_str() {
        CODE_SERVICE_UNAVAILABLE => match lang {
            Lang::En => "The device service is unavailable.".into(),
            Lang::ZhCn => "设备服务暂不可用。".into(),
        },
        CODE_SERVICE_BUSY => match lang {
            Lang::En => "The device service is busy. Try again shortly.".into(),
            Lang::ZhCn => "设备服务正忙。请稍后重试。".into(),
        },
        CODE_NOT_ALLOWED => match lang {
            Lang::En => "This action isn’t available here.".into(),
            Lang::ZhCn => "此处无法执行此操作。".into(),
        },
        CODE_ADMIN_REQUIRED => match lang {
            Lang::En => "This action requires a device administrator.".into(),
            Lang::ZhCn => "此操作需要设备管理员权限。".into(),
        },
        CODE_POLICY_BLOCKED => match lang {
            Lang::En => "Device policy blocks this action.".into(),
            Lang::ZhCn => "设备策略阻止了此操作。".into(),
        },
        CODE_SERVER_UNREACHABLE => match lang {
            Lang::En => "Couldn’t reach the server. Try again.".into(),
            Lang::ZhCn => "无法连接服务器。请重试。".into(),
        },
        CODE_SERVER_TRUST => match lang {
            Lang::En => "Couldn’t verify the server.".into(),
            Lang::ZhCn => "无法验证服务器。".into(),
        },
        CODE_SERVER_URL_INVALID => match lang {
            Lang::En => "Enter a valid server URL.".into(),
            Lang::ZhCn => "请输入有效的服务器地址。".into(),
        },
        CODE_REAUTH_REQUIRED => match lang {
            Lang::En => "Sign in again to reconnect.".into(),
            Lang::ZhCn => "请重新登录以恢复连接。".into(),
        },
        CODE_INCOMPATIBLE_SERVICE => match lang {
            Lang::En => "Update MeshHarbor to use this feature.".into(),
            Lang::ZhCn => "请更新 MeshHarbor 后使用此功能。".into(),
        },
        CODE_ENCODER_UNAVAILABLE => match lang {
            Lang::En => "Video encoding information is unavailable.".into(),
            Lang::ZhCn => "视频编码信息暂不可用。".into(),
        },
        CODE_INVITE_INVALID => match lang {
            Lang::En => "This invite code is invalid.".into(),
            Lang::ZhCn => "此邀请码无效。".into(),
        },
        CODE_INVITE_EXPIRED => match lang {
            Lang::En => "This invitation has expired.".into(),
            Lang::ZhCn => "此邀请已过期。".into(),
        },
        CODE_INVITE_REVOKED => match lang {
            Lang::En => "This invitation was revoked.".into(),
            Lang::ZhCn => "此邀请已被撤销。".into(),
        },
        CODE_SIGNIN_TIMEOUT => match lang {
            Lang::En => "The sign-in request timed out. Start again.".into(),
            Lang::ZhCn => "登录请求已超时。请重新开始。".into(),
        },
        CODE_PROFILE_BUSY => match lang {
            Lang::En => "Account switch in progress. Try again shortly.".into(),
            Lang::ZhCn => "正在切换账号。请稍后重试。".into(),
        },
        CODE_PROFILE_STALE => match lang {
            Lang::En => "Account list updated. Try again.".into(),
            Lang::ZhCn => "账号列表已更新，请重试。".into(),
        },
        CODE_PROFILE_NEEDS_SIGNIN => match lang {
            Lang::En => "The saved credentials couldn’t be opened. Sign in again.".into(),
            Lang::ZhCn => "无法读取已保存的凭据。请重新登录。".into(),
        },
        CODE_CANCELLED => match lang {
            Lang::En => "Cancelled".into(),
            Lang::ZhCn => "已取消".into(),
        },
        _ => match (lang, err.reference_id.as_deref()) {
            (Lang::En, Some(id)) => format!("Something went wrong. Reference {id}"),
            (Lang::En, None) => "Something went wrong. Try again.".into(),
            (Lang::ZhCn, Some(id)) => format!("操作未完成。参考编号 {id}"),
            (Lang::ZhCn, None) => "操作未完成。请重试。".into(),
        },
    }
}

pub fn format_tray_error(lang: Lang, operation: &str, raw_or_wire: &str) -> String {
    let mapped = crate::error_map::map_error_text(operation, raw_or_wire);
    let summary = gui_error_summary(lang, &mapped);
    summary.chars().take(80).collect()
}

pub fn waiting_code_cancel(lang: Lang, code: &str) -> String {
    match lang {
        Lang::En => format!("Waiting ({code}) · click to cancel"),
        Lang::ZhCn => format!("等待批准 ({code}) · 点击取消"),
    }
}

pub const fn waiting_cancel(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Waiting… · click to cancel",
        Lang::ZhCn => "等待批准… · 点击取消",
    }
}

pub const fn signed_in(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Signed in",
        Lang::ZhCn => "已登录",
    }
}

pub fn signed_in_as(lang: Lang, email: &str) -> String {
    match lang {
        Lang::En => format!("Signed in as {email}"),
        Lang::ZhCn => format!("已登录：{email}"),
    }
}

pub fn session_unconfirmed(lang: Lang, email: &str) -> String {
    match lang {
        Lang::En => format!("{email} · offline / session unconfirmed"),
        Lang::ZhCn => format!("{email} · 离线或会话未确认"),
    }
}

pub fn leave_invite(lang: Lang, who: &str, left: &str) -> String {
    match lang {
        Lang::En => format!("Leave · {who} · {left} left"),
        Lang::ZhCn => format!("退出邀请 · {who} · 剩余 {left}"),
    }
}

// ─── FR-133 ("Move this device?" dialog strings) ───────────────────────────

#[allow(dead_code)]
pub const fn move_title(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Move this device?",
        Lang::ZhCn => "移动此设备？",
    }
}

#[allow(dead_code)]
pub const fn move_yes(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Move",
        Lang::ZhCn => "移动",
    }
}

#[allow(dead_code)]
pub const fn move_no(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Keep",
        Lang::ZhCn => "保留",
    }
}

#[allow(dead_code)]
pub fn move_belongs_to(lang: Lang, org: &str) -> String {
    match lang {
        Lang::En => format!("This device belongs to {org}."),
        Lang::ZhCn => format!("此设备属于 {org}。"),
    }
}

#[allow(dead_code)]
pub fn move_question(lang: Lang, org: &str) -> String {
    match lang {
        Lang::En => format!("This device belongs to {org}. Move it to your organization?"),
        Lang::ZhCn => format!("此设备属于 {org}。要将其移动到你的组织吗？"),
    }
}

#[allow(dead_code)]
pub fn move_open_link(lang: Lang, code: &str, url: &str) -> String {
    match lang {
        Lang::En => format!(
            "Open this link to approve moving the device, and check that the page shows the code {code}:\n\n{url}"
        ),
        Lang::ZhCn => {
            format!("请打开此链接批准移动此设备，并确认页面显示的验证码为 {code}：\n\n{url}")
        }
    }
}

#[allow(dead_code)]
pub const fn move_done_title(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Device moved",
        Lang::ZhCn => "设备已移动",
    }
}

#[allow(dead_code)]
pub fn move_done_body(lang: Lang, org: &str, notice: Option<&str>) -> String {
    match (lang, notice) {
        (Lang::En, Some(n)) => format!("This device is now enrolled in your organization.\n\n{n}"),
        (Lang::En, None) => {
            format!("This device has been moved to your organization and removed from {org}.")
        }
        (Lang::ZhCn, Some(n)) => format!("此设备现已加入你的组织。\n\n{n}"),
        (Lang::ZhCn, None) => format!("此设备已移动到你的组织，并已从 {org} 移除。"),
    }
}

#[allow(dead_code)]
pub const fn move_failed_title(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "The device was not moved",
        Lang::ZhCn => "设备未移动",
    }
}

#[allow(dead_code)]
pub const fn move_cancelled(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Move cancelled — device stayed in its current organization.",
        Lang::ZhCn => "已取消移动 — 设备仍保留在原组织中。",
    }
}

#[allow(dead_code)]
pub fn move_kept_notice(lang: Lang, org: &str) -> String {
    match lang {
        Lang::En => format!("Kept in {org}. Your account session was not linked to this device."),
        Lang::ZhCn => format!("已保留在 {org}。你的账号未与此设备关联。"),
    }
}

#[allow(dead_code)]
pub const fn move_in_progress(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Moving this device…",
        Lang::ZhCn => "正在移动此设备…",
    }
}

#[allow(dead_code)]
pub fn move_failed(lang: Lang, err: &str) -> String {
    match lang {
        Lang::En => format!("Could not move this device: {err}"),
        Lang::ZhCn => format!("无法移动此设备：{err}"),
    }
}

/// FR-139 — tray menu line shown while the org has at least one marked GPU server.
pub fn gpu_servers_free(lang: Lang, free: usize, total: usize) -> String {
    match lang {
        Lang::En => format!("GPU: {free}/{total} free"),
        Lang::ZhCn => format!("GPU：{free}/{total} 空闲"),
    }
}

/// FR-139 — tray menu line including fault count when any card/host is faulted.
pub fn gpu_servers_status(
    lang: Lang,
    free: usize,
    total: usize,
    fault_cards: usize,
    fault_hosts: usize,
) -> String {
    let base = gpu_servers_free(lang, free, total);
    if fault_cards > 0 {
        match lang {
            Lang::En => {
                let noun = if fault_cards == 1 { "fault" } else { "faults" };
                format!("{base} · {fault_cards} {noun}")
            }
            Lang::ZhCn => format!("{base} · {fault_cards} 故障"),
        }
    } else if fault_hosts > 0 {
        match lang {
            Lang::En => {
                let noun = if fault_hosts == 1 {
                    "host fault"
                } else {
                    "host faults"
                };
                format!("{base} · {fault_hosts} {noun}")
            }
            Lang::ZhCn => format!("{base} · {fault_hosts} 主机异常"),
        }
    } else {
        base
    }
}

// ─── Smart Mesh VPN tray quick-control strings ──────────────────────────────

pub const fn vpn_mode_rule(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Rule",
        Lang::ZhCn => "规则模式",
    }
}

pub const fn vpn_mode_global(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Global",
        Lang::ZhCn => "全局模式",
    }
}

pub const fn vpn_mode_direct(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Direct",
        Lang::ZhCn => "直连模式",
    }
}

pub const fn vpn_mode_label(lang: Lang, route_mode: &str) -> &'static str {
    if route_mode.eq_ignore_ascii_case("global") {
        vpn_mode_global(lang)
    } else if route_mode.eq_ignore_ascii_case("direct") {
        vpn_mode_direct(lang)
    } else {
        vpn_mode_rule(lang)
    }
}

pub fn vpn_status_on(
    lang: Lang,
    gateway_mode: &str,
    system_proxy_enabled: bool,
    route_mode: &str,
    target: Option<&str>,
) -> String {
    let mode = vpn_mode_label(lang, route_mode);
    let takeover = match (lang, gateway_mode, system_proxy_enabled) {
        (Lang::En, "tun", _) => "TUN",
        (Lang::ZhCn, "tun", _) => "TUN",
        (Lang::En, "router_mix", _) => "Router",
        (Lang::ZhCn, "router_mix", _) => "网关模式",
        (Lang::En, "proxy", true) => "System Proxy",
        (Lang::ZhCn, "proxy", true) => "系统代理",
        (Lang::En, _, _) => "Local Proxy",
        (Lang::ZhCn, _, _) => "本地代理",
    };
    match (lang, target.map(str::trim).filter(|s| !s.is_empty())) {
        (Lang::En, Some(t)) => format!("VPN: {takeover} · {mode} · {t}"),
        (Lang::En, None) => format!("VPN: {takeover} · {mode}"),
        (Lang::ZhCn, Some(t)) => format!("VPN：{takeover} · {mode} · {t}"),
        (Lang::ZhCn, None) => format!("VPN：{takeover} · {mode}"),
    }
}

pub const fn vpn_status_off(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "VPN: OFF",
        Lang::ZhCn => "VPN：已关闭",
    }
}

pub const fn vpn_status_applying(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "VPN: Applying…",
        Lang::ZhCn => "VPN：应用中…",
    }
}

pub const fn vpn_status_unavailable(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "VPN: Unavailable",
        Lang::ZhCn => "VPN：不可用",
    }
}

pub fn vpn_status_error(lang: Lang, summary: &str) -> String {
    match lang {
        Lang::En => format!("VPN: Error — {summary}"),
        Lang::ZhCn => format!("VPN：错误 — {summary}"),
    }
}

pub const fn vpn_status_start_failed(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "VPN: Start failed",
        Lang::ZhCn => "VPN：启动失败",
    }
}

pub const fn vpn_tun_mode(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "TUN Mode",
        Lang::ZhCn => "TUN 模式",
    }
}

pub const fn vpn_mode_submenu(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Proxy Mode",
        Lang::ZhCn => "代理模式",
    }
}

pub const fn vpn_system_proxy(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "System Proxy",
        Lang::ZhCn => "系统代理",
    }
}

pub const fn vpn_profiles_submenu(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Profiles",
        Lang::ZhCn => "订阅配置",
    }
}

pub const fn vpn_profile_auto(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "MeshHarbor Auto",
        Lang::ZhCn => "MeshHarbor 自动订阅",
    }
}

pub const fn vpn_profile_refresh_active(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Refresh Active Profile",
        Lang::ZhCn => "刷新当前配置",
    }
}

pub const fn vpn_proxy_groups_submenu(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Proxy Groups",
        Lang::ZhCn => "策略组",
    }
}

pub const fn vpn_test_active_group(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Test Active Group",
        Lang::ZhCn => "测试当前策略组",
    }
}

pub const fn vpn_stop(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Stop VPN",
        Lang::ZhCn => "停止 VPN",
    }
}

pub const fn vpn_open(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Open VPN",
        Lang::ZhCn => "打开 VPN",
    }
}

#[allow(dead_code)]
pub const fn vpn_proxy_group_submenu(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Proxy Node",
        Lang::ZhCn => "代理节点",
    }
}

#[allow(dead_code)]
pub fn vpn_proxy_group_with_name(lang: Lang, group_name: &str) -> String {
    let trimmed = group_name.trim();
    if trimmed.is_empty() {
        return vpn_proxy_group_submenu(lang).to_string();
    }
    match lang {
        Lang::En => format!("Proxy Node ({trimmed})"),
        Lang::ZhCn => format!("代理节点（{trimmed}）"),
    }
}

pub const fn vpn_no_nodes(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "No nodes available",
        Lang::ZhCn => "暂无可用节点",
    }
}

pub const fn vpn_all_groups_and_nodes(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "All groups and nodes…",
        Lang::ZhCn => "全部策略组与节点…",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_cjk(s: &str) -> bool {
        s.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
    }

    #[test]
    fn locale_tag_maps_any_zh_to_zh_cn_and_others_to_en() {
        for zh in [
            "zh",
            "zh-CN",
            "zh_CN",
            "zh_CN.UTF-8",
            "zh-Hans",
            "zh-Hans-CN",
            "zh-TW",
            "zh_HK.UTF-8",
            "ZH-SG",
        ] {
            assert_eq!(Lang::from_locale_tag(zh), Lang::ZhCn, "tag {zh}");
        }
        for other in [
            "",
            "C",
            "POSIX",
            "en",
            "en-US",
            "en_GB.UTF-8",
            "ja-JP",
            "zhx",
        ] {
            assert_eq!(Lang::from_locale_tag(other), Lang::En, "tag {other}");
        }
    }

    #[test]
    fn saved_choice_overrides_os_locale() {
        assert_eq!(resolve_lang(Some("en"), Lang::ZhCn), Lang::En);
        assert_eq!(resolve_lang(Some("zh-CN"), Lang::En), Lang::ZhCn);
        assert_eq!(resolve_lang(Some("zh_cn"), Lang::En), Lang::ZhCn);
        assert_eq!(resolve_lang(Some("fr-FR"), Lang::ZhCn), Lang::ZhCn);
        assert_eq!(resolve_lang(None, Lang::ZhCn), Lang::ZhCn);
        assert_eq!(resolve_lang(None, Lang::En), Lang::En);
    }

    #[test]
    fn env_precedence_and_win32_langid() {
        assert_eq!(
            detect_locale_from_env(Some("zh_CN.UTF-8"), Some("en"), Some("en"), Some("en")),
            Some("zh_CN.UTF-8".into())
        );
        assert_eq!(
            detect_locale_from_env(Some(""), Some("zh_TW:en_US"), Some("en"), Some("en")),
            Some("zh_TW".into())
        );
        assert_eq!(
            detect_locale_from_env(None, None, Some("zh_CN"), Some("en_US")),
            Some("zh_CN".into())
        );
        assert_eq!(
            detect_locale_from_env(None, None, None, Some("en_US.UTF-8")),
            Some("en_US.UTF-8".into())
        );
        assert_eq!(detect_locale_from_env(None, None, None, None), None);

        // Win32 LANGID primary language 0x04 = Chinese
        assert_eq!(lang_from_win32_langid(0x0804), Lang::ZhCn); // zh-CN
        assert_eq!(lang_from_win32_langid(0x0404), Lang::ZhCn); // zh-TW
        assert_eq!(lang_from_win32_langid(0x0c04), Lang::ZhCn); // zh-HK
        assert_eq!(lang_from_win32_langid(0x1004), Lang::ZhCn); // zh-SG
        assert_eq!(lang_from_win32_langid(0x0409), Lang::En); // en-US
        assert_eq!(lang_from_win32_langid(0x0411), Lang::En); // ja-JP
    }

    #[test]
    fn every_tray_label_and_fr133_prompt_has_non_empty_en_and_zh_cn() {
        let pairs: Vec<(&str, String, String)> = vec![
            (
                "login_ellipsis",
                login_ellipsis(Lang::En).into(),
                login_ellipsis(Lang::ZhCn).into(),
            ),
            (
                "sign_in_ellipsis",
                sign_in_ellipsis(Lang::En).into(),
                sign_in_ellipsis(Lang::ZhCn).into(),
            ),
            (
                "sign_in_again_ellipsis",
                sign_in_again_ellipsis(Lang::En).into(),
                sign_in_again_ellipsis(Lang::ZhCn).into(),
            ),
            (
                "accounts_submenu",
                accounts_submenu(Lang::En).into(),
                accounts_submenu(Lang::ZhCn).into(),
            ),
            (
                "active_label",
                active_label(Lang::En).into(),
                active_label(Lang::ZhCn).into(),
            ),
            (
                "add_account_ellipsis",
                add_account_ellipsis(Lang::En).into(),
                add_account_ellipsis(Lang::ZhCn).into(),
            ),
            (
                "manage_profiles_ellipsis",
                manage_profiles_ellipsis(Lang::En).into(),
                manage_profiles_ellipsis(Lang::ZhCn).into(),
            ),
            (
                "signed_out_reload_pending",
                signed_out_reload_pending(Lang::En).into(),
                signed_out_reload_pending(Lang::ZhCn).into(),
            ),
            (
                "switch_account",
                switch_account(Lang::En).into(),
                switch_account(Lang::ZhCn).into(),
            ),
            (
                "sign_out_account",
                sign_out_account(Lang::En).into(),
                sign_out_account(Lang::ZhCn).into(),
            ),
            (
                "invited_only",
                invited_only(Lang::En).into(),
                invited_only(Lang::ZhCn).into(),
            ),
            (
                "join_invite",
                join_invite(Lang::En).into(),
                join_invite(Lang::ZhCn).into(),
            ),
            (
                "network_devices",
                network_devices(Lang::En).into(),
                network_devices(Lang::ZhCn).into(),
            ),
            (
                "invitations",
                invitations(Lang::En).into(),
                invitations(Lang::ZhCn).into(),
            ),
            (
                "open_meshharbor",
                open_meshharbor(Lang::En).into(),
                open_meshharbor(Lang::ZhCn).into(),
            ),
            (
                "open_globe",
                open_globe(Lang::En).into(),
                open_globe(Lang::ZhCn).into(),
            ),
            (
                "admin_console",
                admin_console(Lang::En).into(),
                admin_console(Lang::ZhCn).into(),
            ),
            (
                "gpu_servers_free",
                gpu_servers_free(Lang::En, 3, 8),
                gpu_servers_free(Lang::ZhCn, 3, 8),
            ),
            (
                "start_recording",
                start_recording(Lang::En).into(),
                start_recording(Lang::ZhCn).into(),
            ),
            (
                "stop_recording",
                stop_recording(Lang::En, "1:23"),
                stop_recording(Lang::ZhCn, "1:23"),
            ),
            (
                "tooltip_recording",
                tooltip_recording(Lang::En, "1:23"),
                tooltip_recording(Lang::ZhCn, "1:23"),
            ),
            (
                "tooltip_remote_recording",
                tooltip_remote_recording(Lang::En, "Tester", "0:05"),
                tooltip_remote_recording(Lang::ZhCn, "Tester", "0:05"),
            ),
            (
                "keep_busy_off",
                keep_busy_off(Lang::En).into(),
                keep_busy_off(Lang::ZhCn).into(),
            ),
            (
                "keep_busy_unavailable",
                keep_busy_unavailable(Lang::En).into(),
                keep_busy_unavailable(Lang::ZhCn).into(),
            ),
            (
                "start_keep_busy",
                start_keep_busy(Lang::En).into(),
                start_keep_busy(Lang::ZhCn).into(),
            ),
            (
                "keep_busy_pattern_fallback",
                keep_busy_pattern_fallback(Lang::En).into(),
                keep_busy_pattern_fallback(Lang::ZhCn).into(),
            ),
            (
                "stop_keep_busy",
                stop_keep_busy(Lang::En, "Heart", "paused"),
                stop_keep_busy(Lang::ZhCn, "Heart", "paused"),
            ),
            (
                "onboarding",
                onboarding(Lang::En).into(),
                onboarding(Lang::ZhCn).into(),
            ),
            (
                "welcome_tour",
                welcome_tour(Lang::En).into(),
                welcome_tour(Lang::ZhCn).into(),
            ),
            (
                "check_updates",
                check_updates(Lang::En).into(),
                check_updates(Lang::ZhCn).into(),
            ),
            (
                "update_ready",
                update_ready(Lang::En, "agent-v0.4.217"),
                update_ready(Lang::ZhCn, "agent-v0.4.217"),
            ),
            (
                "update_available",
                update_available(Lang::En, "agent-v0.4.217"),
                update_available(Lang::ZhCn, "agent-v0.4.217"),
            ),
            (
                "open_logs",
                open_logs(Lang::En).into(),
                open_logs(Lang::ZhCn).into(),
            ),
            ("quit", quit(Lang::En).into(), quit(Lang::ZhCn).into()),
            (
                "choose_exposed_features",
                choose_exposed_features(Lang::En).into(),
                choose_exposed_features(Lang::ZhCn).into(),
            ),
            (
                "no_devices_yet",
                no_devices_yet(Lang::En).into(),
                no_devices_yet(Lang::ZhCn).into(),
            ),
            (
                "approve_in_browser",
                approve_in_browser(Lang::En, "ABCD-1234"),
                approve_in_browser(Lang::ZhCn, "ABCD-1234"),
            ),
            (
                "working",
                working(Lang::En).into(),
                working(Lang::ZhCn).into(),
            ),
            (
                "failed",
                failed(Lang::En, "timeout"),
                failed(Lang::ZhCn, "timeout"),
            ),
            (
                "not_signed_in",
                not_signed_in(Lang::En).into(),
                not_signed_in(Lang::ZhCn).into(),
            ),
            (
                "an_organization",
                an_organization(Lang::En).into(),
                an_organization(Lang::ZhCn).into(),
            ),
            (
                "temporary_device_left",
                temporary_device_left(Lang::En, "2 h"),
                temporary_device_left(Lang::ZhCn, "2 小时"),
            ),
            (
                "managed_by_left",
                managed_by_left(Lang::En, "Alex", "2 h"),
                managed_by_left(Lang::ZhCn, "Alex", "2 小时"),
            ),
            (
                "invitations_next_ends",
                invitations_next_ends(Lang::En, 2, "1 h"),
                invitations_next_ends(Lang::ZhCn, 2, "1 小时"),
            ),
            (
                "service_not_running",
                service_not_running(Lang::En).into(),
                service_not_running(Lang::ZhCn).into(),
            ),
            (
                "no_address_yet",
                no_address_yet(Lang::En).into(),
                no_address_yet(Lang::ZhCn).into(),
            ),
            (
                "device_status_offline",
                device_status_offline(Lang::En, "device-a", "192.0.2.10"),
                device_status_offline(Lang::ZhCn, "device-a", "192.0.2.10"),
            ),
            (
                "waiting_code_cancel",
                waiting_code_cancel(Lang::En, "ABCD-1234"),
                waiting_code_cancel(Lang::ZhCn, "ABCD-1234"),
            ),
            (
                "waiting_cancel",
                waiting_cancel(Lang::En).into(),
                waiting_cancel(Lang::ZhCn).into(),
            ),
            (
                "signed_in",
                signed_in(Lang::En).into(),
                signed_in(Lang::ZhCn).into(),
            ),
            (
                "signed_in_as",
                signed_in_as(Lang::En, "user@example.test"),
                signed_in_as(Lang::ZhCn, "user@example.test"),
            ),
            (
                "session_unconfirmed",
                session_unconfirmed(Lang::En, "user@example.test"),
                session_unconfirmed(Lang::ZhCn, "user@example.test"),
            ),
            (
                "leave_invite",
                leave_invite(Lang::En, "Alex", "2 h"),
                leave_invite(Lang::ZhCn, "Alex", "2 小时"),
            ),
            // FR-133 "Move this device?" coordination strings
            (
                "move_title",
                move_title(Lang::En).into(),
                move_title(Lang::ZhCn).into(),
            ),
            (
                "move_yes",
                move_yes(Lang::En).into(),
                move_yes(Lang::ZhCn).into(),
            ),
            (
                "move_no",
                move_no(Lang::En).into(),
                move_no(Lang::ZhCn).into(),
            ),
            (
                "move_belongs_to",
                move_belongs_to(Lang::En, "Acme"),
                move_belongs_to(Lang::ZhCn, "Acme"),
            ),
            (
                "move_question",
                move_question(Lang::En, "Acme"),
                move_question(Lang::ZhCn, "Acme"),
            ),
            (
                "move_open_link",
                move_open_link(Lang::En, "ABCD-1234", "https://centre.example.test/login"),
                move_open_link(Lang::ZhCn, "ABCD-1234", "https://centre.example.test/login"),
            ),
            (
                "move_done_title",
                move_done_title(Lang::En).into(),
                move_done_title(Lang::ZhCn).into(),
            ),
            (
                "move_done_body_clean",
                move_done_body(Lang::En, "Acme", None),
                move_done_body(Lang::ZhCn, "Acme", None),
            ),
            (
                "move_done_body_notice",
                move_done_body(Lang::En, "Acme", Some("Admin must remove old row.")),
                move_done_body(Lang::ZhCn, "Acme", Some("Admin must remove old row.")),
            ),
            (
                "move_failed_title",
                move_failed_title(Lang::En).into(),
                move_failed_title(Lang::ZhCn).into(),
            ),
            (
                "move_cancelled",
                move_cancelled(Lang::En).into(),
                move_cancelled(Lang::ZhCn).into(),
            ),
            (
                "move_kept_notice",
                move_kept_notice(Lang::En, "Acme"),
                move_kept_notice(Lang::ZhCn, "Acme"),
            ),
            (
                "move_in_progress",
                move_in_progress(Lang::En).into(),
                move_in_progress(Lang::ZhCn).into(),
            ),
            (
                "move_failed",
                move_failed(Lang::En, "denied"),
                move_failed(Lang::ZhCn, "denied"),
            ),
            // Smart Mesh VPN tray quick-control strings
            (
                "vpn_mode_rule",
                vpn_mode_rule(Lang::En).into(),
                vpn_mode_rule(Lang::ZhCn).into(),
            ),
            (
                "vpn_mode_global",
                vpn_mode_global(Lang::En).into(),
                vpn_mode_global(Lang::ZhCn).into(),
            ),
            (
                "vpn_mode_direct",
                vpn_mode_direct(Lang::En).into(),
                vpn_mode_direct(Lang::ZhCn).into(),
            ),
            (
                "vpn_status_on",
                vpn_status_on(Lang::En, "proxy", true, "rule", Some("HK-01")),
                vpn_status_on(Lang::ZhCn, "proxy", true, "rule", Some("HK-01")),
            ),
            (
                "vpn_status_off",
                vpn_status_off(Lang::En).into(),
                vpn_status_off(Lang::ZhCn).into(),
            ),
            (
                "vpn_status_applying",
                vpn_status_applying(Lang::En).into(),
                vpn_status_applying(Lang::ZhCn).into(),
            ),
            (
                "vpn_status_unavailable",
                vpn_status_unavailable(Lang::En).into(),
                vpn_status_unavailable(Lang::ZhCn).into(),
            ),
            (
                "vpn_status_error",
                vpn_status_error(Lang::En, "timeout"),
                vpn_status_error(Lang::ZhCn, "timeout"),
            ),
            (
                "vpn_status_start_failed",
                vpn_status_start_failed(Lang::En).into(),
                vpn_status_start_failed(Lang::ZhCn).into(),
            ),
            (
                "vpn_tun_mode",
                vpn_tun_mode(Lang::En).into(),
                vpn_tun_mode(Lang::ZhCn).into(),
            ),
            (
                "vpn_mode_submenu",
                vpn_mode_submenu(Lang::En).into(),
                vpn_mode_submenu(Lang::ZhCn).into(),
            ),
            (
                "vpn_system_proxy",
                vpn_system_proxy(Lang::En).into(),
                vpn_system_proxy(Lang::ZhCn).into(),
            ),
            (
                "vpn_profiles_submenu",
                vpn_profiles_submenu(Lang::En).into(),
                vpn_profiles_submenu(Lang::ZhCn).into(),
            ),
            (
                "vpn_profile_auto",
                vpn_profile_auto(Lang::En).into(),
                vpn_profile_auto(Lang::ZhCn).into(),
            ),
            (
                "vpn_profile_refresh_active",
                vpn_profile_refresh_active(Lang::En).into(),
                vpn_profile_refresh_active(Lang::ZhCn).into(),
            ),
            (
                "vpn_proxy_groups_submenu",
                vpn_proxy_groups_submenu(Lang::En).into(),
                vpn_proxy_groups_submenu(Lang::ZhCn).into(),
            ),
            (
                "vpn_test_active_group",
                vpn_test_active_group(Lang::En).into(),
                vpn_test_active_group(Lang::ZhCn).into(),
            ),
            (
                "vpn_stop",
                vpn_stop(Lang::En).into(),
                vpn_stop(Lang::ZhCn).into(),
            ),
            (
                "vpn_open",
                vpn_open(Lang::En).into(),
                vpn_open(Lang::ZhCn).into(),
            ),
            (
                "vpn_proxy_group_submenu",
                vpn_proxy_group_submenu(Lang::En).into(),
                vpn_proxy_group_submenu(Lang::ZhCn).into(),
            ),
            (
                "vpn_proxy_group_with_name",
                vpn_proxy_group_with_name(Lang::En, "HK"),
                vpn_proxy_group_with_name(Lang::ZhCn, "HK"),
            ),
            (
                "vpn_no_nodes",
                vpn_no_nodes(Lang::En).into(),
                vpn_no_nodes(Lang::ZhCn).into(),
            ),
            (
                "vpn_all_groups_and_nodes",
                vpn_all_groups_and_nodes(Lang::En).into(),
                vpn_all_groups_and_nodes(Lang::ZhCn).into(),
            ),
        ];

        assert_eq!(app_name(Lang::En), "MeshHarbor");
        assert_eq!(app_name(Lang::ZhCn), "MeshHarbor");
        assert_eq!(
            format_remaining(Lang::ZhCn, 50 * 3_600_000, 0),
            "2 天 2 小时"
        );
        assert_eq!(format_remaining(Lang::ZhCn, 48 * 3_600_000, 0), "2 天");
        assert_eq!(format_remaining(Lang::ZhCn, 3_600_000, 0), "1 小时");
        assert_eq!(
            format_remaining(Lang::ZhCn, 3_600_000 + 5 * 60_000, 0),
            "1 小时 5 分钟"
        );
        assert_eq!(format_remaining(Lang::ZhCn, 120_000, 0), "2 分钟");
        assert_eq!(format_remaining(Lang::ZhCn, 10_000, 0), "不足 1 分钟");

        for (key, en, zh) in pairs {
            assert!(!en.trim().is_empty(), "{key}: en is empty");
            assert!(!zh.trim().is_empty(), "{key}: zh-CN is empty");
            assert!(
                has_cjk(&zh),
                "{key}: zh-CN has no Chinese characters: {zh:?}"
            );
            assert_ne!(en, zh, "{key}: en and zh-CN must differ");
        }
        assert!(move_question(Lang::En, "Acme").contains("Acme"));
        assert!(move_question(Lang::ZhCn, "Acme").contains("Acme"));
        assert_eq!(login_ellipsis(Lang::En), "Sign in…");
        assert_eq!(login_ellipsis(Lang::ZhCn), "登录…");
        assert_eq!(sign_in_again_ellipsis(Lang::En), "Sign in again…");
        assert_eq!(sign_in_again_ellipsis(Lang::ZhCn), "需要重新登录…");
        assert_eq!(accounts_submenu(Lang::En), "Accounts");
        assert_eq!(accounts_submenu(Lang::ZhCn), "账号");
        assert_eq!(active_label(Lang::En), "Active");
        assert_eq!(active_label(Lang::ZhCn), "当前");
        assert_eq!(add_account_ellipsis(Lang::En), "Add Account…");
        assert_eq!(add_account_ellipsis(Lang::ZhCn), "添加账号…");
        assert_eq!(manage_profiles_ellipsis(Lang::En), "Manage Profiles…");
        assert_eq!(manage_profiles_ellipsis(Lang::ZhCn), "管理账号资料…");
        assert_eq!(sign_out_account(Lang::En), "Sign Out");
        assert_eq!(sign_out_account(Lang::ZhCn), "退出登录");
        assert_eq!(invited_only(Lang::En), "Guest Access");
        assert_eq!(invited_only(Lang::ZhCn), "访客访问");
        assert_eq!(join_invite(Lang::En), "Join with Invite Code…");
        assert_eq!(join_invite(Lang::ZhCn), "使用邀请码加入…");
        assert_eq!(open_globe(Lang::En), "Network Map");
        assert_eq!(open_globe(Lang::ZhCn), "网络地图");
        assert_eq!(
            gpu_servers_status(Lang::En, 3, 8, 1, 0),
            "GPU: 3/8 free · 1 fault"
        );
        assert_eq!(
            gpu_servers_status(Lang::En, 3, 8, 2, 0),
            "GPU: 3/8 free · 2 faults"
        );
        assert_eq!(
            gpu_servers_status(Lang::En, 3, 8, 0, 1),
            "GPU: 3/8 free · 1 host fault"
        );
        assert_eq!(
            gpu_servers_status(Lang::En, 3, 8, 0, 2),
            "GPU: 3/8 free · 2 host faults"
        );
        // UTF-8 multi-byte safety in format_tray_error.
        let zh_err = format_tray_error(Lang::ZhCn, "record_toggle", "this is the person-at-the-device socket sudo mh");
        assert_eq!(zh_err, "此处无法执行此操作。");

        assert_eq!(
            profile_menu_label(Lang::En, "alice@example.com", Some("mesh.example"), true, "active"),
            "✓ alice@example.com (mesh.example) — Active"
        );
        assert_eq!(
            profile_menu_label_with_tenant(
                Lang::ZhCn,
                "alice@example.com",
                Some("mesh.example/org"),
                Some("Acme"),
                false,
                "reauthRequired"
            ),
            "alice@example.com (mesh.example/org) · Acme — 需要重新登录"
        );
        // P1-33: generation-style version formatting.
        assert_eq!(format_display_version("7.0.0"), "v7");
        assert_eq!(format_display_version("agent-v7.0.0"), "v7");
        assert_eq!(format_display_version("7.1.0"), "v7.1");
        assert_eq!(format_display_version("agent-v7.1.2"), "v7.1.2");
        assert_eq!(format_display_version("agent-v0.4.217"), "0.4.217");
        assert_eq!(
            update_ready(Lang::En, "agent-v7.0.0"),
            "Update Ready (v7) — Install"
        );
        assert_eq!(
            update_ready(Lang::ZhCn, "agent-v7.0.0"),
            "有新版本（v7）· 点击升级"
        );
        assert_eq!(
            update_available(Lang::En, "7.1.0"),
            "Update Available (v7.1)"
        );
    }
}
