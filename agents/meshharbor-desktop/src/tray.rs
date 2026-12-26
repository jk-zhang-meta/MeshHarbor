// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! System-tray icon + right-click menu. Built atop Tauri 2's
//! `TrayIcon` API (which wraps the `tray-icon` crate on the OS
//! layer).
//!
//! Menu items:
//!   - Open MeshHarbor       — show the main window (Overview view)
//!   - Start/Stop recording — FR-85: record this screen through the device
//!                           service; the label and the tray tooltip follow
//!                           the recorder (a light poll, every 3 s), and
//!                           the ICON turns red while any recording runs,
//!                           this device's own or a controller's
//!   - Start/Stop keep busy — FR-92: "Stop keep busy (pattern · phase)" while
//!                           it is on, whoever turned it on; "Start keep
//!                           busy" while it is off (P10: the person at the
//!                           computer may turn it on here); disabled where it
//!                           cannot run. A light poll, every 3 s
//!   - Onboarding…        — show the main window on the Onboarding view
//!   - Welcome tour…      — FR-84 D6: the first-run tour, again
//!   - Check for Updates  — invoke `cmd_check_update` and surface
//!                           the result in the Overview's update panel
//!   - Open Logs Folder   — invoke `cmd_open_log_dir`
//!   - Quit                — exit the desktop app; the device service
//!                           keeps running unaffected.
//!
//! Navigation: the SPA is one page with a hash router (`app.js`), so
//! `show_window` navigates by evaluating `location.hash = '#/<view>'`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, Runtime};

use crate::tray_i18n::{self, Lang};

/// Static tray menu items whose text updates immediately on language switch.
struct TrayStaticItems<R: Runtime> {
    accounts: Submenu<R>,
    sign_out: MenuItem<R>,
    join: MenuItem<R>,
    devices: Submenu<R>,
    invites: Submenu<R>,
    open_status: MenuItem<R>,
    open_globe: MenuItem<R>,
    open_web: MenuItem<R>,
    check_updates: MenuItem<R>,
    open_logs: MenuItem<R>,
    quit: MenuItem<R>,
}

static RECORD_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static KEEP_BUSY_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static UPDATE_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static GPU_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static GPU_ALERT_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static VPN_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// Set to `true` once `spawn_gpu_watch` confirms the org has zero GPU hosts so
/// `spawn_gpu_alert_watch` can back off from 15 s to 60 s while idle.
static GPU_HOSTS_CONFIRMED_EMPTY: AtomicBool = AtomicBool::new(false);
const TRAY_ACCOUNT_IDLE: u8 = 0;
const TRAY_ACCOUNT_GUEST: u8 = 1;
const TRAY_ACCOUNT_SIGNED_IN: u8 = 2;
const TRAY_ACCOUNT_REAUTH_REQUIRED: u8 = 3;

/// 4-state mirror of the account watcher (`IDLE` on startup / unenrolled,
/// `GUEST` when temporary invitation access only, `SIGNED_IN` when confirmed
/// enrolled with own account, `REAUTH_REQUIRED` when device credential was
/// rejected) so enrolled watchers fail closed and skip LocalAPI polling in
/// `IDLE` and `REAUTH_REQUIRED`.
static TRAY_ACCOUNT_STATE: AtomicU8 = AtomicU8::new(TRAY_ACCOUNT_IDLE);

fn is_node_invited_only(node: &meshharbor_localapi::NodeStatus) -> bool {
    crate::commands::is_node_invited_only(node)
}

/// Fail-closed gate for GPU tray/alert watchers.
fn gpu_poll_allowed(node: Option<&meshharbor_localapi::NodeStatus>, account_state: u8) -> bool {
    if crate::commands::is_sign_out_in_progress() {
        return false;
    }
    if matches!(
        account_state,
        TRAY_ACCOUNT_GUEST | TRAY_ACCOUNT_REAUTH_REQUIRED
    ) {
        return false;
    }
    let Some(node) = node else {
        return false;
    };
    if crate::commands::daemon_needs_reauth(node) {
        return false;
    }
    if !crate::commands::is_personal_access_allowed(node) {
        return false;
    }
    node.personal_enrolled == Some(true) || account_state == TRAY_ACCOUNT_SIGNED_IN
}

fn recording_poll_allowed(account_state: u8, signing_out: bool) -> bool {
    !signing_out && account_state == TRAY_ACCOUNT_SIGNED_IN
}

fn keep_busy_poll_allowed(account_state: u8, signing_out: bool) -> bool {
    !signing_out && matches!(account_state, TRAY_ACCOUNT_SIGNED_IN | TRAY_ACCOUNT_GUEST)
}

/// Final pre-publication epoch & account-state gate for async tray GPU and
/// alert replies so a late response from account A can NEVER mutate menu items
/// or fire OS notifications after logout or switch to B.
fn should_publish_tray_gpu_update(
    epoch_before: u64,
    epoch_now: u64,
    account_state: u8,
    signing_out: bool,
) -> bool {
    epoch_now == epoch_before && account_state == TRAY_ACCOUNT_SIGNED_IN && !signing_out
}

/// Refresh every tray label immediately after the user switches UI language.
pub fn refresh_language<R: Runtime>(app: &AppHandle<R>) {
    let lang = tray_i18n::current_lang();
    if let Some(items) = app.try_state::<TrayStaticItems<R>>() {
        let _ = items.accounts.set_text(tray_i18n::accounts_submenu(lang));
        let _ = items.sign_out.set_text(tray_i18n::sign_out_account(lang));
        let _ = items.join.set_text(tray_i18n::join_invite(lang));
        let _ = items.devices.set_text(tray_i18n::network_devices(lang));
        let _ = items.invites.set_text(tray_i18n::invitations(lang));
        let _ = items.open_status.set_text(tray_i18n::open_meshharbor(lang));
        let _ = items.open_globe.set_text(tray_i18n::open_globe(lang));
        let _ = items.open_web.set_text(tray_i18n::admin_console(lang));
        let _ = items.check_updates.set_text(tray_i18n::check_updates(lang));
        let _ = items.open_logs.set_text(tray_i18n::open_logs(lang));
        let _ = items.quit.set_text(tray_i18n::quit(lang));
    }
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    UPDATE_WATCH_WAKE.notify_one();
    GPU_WATCH_WAKE.notify_one();
    VPN_WATCH_WAKE.notify_one();
}

/// Wake the tray account and gated background watchers immediately after any
/// account transition (sign-out, switch, login, cancel, or error).
pub(crate) fn wake_account_watch() {
    GPU_HOSTS_CONFIRMED_EMPTY.store(false, Ordering::Release);
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    GPU_WATCH_WAKE.notify_one();
    GPU_ALERT_WATCH_WAKE.notify_one();
    VPN_WATCH_WAKE.notify_one();
    crate::commands::wake_consent_watch();
    if !crate::event_stream::is_connected() {
        crate::event_stream::notify_reconnect();
    }
}

/// Wake idle-backed-off tray watchers immediately when the operator reveals the
/// main window so menu state and UI stay tightly synced.
pub(crate) fn wake_on_main_window_show() {
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    UPDATE_WATCH_WAKE.notify_one();
    GPU_WATCH_WAKE.notify_one();
    GPU_ALERT_WATCH_WAKE.notify_one();
    VPN_WATCH_WAKE.notify_one();
    crate::commands::wake_consent_watch();
    if !crate::event_stream::is_connected() {
        crate::event_stream::notify_reconnect();
    }
}

/// Wake every identity-dependent background watcher whenever `AUTH_EPOCH`
/// advances (P1-18) so VPN/recording/keep-busy/GPU watchers never keep a stale
/// snapshot from the prior identity epoch.
pub(crate) fn wake_on_auth_epoch_bump() {
    GPU_HOSTS_CONFIRMED_EMPTY.store(false, Ordering::Release);
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    GPU_WATCH_WAKE.notify_one();
    GPU_ALERT_WATCH_WAKE.notify_one();
    VPN_WATCH_WAKE.notify_one();
}

/// Bounded retry backoff for transient LocalAPI snapshot failures in background
/// tray watchers (P1-19): ensures no connected/hidden watcher parks indefinitely
/// after an isolated IPC error.
fn tray_retry_backoff(attempt: u32) -> std::time::Duration {
    const LADDER_SECS: [u64; 5] = [2, 4, 8, 15, 30];
    let secs = LADDER_SECS
        .get(attempt as usize)
        .copied()
        .unwrap_or(*LADDER_SECS.last().unwrap());
    std::time::Duration::from_secs(secs)
}

/// Wake every background watcher once when the LocalAPI event push stream
/// connects, disconnects, or enters legacy/delegated fallback mode.
pub(crate) fn wake_all_on_stream_transition() {
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    UPDATE_WATCH_WAKE.notify_one();
    GPU_WATCH_WAKE.notify_one();
    GPU_ALERT_WATCH_WAKE.notify_one();
    VPN_WATCH_WAKE.notify_one();
    crate::commands::wake_consent_watch();
}

/// Targeted wake for `EventRevisions::status_rev` (signaling / overlay / peers / GPU alerts).
pub(crate) fn wake_on_status_event() {
    ACCOUNT_WATCH_WAKE.notify_one();
    GPU_ALERT_WATCH_WAKE.notify_one();
}

/// Targeted wake for `EventRevisions::vpn_rev`.
pub(crate) fn wake_on_vpn_event() {
    VPN_WATCH_WAKE.notify_one();
}

/// Targeted wake for `EventRevisions::sessions_rev` (consent / RC / recording / keep-busy).
pub(crate) fn wake_on_sessions_event() {
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    crate::commands::wake_consent_watch();
}

/// Targeted wake for `EventRevisions::config_rev` (config / account / invites / profiles).
pub(crate) fn wake_on_config_event() {
    GPU_HOSTS_CONFIRMED_EMPTY.store(false, Ordering::Release);
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    GPU_WATCH_WAKE.notify_one();
    GPU_ALERT_WATCH_WAKE.notify_one();
    VPN_WATCH_WAKE.notify_one();
    crate::commands::wake_consent_watch();
}

/// Targeted wake for `EventRevisions::update_rev`.
pub(crate) fn wake_on_update_event() {
    UPDATE_WATCH_WAKE.notify_one();
}

/// Surface a non-fatal auth/viewer error in the tray status line immediately.
pub(crate) fn report_ui_error(error: String) {
    report_ui_error_for("tray", error);
}

pub(crate) fn report_ui_error_for(operation: &str, error: String) {
    LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()).error =
        Some((operation.to_string(), error, std::time::Instant::now()));
    ACCOUNT_WATCH_WAKE.notify_one();
}

pub fn install<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    let lang = tray_i18n::current_lang();
    // Build the menu. IDs are inspected in `on_menu` below.
    // Account rows first, Tailscale-style: status header, primary auth row,
    // `Accounts ▸` saved profiles submenu, Sign Out, invitations, and devices.
    let account_status = MenuItem::with_id(
        app,
        "account_status",
        tray_i18n::app_name(lang),
        false,
        None::<&str>,
    )?;
    let login = MenuItem::with_id(
        app,
        LOGIN_ITEM_ID,
        tray_i18n::login_ellipsis(lang),
        false,
        None::<&str>,
    )?;
    let accounts = Submenu::with_id(
        app,
        ACCOUNTS_SUBMENU_ID,
        tray_i18n::accounts_submenu(lang),
        true,
    )?;
    let sign_out = MenuItem::with_id(
        app,
        SIGN_OUT_ITEM_ID,
        tray_i18n::sign_out_account(lang),
        false,
        None::<&str>,
    )?;
    let join = MenuItem::with_id(
        app,
        JOIN_ITEM_ID,
        tray_i18n::join_invite(lang),
        false,
        None::<&str>,
    )?;
    let devices = Submenu::with_id(app, "devices", tray_i18n::network_devices(lang), false)?;
    // Every invitation this machine holds, each with its own leave.
    let invites = Submenu::with_id(app, "invites", tray_i18n::invitations(lang), false)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let open_status = MenuItem::with_id(
        app,
        "open_status",
        tray_i18n::open_meshharbor(lang),
        true,
        None::<&str>,
    )?;
    // T8b — open the primary org's live 3D network map in the embedded web
    // window (Windows) or Chromium app window / default browser (macOS & Linux).
    // Disabled until `spawn_account_watch` confirms a signed-in account.
    let open_globe = MenuItem::with_id(
        app,
        "open_globe",
        tray_i18n::open_globe(lang),
        false,
        None::<&str>,
    )?;
    // S7 — the embedded web-app window (WebView2 on Windows; browser
    // elsewhere). Distinct from the LOCAL status window above.
    // Disabled until `spawn_account_watch` confirms a signed-in account.
    let open_web = MenuItem::with_id(
        app,
        "open_web",
        tray_i18n::admin_console(lang),
        false,
        None::<&str>,
    )?;
    // FR-85 — disabled until the service says it has a recorder.
    let record = MenuItem::with_id(
        app,
        RECORD_ITEM_ID,
        tray_i18n::start_recording(lang),
        false,
        None::<&str>,
    )?;
    // FR-92 — disabled until the service says what keep busy is doing.
    let keep_busy = MenuItem::with_id(
        app,
        KEEP_BUSY_ITEM_ID,
        tray_i18n::keep_busy_off(lang),
        false,
        None::<&str>,
    )?;
    let onboarding = MenuItem::with_id(
        app,
        "onboarding",
        tray_i18n::onboarding(lang),
        true,
        None::<&str>,
    )?;
    let welcome = MenuItem::with_id(
        app,
        "welcome",
        tray_i18n::welcome_tour(lang),
        true,
        None::<&str>,
    )?;
    let check_updates_item = MenuItem::with_id(
        app,
        "check_updates",
        tray_i18n::check_updates(lang),
        true,
        None::<&str>,
    )?;
    let open_logs = MenuItem::with_id(
        app,
        "open_logs",
        tray_i18n::open_logs(lang),
        true,
        None::<&str>,
    )?;
    // FR-139 — GPU summary line; inserted into the menu only when the org has
    // at least one visible marked GPU server (`spawn_gpu_watch`).
    let gpu_item = MenuItem::with_id(
        app,
        GPU_ITEM_ID,
        tray_i18n::gpu_servers_free(lang, 0, 0),
        true,
        None::<&str>,
    )?;
    // Pillar 2 — Native OS Tray Quick-Control VPN block (built once, updated
    // strictly in-place via `muda` setters with ZERO `TrayIcon::set_menu()` calls
    // after install). Inserted AFTER `sep` so indices 0–6 (and GPU `MENU_INSERT_POS = 7`)
    // remain completely untouched.
    let vpn_status = MenuItem::with_id(
        app,
        VPN_STATUS_ITEM_ID,
        tray_i18n::vpn_status_unavailable(lang),
        false,
        None::<&str>,
    )?;
    let vpn_sysproxy = CheckMenuItem::with_id(
        app,
        VPN_SYSPROXY_ITEM_ID,
        tray_i18n::vpn_system_proxy(lang),
        false,
        false,
        None::<&str>,
    )?;
    let vpn_tun = CheckMenuItem::with_id(
        app,
        VPN_TUN_ITEM_ID,
        tray_i18n::vpn_tun_mode(lang),
        false,
        false,
        None::<&str>,
    )?;
    let vpn_mode_rule = CheckMenuItem::with_id(
        app,
        VPN_MODE_RULE_ID,
        tray_i18n::vpn_mode_rule(lang),
        false,
        true,
        None::<&str>,
    )?;
    let vpn_mode_global = CheckMenuItem::with_id(
        app,
        VPN_MODE_GLOBAL_ID,
        tray_i18n::vpn_mode_global(lang),
        false,
        false,
        None::<&str>,
    )?;
    let vpn_mode_direct = CheckMenuItem::with_id(
        app,
        VPN_MODE_DIRECT_ID,
        tray_i18n::vpn_mode_direct(lang),
        false,
        false,
        None::<&str>,
    )?;
    let vpn_mode_sub = Submenu::with_id_and_items(
        app,
        VPN_MODE_SUBMENU_ID,
        tray_i18n::vpn_mode_submenu(lang),
        false,
        &[&vpn_mode_rule, &vpn_mode_global, &vpn_mode_direct],
    )?;
    let vpn_no_nodes = MenuItem::with_id(
        app,
        "tray_vpn_grp:empty",
        tray_i18n::vpn_no_nodes(lang),
        false,
        None::<&str>,
    )?;
    let vpn_group_sep = PredefinedMenuItem::separator(app)?;
    let vpn_all_groups = MenuItem::with_id(
        app,
        VPN_ALL_GROUPS_ITEM_ID,
        tray_i18n::vpn_all_groups_and_nodes(lang),
        false,
        None::<&str>,
    )?;
    let vpn_group_sub = Submenu::with_id_and_items(
        app,
        VPN_GROUP_SUBMENU_ID,
        tray_i18n::vpn_proxy_groups_submenu(lang),
        false,
        &[&vpn_no_nodes, &vpn_group_sep, &vpn_all_groups],
    )?;
    let vpn_profile_auto = CheckMenuItem::with_id(
        app,
        "tray_vpn_prof:init",
        tray_i18n::vpn_profile_auto(lang),
        false,
        true,
        None::<&str>,
    )?;
    let vpn_profile_sep = PredefinedMenuItem::separator(app)?;
    let vpn_profile_refresh = MenuItem::with_id(
        app,
        VPN_PROFILE_REFRESH_ID,
        tray_i18n::vpn_profile_refresh_active(lang),
        false,
        None::<&str>,
    )?;
    let vpn_profiles_sub = Submenu::with_id_and_items(
        app,
        VPN_PROFILES_SUBMENU_ID,
        tray_i18n::vpn_profiles_submenu(lang),
        false,
        &[&vpn_profile_auto, &vpn_profile_sep, &vpn_profile_refresh],
    )?;
    let vpn_probe_active = MenuItem::with_id(
        app,
        VPN_PROBE_ACTIVE_ITEM_ID,
        tray_i18n::vpn_test_active_group(lang),
        false,
        None::<&str>,
    )?;
    let vpn_stop = MenuItem::with_id(
        app,
        VPN_STOP_ITEM_ID,
        tray_i18n::vpn_stop(lang),
        false,
        None::<&str>,
    )?;
    let vpn_open = MenuItem::with_id(
        app,
        VPN_OPEN_ITEM_ID,
        tray_i18n::vpn_open(lang),
        false,
        None::<&str>,
    )?;
    let vpn_sep = PredefinedMenuItem::separator(app)?;
    let vpn_items = VpnMenuItems {
        status: vpn_status.clone(),
        sysproxy: vpn_sysproxy.clone(),
        tun: vpn_tun.clone(),
        mode_sub: vpn_mode_sub.clone(),
        mode_rule: vpn_mode_rule.clone(),
        mode_global: vpn_mode_global.clone(),
        mode_direct: vpn_mode_direct.clone(),
        group_sub: vpn_group_sub.clone(),
        profiles_sub: vpn_profiles_sub.clone(),
        probe_active: vpn_probe_active.clone(),
        stop: vpn_stop.clone(),
        open: vpn_open.clone(),
    };
    app.manage(vpn_items.clone());

    let quit = MenuItem::with_id(app, "quit", tray_i18n::quit(lang), true, None::<&str>)?;
    app.manage(TrayStaticItems {
        accounts: accounts.clone(),
        sign_out: sign_out.clone(),
        join: join.clone(),
        devices: devices.clone(),
        invites: invites.clone(),
        open_status: open_status.clone(),
        open_globe: open_globe.clone(),
        open_web: open_web.clone(),
        check_updates: check_updates_item.clone(),
        open_logs: open_logs.clone(),
        quit: quit.clone(),
    });
    // `onboarding` / `welcome` stay reachable from the window; the tray keeps
    // to the account rows and the everyday actions.
    let _ = (&onboarding, &welcome);
    let menu = Menu::with_items(
        app,
        &[
            &account_status,
            &login,
            &accounts,
            &sign_out,
            &join,
            &invites,
            &devices,
            &sep,
            &vpn_status,
            &vpn_sysproxy,
            &vpn_tun,
            &vpn_mode_sub,
            &vpn_group_sub,
            &vpn_profiles_sub,
            &vpn_probe_active,
            &vpn_stop,
            &vpn_open,
            &vpn_sep,
            &open_status,
            &open_globe,
            &open_web,
            &record,
            &keep_busy,
            &check_updates_item,
            &open_logs,
            &quit,
        ],
    )?;

    let on_menu = |app: &AppHandle<R>, event: tauri::menu::MenuEvent| match event.id.as_ref() {
        "open_status" => show_window(app, "/overview"),
        "open_globe" => open_network_globe(app),
        "open_web" => open_meshharbor_web(app),
        GPU_ITEM_ID => open_gpu_servers(app),
        VPN_SYSPROXY_ITEM_ID => handle_vpn_sysproxy(app),
        VPN_TUN_ITEM_ID => handle_vpn_tun(app),
        VPN_MODE_RULE_ID => handle_vpn_mode(app, "rule"),
        VPN_MODE_GLOBAL_ID => handle_vpn_mode(app, "global"),
        VPN_MODE_DIRECT_ID => handle_vpn_mode(app, "direct"),
        VPN_PROFILE_REFRESH_ID => handle_vpn_profile_refresh(app),
        VPN_PROBE_ACTIVE_ITEM_ID => handle_vpn_probe_active_group(app),
        VPN_STOP_ITEM_ID => handle_vpn_stop(app),
        VPN_OPEN_ITEM_ID => show_window(app, "/vpn"),
        VPN_ALL_GROUPS_ITEM_ID => show_window(app, "/vpn?tab=proxies"),
        id if id.starts_with(VPN_PROFILE_ITEM_PREFIX) => handle_vpn_profile_select(app, id),
        id if id.starts_with(VPN_GROUP_MEMBER_PREFIX) => handle_vpn_group_member(app, id),
        ADD_ACCOUNT_ITEM_ID => start_add_account_from_tray(app),
        MANAGE_PROFILES_ITEM_ID => open_manage_profiles_modal(app),
        SWITCH_ACCOUNT_ITEM_ID => start_switch_account(app),
        SIGN_OUT_ITEM_ID => start_sign_out(app),
        RECORD_ITEM_ID => toggle_recording(app),
        KEEP_BUSY_ITEM_ID => toggle_keep_busy(app),
        "onboarding" => show_window(app, "/onboarding"),
        "welcome" => show_window(app, "/welcome"),
        "check_updates" => check_updates(app),
        "open_logs" => {
            // The resolve probes the service flavour (CLI spawns) — keep
            // it off the menu/UI thread.
            tauri::async_runtime::spawn_blocking(|| {
                let _ = crate::commands::open_log_dir_blocking();
            });
        }
        "quit" => {
            crate::companion_hello::notify_bye_and_exit(app);
        }
        LOGIN_ITEM_ID => start_login(app),
        JOIN_ITEM_ID => show_window(app, "/onboarding?focus=join"),
        "invite-features" => show_window(app, "/onboarding?focus=held"),
        id if id.starts_with(PROFILE_ITEM_PREFIX) => {
            let profile_id = id[PROFILE_ITEM_PREFIX.len()..].trim().to_string();
            if !profile_id.is_empty() && profile_id != "none" {
                crate::commands::switch_profile_from_tray(app, profile_id);
            }
        }
        id if id.starts_with(INVITE_ITEM_PREFIX) => {
            let invite_id = &id[INVITE_ITEM_PREFIX.len()..];
            // Open the invitation card with an explicit confirmation prompt
            // instead of silently revoking on a single accidental tray click.
            if invite_id.bytes().all(|b| b.is_ascii_hexdigit()) && !invite_id.is_empty() {
                show_window(app, &format!("/onboarding?leave={invite_id}"));
            } else {
                show_window(app, "/onboarding?focus=held");
            }
        }
        id if id.starts_with(DEVICE_ITEM_PREFIX) => show_window(app, "/devices"),
        _ => {}
    };
    let on_icon = |tray: &tauri::tray::TrayIcon<R>, event: tauri::tray::TrayIconEvent| {
        // Left-click on the tray icon opens the status window for parity with
        // operators who expect the icon itself to do something useful.
        if let tauri::tray::TrayIconEvent::Click {
            button: tauri::tray::MouseButton::Left,
            button_state: tauri::tray::MouseButtonState::Up,
            ..
        } = event
        {
            show_window(tray.app_handle(), "/overview");
        }
    };

    spawn_account_watch(
        app.clone(),
        AccountMenuItems {
            status: account_status,
            login,
            accounts,
            sign_out,
            join,
            invites,
            devices,
            open_globe: open_globe.clone(),
            admin: open_web.clone(),
        },
    );
    spawn_recording_watch(app.clone(), record);
    spawn_keep_busy_watch(keep_busy);
    spawn_update_watch(check_updates_item);
    spawn_gpu_watch(menu.clone(), gpu_item);
    spawn_gpu_alert_watch();
    spawn_vpn_watch(app.clone(), vpn_items);

    // FR-27 — ADOPT the tray Tauri already created from `app.trayIcon` in
    // tauri.conf.json instead of building a second one.
    //
    // Tauri 2 auto-creates a tray from that config block during `build()`,
    // carrying the icon and NO menu. This function then built its own with
    // `TrayIconBuilder` — menu, handlers, and (because nothing ever called
    // `.icon()`) no image at all. The result was two tray entries: one that
    // looked right and did nothing, and one that was blank and held the whole
    // menu. That blank one is what the operator was clicking.
    //
    // Adopting also keeps ONE source of truth for the image: `iconPath` in the
    // config, embedded at build time by `tauri-build`.
    if let Some(tray) = app.tray_by_id(CONFIG_TRAY_ID) {
        tray.set_menu(Some(menu))?;
        tray.set_show_menu_on_left_click(false)?;
        tray.on_menu_event(on_menu);
        tray.on_tray_icon_event(on_icon);
        return Ok(());
    }

    // Fallback: the config block is missing or its id changed. Build one, but
    // give it an EXPLICIT icon — a tray with no image is indistinguishable
    // from a broken install, and that is precisely the bug above.
    tracing::warn!(
        id = CONFIG_TRAY_ID,
        "no config-declared tray icon found — building one with the embedded fallback image"
    );
    let mut builder = TrayIconBuilder::with_id(FALLBACK_TRAY_ID)
        .tooltip("MeshHarbor")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(on_menu)
        .on_tray_icon_event(on_icon);
    // The app icon is already embedded (`bundle.icon`) and needs no PNG
    // decoder at runtime, unlike `Image::from_bytes`, which is behind tauri's
    // `image-png` feature. Wrong shape for a macOS menu bar — it is not a
    // template — but VISIBLE, which is the entire job of a fallback here.
    match app.default_window_icon() {
        Some(icon) => builder = builder.icon(icon.clone()),
        // Never silently ship a blank tray. The symptom reads to a user as
        // "the app did not start", which is how this went unnoticed.
        None => tracing::error!(
            "no embedded app icon either — the tray will be BLANK; \
             check `app.trayIcon` and `bundle.icon` in tauri.conf.json"
        ),
    }
    builder.build(app)?;
    Ok(())
}

/// The id Tauri gives the tray it creates from `app.trayIcon`. Set explicitly
/// in `tauri.conf.json` so this lookup does not depend on Tauri's default.
const CONFIG_TRAY_ID: &str = "meshharbor";
/// The fallback tray's id (see `install`).
const FALLBACK_TRAY_ID: &str = "meshharbor-desktop-tray";

/// FR-85 — the Start/Stop recording menu item.
const RECORD_ITEM_ID: &str = "record_toggle";
/// FR-92 — the keep-busy item: its state, Start and Stop.
const KEEP_BUSY_ITEM_ID: &str = "keep_busy_toggle";
/// FR-139 — the GPU Servers summary line (hidden when 0 GPU servers).
const GPU_ITEM_ID: &str = "open_gpu";

/// FR-92 — the tray's keep-busy item: `(text, enabled)`.
/// - On, whoever turned it on: a Stop. The person at the device must always
///   be able to end what is moving their pointer.
/// - Off where it can run: a Start (P10, the person's own "on").
/// - Off where it cannot (the owner switched it off, the org denies it, no
///   permission, an unsupported desktop): disabled. The agent's reason is in
///   `mh keep-busy status`.
/// - `None` (no service answered yet, or one older than FR-92): disabled.
#[cfg(test)]
fn keep_busy_labels(state: Option<&meshharbor_localapi::KeepBusyInfo>) -> (String, bool) {
    keep_busy_labels_in(state, Lang::En)
}

fn keep_busy_labels_in(
    state: Option<&meshharbor_localapi::KeepBusyInfo>,
    lang: Lang,
) -> (String, bool) {
    match state {
        Some(s) if s.on => {
            let pattern = {
                let mut c = s.pattern.chars();
                match c.next() {
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                    None => tray_i18n::keep_busy_pattern_fallback(lang).into(),
                }
            };
            (tray_i18n::stop_keep_busy(lang, &pattern, &s.phase), true)
        }
        Some(s) if s.available => (tray_i18n::start_keep_busy(lang).into(), true),
        Some(_) => (tray_i18n::keep_busy_unavailable(lang).into(), false),
        None => (tray_i18n::keep_busy_off(lang).into(), false),
    }
}

/// FR-92 — keep the item in step with the device over the pooled LocalAPI
/// connection. Parks completely on [`KEEP_BUSY_WATCH_WAKE`] in `IDLE` and
/// `REAUTH_REQUIRED`, preserves the last confirmed snapshot on transient IPC
/// errors, and retries with bounded backoff instead of parking indefinitely (P1-19).
fn spawn_keep_busy_watch<R: Runtime>(item: MenuItem<R>) {
    tauri::async_runtime::spawn(async move {
        let mut shown: Option<(String, bool)> = None;
        let mut last_confirmed: Option<meshharbor_localapi::KeepBusyInfo> = None;
        let mut last_epoch = crate::commands::current_auth_epoch();
        let mut transient_err_attempt: u32 = 0;
        loop {
            let epoch = crate::commands::current_auth_epoch();
            if epoch != last_epoch {
                last_confirmed = None;
                transient_err_attempt = 0;
                last_epoch = epoch;
            }
            let account_state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
            let signing_out = crate::commands::is_sign_out_in_progress();
            let allowed = keep_busy_poll_allowed(account_state, signing_out);
            let mut retry_deadline: Option<std::time::Duration> = None;
            if allowed {
                match crate::localapi_pool::with_client(|c| Box::pin(c.keep_busy_status())).await {
                    Ok(info) => {
                        if crate::commands::current_auth_epoch() == epoch {
                            last_confirmed = Some(info);
                            transient_err_attempt = 0;
                        }
                    }
                    Err(e) if no_service(&e) => {
                        if crate::commands::current_auth_epoch() == epoch {
                            last_confirmed = None;
                            retry_deadline = Some(tray_retry_backoff(transient_err_attempt));
                            transient_err_attempt = transient_err_attempt.saturating_add(1);
                        }
                    }
                    Err(_) => {
                        // Transient IPC error: retain `last_confirmed` and retry with bounded backoff.
                        retry_deadline = Some(tray_retry_backoff(transient_err_attempt));
                        transient_err_attempt = transient_err_attempt.saturating_add(1);
                    }
                }
            } else {
                last_confirmed = None;
                transient_err_attempt = 0;
            }
            let epoch_now = crate::commands::current_auth_epoch();
            if epoch_now != epoch {
                continue;
            }
            let allowed_after = keep_busy_poll_allowed(
                TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                crate::commands::is_sign_out_in_progress(),
            );
            if !allowed_after {
                last_confirmed = None;
                transient_err_attempt = 0;
            }
            let effective = if allowed_after {
                last_confirmed.as_ref()
            } else {
                None
            };
            let labels = keep_busy_labels_in(effective, tray_i18n::current_lang());
            if shown.as_ref() != Some(&labels) {
                let _ = item.set_text(&labels.0);
                let _ = item.set_enabled(labels.1);
                if let Some(s) = effective
                    && s.on
                {
                    tracing::info!(
                        pattern = %s.pattern,
                        set_by = s.set_by.as_deref().unwrap_or("-"),
                        "tray: keep busy is on"
                    );
                }
                shown = Some(labels);
            }
            if !allowed_after {
                KEEP_BUSY_WATCH_WAKE.notified().await;
                continue;
            }
            let active_now = effective.is_some_and(|s| s.on);
            let stream_state = crate::event_stream::state();
            let active_interval = if stream_state == crate::event_stream::EventStreamState::Connected
            {
                std::time::Duration::from_secs(30)
            } else {
                std::time::Duration::from_secs(3)
            };
            let delay = crate::event_stream::next_poll_delay(
                stream_state,
                crate::is_main_window_hidden(),
                active_now,
                active_interval,
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL,
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL,
                crate::event_stream::CONNECTED_VISIBLE_SAFETY,
                retry_deadline,
            );
            crate::event_stream::wait_for_next_tick(delay, &KEEP_BUSY_WATCH_WAKE).await;
        }
    });
}

/// FR-92 — the person at the device starts or stops keep busy: whatever it
/// is NOW, read at the click (the label may be up to 3 s old). Off starts it
/// with the product defaults (P10); anything on stops it.
fn toggle_keep_busy<R: Runtime>(_app: &AppHandle<R>) {
    tauri::async_runtime::spawn(async move {
        let outcome: std::io::Result<(bool, meshharbor_localapi::KeepBusyInfo)> = async {
            let mut c = meshharbor_localapi::connect().await?;
            let stopping = c.keep_busy_status().await?.on;
            let s = if stopping {
                c.keep_busy_off().await?
            } else {
                c.keep_busy_on(Default::default()).await?
            };
            Ok((stopping, s))
        }
        .await;
        let (stopping, s) = match outcome {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(%e, "tray: could not toggle keep busy");
                return;
            }
        };
        let reason = s.reason.as_deref().unwrap_or("-");
        match keep_busy_click(stopping, &s) {
            KeepBusyClick::Stopped => tracing::info!(reason, "tray: keep busy stopped"),
            KeepBusyClick::DidNotStop => tracing::warn!(
                phase = %s.phase,
                reason,
                "tray: keep busy did not stop"
            ),
            KeepBusyClick::Started => tracing::info!(phase = %s.phase, "tray: keep busy started"),
            KeepBusyClick::DidNotStart => tracing::warn!(
                phase = %s.phase,
                reason,
                sentence = s.sentence.as_deref().unwrap_or("-"),
                "tray: keep busy did not start"
            ),
        }
        KEEP_BUSY_WATCH_WAKE.notify_one();
    });
}

/// FR-92 — what a click on the keep-busy item did, named by the action
/// taken. Reading it off the answer's shape alone logged every successful
/// Stop as "did not start": a stop answers `on: false` WITH a reason
/// (`stopped_locally`), exactly like a refused start (field, row 49).
#[derive(Debug, PartialEq, Eq)]
enum KeepBusyClick {
    Stopped,
    DidNotStop,
    Started,
    /// Refused (`on: false`), or accepted but unable to move the pointer
    /// (`phase: unavailable`, e.g. `no_permission` on a Mac without the
    /// Accessibility grant, which answers `on: true`).
    DidNotStart,
}

fn keep_busy_click(stopping: bool, s: &meshharbor_localapi::KeepBusyInfo) -> KeepBusyClick {
    match (stopping, s.on) {
        (true, false) => KeepBusyClick::Stopped,
        (true, true) => KeepBusyClick::DidNotStop,
        (false, true) if s.phase != "unavailable" => KeepBusyClick::Started,
        (false, _) => KeepBusyClick::DidNotStart,
    }
}

/// FR-85 — the configured tray's icon while nothing records: the menu-bar
/// template `app.trayIcon` names.
const TRAY_IDLE: tauri::image::Image<'static> = tauri::include_image!("icons/tray.png");
/// FR-85 — the tray while a recording runs: the mark in full colour with a
/// red dot (`scripts/gen-tray-icons.py`).
const TRAY_RECORDING: tauri::image::Image<'static> =
    tauri::include_image!("icons/tray-recording.png");

/// The idle tray for a DARK taskbar (Windows): the approved white template
/// (`design/x18/assets/template/tray/white-48.png`). macOS needs none — it
/// tints the black template to the menu bar itself.
const TRAY_IDLE_WHITE: tauri::image::Image<'static> = tauri::include_image!("icons/tray-white.png");

/// TTL for caching Windows `SystemUsesLightTheme` so frequent recording/session
/// polls don't issue 40–80 `RegGetValueW` calls/min.
#[cfg(any(target_os = "windows", test))]
const TASKBAR_DARK_TTL: std::time::Duration = std::time::Duration::from_secs(60);

#[cfg(target_os = "windows")]
static TASKBAR_DARK_CACHE: Mutex<Option<(bool, std::time::Instant)>> = Mutex::new(None);

/// Is the Windows taskbar dark? Cached for 60 s so theme switches still appear
/// promptly without hitting `RegGetValueW` on every 750 ms session poll.
/// `SystemUsesLightTheme` = 0 is dark; an absent value is Windows 10 pre-1903,
/// whose taskbar is always dark.
#[cfg(target_os = "windows")]
fn taskbar_dark() -> bool {
    let now = std::time::Instant::now();
    if let Ok(guard) = TASKBAR_DARK_CACHE.lock()
        && let Some((cached, at)) = *guard
        && now.saturating_duration_since(at) < TASKBAR_DARK_TTL
    {
        return cached;
    }
    let fresh = read_windows_taskbar_dark();
    if let Ok(mut guard) = TASKBAR_DARK_CACHE.lock() {
        *guard = Some((fresh, now));
    }
    fresh
}

#[cfg(target_os = "windows")]
fn read_windows_taskbar_dark() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let sub: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
        .encode_utf16()
        .collect();
    let name: Vec<u16> = "SystemUsesLightTheme\0".encode_utf16().collect();
    let mut data: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: both names are NUL-terminated UTF-16 that outlive the call;
    // `data` / `size` describe a live, correctly sized DWORD buffer.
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
    if rc == 0 { data == 0 } else { true }
}

#[cfg(not(target_os = "windows"))]
fn taskbar_dark() -> bool {
    false
}

/// FR-85 — the configured tray's icon for the recorder's state, and whether
/// it is a macOS template. ⚠️ The red one is never a template: the system
/// tints a template to the menu bar's colour, and a recording must read as
/// red (docs/remote-control.md §11.3). Idle on a dark Windows taskbar: the
/// white mark (the black one is all but invisible there).
fn tray_look_for(recording: bool, dark: bool) -> (tauri::image::Image<'static>, bool) {
    if recording {
        (TRAY_RECORDING, false)
    } else if dark {
        (TRAY_IDLE_WHITE, true)
    } else {
        (TRAY_IDLE, true)
    }
}

/// FR-85 — the two things that turn the tray red, each learned by a poll:
/// - a controller's recording MARKED on a session (the session watch in
///   `main.rs`, every 750 ms, the poll the "being viewed" banner rides). The
///   daemon marks a remote recording before its first frame is written, so
///   the red comes up with the banner (AC5: "the host's banner and red dot");
/// - the recorder RUNNING (`spawn_recording_watch`, every 3 s), which also
///   covers a recording the person started here.
///
/// ⚠️ Each changes only when its poll is ANSWERED. A poll that failed (the
/// pipe busy for a moment) keeps what the last answer said, so the red never
/// drops off a recording that is still running; a recording that ended
/// answers so. (The FR-84 D1 rule: a failed refresh keeps the last good
/// data. For an indicator of recording, the wrong way to fail is to say
/// nothing is.) A service that is not there at all IS an answer
/// ([`no_service`]): nothing records without it, and the banner comes down
/// with it, so the tray must too.
static REMOTE_MARKED: AtomicBool = AtomicBool::new(false);
static RECORDER_RUNNING: AtomicBool = AtomicBool::new(false);
/// Whether the tray is red now. Both watches apply it; the lock makes one
/// change at a time.
/// What the tray shows: (recording red, dark-taskbar white). Starts as the
/// configured icon: black, not red.
static SHOWN_RED: Mutex<(bool, bool)> = Mutex::new((false, false));

/// FR-85 — the device service is not there at all: its pipe or socket is
/// missing, or nobody listens on it. That is an ANSWER (nothing records
/// without it), unlike a busy or failing one.
pub fn no_service(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

/// FR-85 — the recorder's input after a poll. `Some(answer)`: the service
/// answered, and `Some(None)` is no service at all, so nothing records.
/// `None`: the poll failed; what the last answer said stands.
fn recorder_running(
    answer: Option<Option<&meshharbor_localapi::RecordingState>>,
    was: bool,
) -> bool {
    match answer {
        Some(state) => state.is_some_and(|s| s.active),
        None => was,
    }
}

/// FR-85 — whether any session carries a recording mark, or what the last
/// answer said when the poll failed (`None`).
fn remote_marked(answer: Option<&[meshharbor_localapi::RcSessionInfo]>, was: bool) -> bool {
    answer.map_or(was, |sessions| sessions.iter().any(|s| s.recording))
}

/// FR-85 — the session watch's answer (`main.rs`): `None` when the poll
/// failed.
pub fn sessions_answered<R: Runtime>(
    app: &AppHandle<R>,
    answer: Option<&[meshharbor_localapi::RcSessionInfo]>,
) {
    let was = REMOTE_MARKED.load(Ordering::Acquire);
    REMOTE_MARKED.store(remote_marked(answer, was), Ordering::Release);
    apply_red(app);
}

/// FR-27 P9 — whether a recording runs, by the same two watches that turn the
/// tray red. The session banner stays up for as long as this says yes.
pub fn recording_now() -> bool {
    REMOTE_MARKED.load(Ordering::Acquire) || RECORDER_RUNNING.load(Ordering::Acquire)
}

/// Red while either says a recording runs; back after.
fn apply_red<R: Runtime>(app: &AppHandle<R>) {
    let Ok(mut shown) = SHOWN_RED.lock() else {
        return;
    };
    // Read UNDER the lock: read before it, a watch holding a stale pair
    // could apply it after the other watch had applied the fresh one.
    let want = REMOTE_MARKED.load(Ordering::Acquire) || RECORDER_RUNNING.load(Ordering::Acquire);
    // The taskbar's colour only matters to the idle icon.
    let dark = !want && taskbar_dark();
    if *shown == (want, dark) {
        return;
    }
    let mut applied = false;
    for id in [CONFIG_TRAY_ID, FALLBACK_TRAY_ID] {
        if let Some(tray) = app.tray_by_id(id) {
            applied |= set_tray_look(app, &tray, id == CONFIG_TRAY_ID, want, dark);
        }
    }
    // Only a change that took counts as shown: one that failed (Explorer
    // restarting, a temp file that could not be written) is tried again at
    // the next poll, rather than leave a whole recording without the red.
    if applied {
        tracing::info!(recording = want, dark_taskbar = dark, "tray: icon updated");
        *shown = (want, dark);
    }
}

/// What the tray shows for the recorder's state. Pure, so the wording is
/// tested: a service without a recorder answers `available: false` and the
/// item is disabled; `None` (nothing has answered yet) is the tray as
/// `install` builds it, the item disabled too. A controller's recording
/// names them: the person at the device sees who is recording their screen.
#[cfg(test)]
fn record_labels(state: Option<&meshharbor_localapi::RecordingState>) -> (String, bool, String) {
    record_labels_in(state, Lang::En)
}

fn record_labels_in(
    state: Option<&meshharbor_localapi::RecordingState>,
    lang: Lang,
) -> (String, bool, String) {
    match state {
        Some(s) if s.active => {
            let secs = s.duration_ms / 1000;
            let t = format!("{}:{:02}", secs / 60, secs % 60);
            let tooltip = match s.remote_controller.as_deref() {
                Some(who) => tray_i18n::tooltip_remote_recording(lang, who, &t),
                None => tray_i18n::tooltip_recording(lang, &t),
            };
            (tray_i18n::stop_recording(lang, &t), true, tooltip)
        }
        // Start only where the service says a recording can start at all.
        Some(s) => (
            tray_i18n::start_recording(lang).into(),
            s.available,
            tray_i18n::app_name(lang).into(),
        ),
        None => (
            tray_i18n::start_recording(lang).into(),
            false,
            tray_i18n::app_name(lang).into(),
        ),
    }
}

/// Keep the menu item, the tooltip and the icon in step with the recorder,
/// started by this item, the Recordings view, `mh record` or a controller
/// alike. Uses the pooled LocalAPI connection, parks completely on
/// [`RECORD_WATCH_WAKE`] in `IDLE`/`GUEST`/`REAUTH_REQUIRED`, and adapts its
/// idle cadence (10 s while inactive & hidden, 3 s while recording or visible).
fn spawn_recording_watch<R: Runtime>(app: AppHandle<R>, item: MenuItem<R>) {
    tauri::async_runtime::spawn(async move {
        let mut shown: Option<(String, bool, String)> = None;
        let mut last_answer: Option<Option<meshharbor_localapi::RecordingState>> = None;
        let mut shown_gen = tray_i18n::language_generation();
        let mut transient_err_attempt: u32 = 0;
        loop {
            let account_state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
            let signing_out = crate::commands::is_sign_out_in_progress();
            let allowed = recording_poll_allowed(account_state, signing_out);
            // `Some(Some(state))` answered; `Some(None)` there is no service
            // or recording is gated off; `None` the poll failed.
            let answer = if allowed {
                match crate::localapi_pool::with_client(|c| Box::pin(c.record_status())).await {
                    Ok(state) => Some(Some(state)),
                    Err(e) if no_service(&e) => Some(None),
                    Err(_) => None,
                }
            } else {
                last_answer = None;
                Some(None)
            };
            let allowed_after = recording_poll_allowed(
                TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                crate::commands::is_sign_out_in_progress(),
            );
            let answer = if allowed_after {
                if answer.is_some() {
                    last_answer = answer.clone();
                }
                answer
            } else {
                last_answer = None;
                Some(None)
            };
            let cur_gen = tray_i18n::language_generation();
            let effective = answer.as_ref().or(last_answer.as_ref());
            // Only an answer changes the tray, the words as well as the icon
            // (`recorder_running`), so the two never disagree. Until the
            // first answer it stays as `install` built it: the item disabled,
            // refreshed if the user switches language before any answer.
            if let Some(state) = effective {
                let labels = record_labels_in(state.as_ref(), tray_i18n::current_lang());
                if shown.as_ref() != Some(&labels) {
                    let _ = item.set_text(&labels.0);
                    let _ = item.set_enabled(labels.1);
                    for id in [CONFIG_TRAY_ID, FALLBACK_TRAY_ID] {
                        if let Some(tray) = app.tray_by_id(id) {
                            let _ = tray.set_tooltip(Some(&labels.2));
                        }
                    }
                    shown = Some(labels);
                }
            } else if cur_gen != shown_gen {
                let labels = record_labels_in(None, tray_i18n::current_lang());
                let _ = item.set_text(&labels.0);
                let _ = item.set_enabled(labels.1);
            }
            shown_gen = cur_gen;
            let was = RECORDER_RUNNING.load(Ordering::Acquire);
            let now_recording = recorder_running(answer.as_ref().map(Option::as_ref), was);
            RECORDER_RUNNING.store(now_recording, Ordering::Release);
            apply_red(&app);
            if !allowed_after {
                RECORD_WATCH_WAKE.notified().await;
                continue;
            }
            let mut retry_deadline = None;
            if allowed_after {
                if answer.is_none() {
                    retry_deadline = Some(tray_retry_backoff(transient_err_attempt));
                    transient_err_attempt = transient_err_attempt.saturating_add(1);
                } else {
                    transient_err_attempt = 0;
                }
            } else {
                transient_err_attempt = 0;
            }
            let delay = crate::event_stream::next_poll_delay(
                crate::event_stream::state(),
                crate::is_main_window_hidden(),
                now_recording,
                std::time::Duration::from_secs(3),
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL,
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL,
                crate::event_stream::CONNECTED_VISIBLE_SAFETY,
                retry_deadline,
            );
            crate::event_stream::wait_for_next_tick(delay, &RECORD_WATCH_WAKE).await;
        }
    });
}

/// FR-85 — turn the tray red while a recording runs, and back after. The
/// fallback tray (built when `app.trayIcon` names none) idles on the app
/// icon, as `install` built it. `true` = the icon changed.
fn set_tray_look<R: Runtime>(
    app: &AppHandle<R>,
    tray: &tauri::tray::TrayIcon<R>,
    configured: bool,
    recording: bool,
    dark: bool,
) -> bool {
    let (icon, template) = if configured || recording {
        tray_look_for(recording, dark)
    } else {
        match app.default_window_icon() {
            Some(icon) => (icon.clone(), false),
            None => return false,
        }
    };
    // The icon and its template flag in ONE step: set apart, macOS draws
    // the idle template untinted for a moment, invisible on a dark menu bar.
    // Elsewhere this is `set_icon`.
    match tray.set_icon_with_as_template(Some(icon), template) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(%e, recording, "tray: could not change the icon");
            false
        }
    }
}

/// Start or stop a recording from the tray. A refusal (not the console
/// user, no encoder, a SYSTEM/root service) is mapped via [`crate::error_map`]
/// and shown in the Recordings view, never passing raw LocalAPI strings.
fn toggle_recording<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let outcome: Result<(), String> = async {
            let mut client = meshharbor_localapi::connect()
                .await
                .map_err(|e| crate::error_map::to_wire_string(&crate::error_map::map_localapi_io("record_toggle", &e)))?;
            let state = client
                .record_status()
                .await
                .map_err(|e| crate::error_map::to_wire_string(&crate::error_map::map_localapi_io("record_toggle", &e)))?;
            if state.active {
                client.record_stop().await.map(|_| ())
            } else {
                client.record_start(Default::default()).await.map(|_| ())
            }
            .map_err(|e| {
                let raw = e.to_string();
                crate::error_map::to_wire_string(&crate::error_map::map_error_text("record_toggle", &raw))
            })
        }
        .await;
        if let Err(wire_error) = outcome {
            tracing::warn!(%wire_error, "tray: recording toggle refused");
            crate::window_mgr::request_show(
                &app,
                crate::window_mgr::OpenIntent::recording_error(wire_error),
            );
        }
        RECORD_WATCH_WAKE.notify_one();
    });
}

/// Show + focus the main window and route the SPA to `path` (a hash-router
/// path like `/overview`), lazily building `"main"` if absent or evicted.
fn show_window<R: Runtime>(app: &AppHandle<R>, path: &str) {
    crate::window_mgr::request_show(app, crate::window_mgr::OpenIntent::route(path));
}

/// Raise and focus the main desktop window without altering its current route
/// (lazily creating `"main"` on its last remembered route if absent/evicted).
fn raise_main_window<R: Runtime>(app: &AppHandle<R>) {
    crate::window_mgr::request_show(app, crate::window_mgr::OpenIntent::raise());
}

/// T8b — open the primary org's 3D network map from the tray menu using the
/// active persisted UI language (with OS fallback) and persisted appearance.
fn open_network_globe<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let appearance = meshharbor_node_core::desktop_state::ui_appearance();
        if let Err(error) =
            crate::commands::open_network_globe_impl(&app, None, Some(appearance)).await
        {
            tracing::warn!(%error, "tray: could not open network map");
            report_ui_error_for("open_network_map", error);
        }
    });
}

/// Route-B unified shell: open the bundled Vue 3 desktop window on `/overview`
/// instead of spawning a separate legacy `meshharbor-web` popup window.
fn open_meshharbor_web<R: Runtime>(app: &AppHandle<R>) {
    show_window(app, "/overview");
}

fn update_menu_label(
    info: Option<&meshharbor_localapi::UpdateStatusInfo>,
    lang: tray_i18n::Lang,
) -> String {
    if let Some(s) = info
        && s.update_available
        && let Some(ver) = s.latest.as_deref()
    {
        if s.staged_ready || s.stage == "ready" {
            return tray_i18n::update_ready(lang, ver);
        }
        return tray_i18n::update_available(lang, ver);
    }
    tray_i18n::check_updates(lang).to_string()
}

/// Poll `LocalAPI::UpdateStatus` over the pooled LocalAPI (zero network I/O)
/// so when the daemon silently pre-downloads a verified update in the
/// background, the tray item gently advertises `"Update Ready (v7) — Install"`.
/// Preserves the last confirmed snapshot on transient IPC error and retries
/// with bounded backoff instead of parking indefinitely (P1-19).
fn spawn_update_watch<R: Runtime>(item: MenuItem<R>) {
    tauri::async_runtime::spawn(async move {
        let mut shown: Option<String> = None;
        let mut last_confirmed: Option<meshharbor_localapi::UpdateStatusInfo> = None;
        let mut transient_err_attempt: u32 = 0;
        loop {
            let retry_deadline = match crate::localapi_pool::with_client(|c| Box::pin(c.update_status())).await {
                Ok(info) => {
                    last_confirmed = Some(info);
                    transient_err_attempt = 0;
                    None
                }
                Err(_) => {
                    // Preserve `last_confirmed` across transient IPC failures and schedule retry.
                    let d = tray_retry_backoff(transient_err_attempt);
                    transient_err_attempt = transient_err_attempt.saturating_add(1);
                    Some(d)
                }
            };
            let label = update_menu_label(last_confirmed.as_ref(), tray_i18n::current_lang());
            if shown.as_deref() != Some(label.as_str()) {
                let _ = item.set_text(&label);
                shown = Some(label);
            }
            let delay = crate::event_stream::next_poll_delay(
                crate::event_stream::state(),
                crate::is_main_window_hidden(),
                false,
                std::time::Duration::from_secs(30),
                std::time::Duration::from_secs(30),
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL,
                crate::event_stream::CONNECTED_VISIBLE_SAFETY,
                retry_deadline,
            );
            crate::event_stream::wait_for_next_tick(delay, &UPDATE_WATCH_WAKE).await;
        }
    });
}

fn check_updates<R: Runtime>(app: &AppHandle<R>) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let payload = match crate::commands::cmd_check_update().await {
            Ok(info) => {
                UPDATE_WATCH_WAKE.notify_one();
                serde_json::json!({ "status": info })
            }
            Err(e) => {
                tracing::warn!(%e, "check-update failed");
                let wire = crate::error_map::to_wire_string(&crate::error_map::map_error_text(
                    "check_update",
                    &e,
                ));
                serde_json::json!({ "error": wire })
            }
        };
        crate::window_mgr::request_show(
            &handle,
            crate::window_mgr::OpenIntent::update_check_result(payload),
        );
    });
}

/// FR-139 — open the Desktop Client's built-in GPU Servers view (`#/gpu`).
fn open_gpu_servers<R: Runtime>(app: &AppHandle<R>) {
    show_window(app, "/gpu");
}

/// Compute `(visible, label)` for the FR-139 GPU tray item.
fn gpu_menu_state(
    fleet: Option<&meshharbor_localapi::GpuFleetPage>,
    lang: tray_i18n::Lang,
) -> (bool, String) {
    match fleet {
        Some(page) if page.summary.hosts_total > 0 => (
            true,
            tray_i18n::gpu_servers_status(
                lang,
                page.summary.gpus_free,
                page.summary.gpus_total,
                page.summary.gpus_fault,
                page.summary.fault_hosts,
            ),
        ),
        _ => (false, tray_i18n::gpu_servers_free(lang, 0, 0)),
    }
}

/// FR-139 — poll LocalAPI `GpuFleet { live: false }` every 30 s when GPU
/// servers exist, backing off to 5 min ONLY after a confirmed 0-host response.
/// Transient LocalAPI errors preserve the last known tray item instead of
/// hiding the entry for 5 minutes. Never polls or displays GPU status when
/// this device holds only temporary invitation access.
fn spawn_gpu_watch<R: Runtime>(menu: Menu<R>, item: MenuItem<R>) {
    const MENU_INSERT_POS: usize = 7; // immediately after `devices`, before `sep`
    tauri::async_runtime::spawn(async move {
        let mut inserted = false;
        let mut last_label: Option<String> = None;
        let mut transient_err_attempt: u32 = 0;
        let mut last_epoch = crate::commands::current_auth_epoch();
        loop {
            let epoch = crate::commands::current_auth_epoch();
            if epoch != last_epoch {
                // Identity changed (sign-out / switch / external change):
                // immediately wipe cached GPU menu state so nothing from the
                // prior account can persist.
                if inserted {
                    let _ = menu.remove(&item);
                    inserted = false;
                }
                last_label = None;
                transient_err_attempt = 0;
                last_epoch = epoch;
            }
            let state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
            let mut gated_off =
                state != TRAY_ACCOUNT_SIGNED_IN || crate::commands::is_sign_out_in_progress();
            let fetched = if gated_off {
                None
            } else {
                match crate::localapi_pool::with_client(|c| {
                    Box::pin(async move {
                        let node = c.status().await?;
                        let cur_state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
                        if !gpu_poll_allowed(Some(&node), cur_state)
                            || crate::commands::current_auth_epoch() != epoch
                        {
                            return Ok((true, None));
                        }
                        let fleet = match c.gpu_fleet("", false, 0, &[]).await {
                            Ok(page) => Some(page),
                            Err(meshharbor_localapi::DirectoryError::Io(e))
                                if crate::localapi_pool::is_transport_error(&e) =>
                            {
                                return Err(e);
                            }
                            Err(_) => None,
                        };
                        Ok((false, fleet))
                    })
                })
                .await
                {
                    Ok((gate, fleet)) => {
                        if gate {
                            gated_off = true;
                        }
                        fleet
                    }
                    Err(_) => None,
                }
            };
            // Recheck identity epoch and signed-in state IMMEDIATELY before
            // mutating any tray item so a late reply from account A is dropped.
            let epoch_now = crate::commands::current_auth_epoch();
            let state_now = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
            let signing_out_now = crate::commands::is_sign_out_in_progress();
            if !should_publish_tray_gpu_update(epoch, epoch_now, state_now, signing_out_now) {
                gated_off = true;
                last_epoch = epoch_now;
            }
            if gated_off {
                if inserted {
                    let _ = menu.remove(&item);
                    inserted = false;
                    last_label = None;
                }
                GPU_HOSTS_CONFIRMED_EMPTY.store(false, Ordering::Release);
                transient_err_attempt = 0;
                if epoch_now != epoch {
                    continue;
                }
                // Park completely when gated off (signed out / guest / reauth).
                GPU_WATCH_WAKE.notified().await;
                continue;
            }
            let delay = if let Some(page) = fetched {
                transient_err_attempt = 0;
                let (visible, label) = gpu_menu_state(Some(&page), tray_i18n::current_lang());
                if visible {
                    let was_empty = GPU_HOSTS_CONFIRMED_EMPTY.swap(false, Ordering::AcqRel);
                    if was_empty {
                        GPU_ALERT_WATCH_WAKE.notify_one();
                    }
                    if last_label.as_deref() != Some(label.as_str()) {
                        let _ = item.set_text(&label);
                        last_label = Some(label);
                    }
                    if !inserted && menu.insert(&item, MENU_INSERT_POS).is_ok() {
                        inserted = true;
                    }
                    if crate::event_stream::is_connected() && crate::is_main_window_hidden() {
                        None
                    } else if crate::is_main_window_hidden() {
                        Some(crate::event_stream::FALLBACK_HIDDEN_INTERVAL)
                    } else {
                        Some(std::time::Duration::from_secs(30))
                    }
                } else {
                    GPU_HOSTS_CONFIRMED_EMPTY.store(true, Ordering::Release);
                    if inserted {
                        let _ = menu.remove(&item);
                        inserted = false;
                        last_label = None;
                    }
                    if crate::event_stream::is_connected() && crate::is_main_window_hidden() {
                        None
                    } else {
                        Some(crate::event_stream::CONNECTED_VISIBLE_SAFETY)
                    }
                }
            } else {
                // Transient fetch failure: retain existing tray item and retry with
                // bounded backoff instead of parking indefinitely (P1-19).
                let d = tray_retry_backoff(transient_err_attempt);
                transient_err_attempt = transient_err_attempt.saturating_add(1);
                Some(d)
            };
            if epoch_now != epoch {
                continue;
            }
            crate::event_stream::wait_for_next_tick(delay, &GPU_WATCH_WAKE).await;
        }
    });
}

/// Filter incoming GPU alert items, advancing `last_seq` monotonically and
/// skipping stale historical alerts (> 5 min old) on the very first poll.
/// Automatically resets `last_seq` if the daemon restarted with a lower local
/// sequence counter.
fn select_new_gpu_alerts(
    items: &[meshharbor_localapi::GpuAlertItem],
    last_seq: &mut u64,
    first_poll: bool,
    now_s: i64,
) -> Vec<meshharbor_localapi::GpuAlertItem> {
    if !items.is_empty() && items.iter().all(|i| i.seq < *last_seq) {
        *last_seq = 0;
    }
    let mut out = Vec::new();
    for item in items {
        if item.seq <= *last_seq {
            continue;
        }
        *last_seq = item.seq;
        if first_poll && item.at > 0 && now_s.saturating_sub(item.at) > 300 {
            continue;
        }
        out.push(item.clone());
    }
    out
}

/// FR-139 — poll LocalAPI `GpuAlerts { after_seq }` every 15 s (pure daemon
/// memory read; zero network traffic) and raise OS desktop notifications.
fn spawn_gpu_alert_watch() {
    tauri::async_runtime::spawn(async move {
        let mut last_seq: u64 = 0;
        let mut first_poll = true;
        let mut last_epoch = crate::commands::current_auth_epoch();
        loop {
            let epoch = crate::commands::current_auth_epoch();
            if epoch != last_epoch {
                // Identity changed: immediately wipe alert sequence cursor so
                // alerts from A are never carried over or emitted after switch/logout.
                last_seq = 0;
                first_poll = true;
                last_epoch = epoch;
            }
            let gated_off = crate::commands::is_sign_out_in_progress()
                || TRAY_ACCOUNT_STATE.load(Ordering::Acquire) != TRAY_ACCOUNT_SIGNED_IN;
            if gated_off {
                GPU_ALERT_WATCH_WAKE.notified().await;
                continue;
            }
            let fetched_alerts = crate::localapi_pool::with_client(|client| {
                Box::pin(async move {
                    let node = client.status().await?;
                    if !gpu_poll_allowed(Some(&node), TRAY_ACCOUNT_STATE.load(Ordering::Acquire))
                        || crate::commands::current_auth_epoch() != epoch
                    {
                        return Ok(None);
                    }
                    crate::localapi_pool::opt_non_transport(client.gpu_alerts(last_seq).await)
                })
            })
            .await
            .ok()
            .flatten();
            if let Some(page) = fetched_alerts {
                // Recheck identity epoch IMMEDIATELY before advancing last_seq
                // or raising any OS desktop notification.
                let epoch_now = crate::commands::current_auth_epoch();
                if !should_publish_tray_gpu_update(
                    epoch,
                    epoch_now,
                    TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                    crate::commands::is_sign_out_in_progress(),
                ) {
                    last_seq = 0;
                    first_poll = true;
                    last_epoch = epoch_now;
                    continue;
                }
                let now_s = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let fresh = select_new_gpu_alerts(&page.alerts, &mut last_seq, first_poll, now_s);
                first_poll = false;
                for alert in fresh {
                    let cur_epoch = crate::commands::current_auth_epoch();
                    if !should_publish_tray_gpu_update(
                        epoch,
                        cur_epoch,
                        TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                        crate::commands::is_sign_out_in_progress(),
                    ) {
                        last_seq = 0;
                        first_poll = true;
                        last_epoch = cur_epoch;
                        break;
                    }
                    let title = alert.title;
                    let body = alert.body;
                    let severity = alert.severity;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = maybe_notify_os_gpu_alert_for_epoch(
                            epoch,
                            crate::commands::current_auth_epoch,
                            || TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                            crate::commands::is_sign_out_in_progress,
                            || notify_os_gpu_alert(&title, &body, &severity),
                        );
                    })
                    .await;
                }
            }
            let fallback_visible = if GPU_HOSTS_CONFIRMED_EMPTY.load(Ordering::Acquire) {
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL
            } else {
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL
            };
            let delay = crate::event_stream::next_poll_delay(
                crate::event_stream::state(),
                crate::is_main_window_hidden(),
                false,
                fallback_visible,
                fallback_visible,
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL,
                crate::event_stream::CONNECTED_VISIBLE_SAFETY,
                None,
            );
            crate::event_stream::wait_for_next_tick(delay, &GPU_ALERT_WATCH_WAKE).await;
        }
    });
}

/// Final gate executed INSIDE `spawn_blocking` immediately before posting an OS
/// desktop notification so a queued blocking task that crossed an identity
/// epoch change or sign-out never publishes stale alerts from account A.
fn maybe_notify_os_gpu_alert_for_epoch(
    captured_epoch: u64,
    read_epoch: impl FnOnce() -> u64,
    read_account_state: impl FnOnce() -> u8,
    read_sign_out: impl FnOnce() -> bool,
    post_notification: impl FnOnce(),
) -> bool {
    if !should_publish_tray_gpu_update(
        captured_epoch,
        read_epoch(),
        read_account_state(),
        read_sign_out(),
    ) {
        return false;
    }
    post_notification();
    true
}

/// Best-effort native OS desktop notification for a GPU alert (injection-safe:
/// title/body passed via argv or env, never interpolated into shell/script).
fn notify_os_gpu_alert(title: &str, body: &str, severity: &str) {
    #[cfg(target_os = "linux")]
    {
        let urgency = match severity {
            "critical" => "critical",
            "warning" => "normal",
            _ => "low",
        };
        let _ = std::process::Command::new("notify-send")
            .args([
                "--app-name=MeshHarbor",
                &format!("--urgency={urgency}"),
                "--",
                title,
                body,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = severity;
        let _ = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
                "--",
                title,
                body,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        let icon = match severity {
            "critical" => "Error",
            "warning" => "Warning",
            _ => "Info",
        };
        let script = format!(
            r#"
Add-Type -AssemblyName System.Windows.Forms
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Information
$n.Visible = $true
$n.ShowBalloonTip(5000, $env:MH_GPU_TITLE, $env:MH_GPU_BODY, [System.Windows.Forms.ToolTipIcon]::{icon})
Start-Sleep -Seconds 6
$n.Dispose()
"#
        );
        let _ = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .env("MH_GPU_TITLE", title)
            .env("MH_GPU_BODY", body)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-92 — the item is a Stop exactly while keep busy is on; off, an
    /// older service, or no answer at all leave it disabled (there is no
    /// local "on" to offer).
    #[test]
    fn fr139_gpu_menu_state_hides_when_zero_and_formats_bilingual() {
        let empty = meshharbor_localapi::GpuFleetPage::default();
        assert!(!gpu_menu_state(None, tray_i18n::Lang::En).0);
        assert!(!gpu_menu_state(Some(&empty), tray_i18n::Lang::En).0);

        let mut active = meshharbor_localapi::GpuFleetPage::default();
        active.summary.hosts_total = 2;
        active.summary.gpus_total = 8;
        active.summary.gpus_free = 3;
        assert_eq!(
            gpu_menu_state(Some(&active), tray_i18n::Lang::En),
            (true, "GPU: 3/8 free".into())
        );
        assert_eq!(
            gpu_menu_state(Some(&active), tray_i18n::Lang::ZhCn),
            (true, "GPU：3/8 空闲".into())
        );
    }

    #[test]
    fn fr139_select_new_gpu_alerts_advances_seq_and_skips_stale_first_poll() {
        let now = 1_760_000_000i64;
        let items = vec![
            meshharbor_localapi::GpuAlertItem {
                seq: 1,
                at: now - 900, // stale (> 5 min)
                severity: "info".into(),
                title: "old".into(),
                body: "old".into(),
                link: "/gpu".into(),
            },
            meshharbor_localapi::GpuAlertItem {
                seq: 2,
                at: now - 30, // fresh
                severity: "warning".into(),
                title: "fresh".into(),
                body: "body".into(),
                link: "/gpu".into(),
            },
        ];
        let mut last = 0;
        let first = select_new_gpu_alerts(&items, &mut last, true, now);
        assert_eq!(last, 2);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].seq, 2);

        // Re-polling same batch emits nothing.
        let second = select_new_gpu_alerts(&items, &mut last, false, now);
        assert!(second.is_empty());
    }

    #[test]
    fn keep_busy_item_is_a_stop_while_on_and_a_start_where_it_can_run() {
        assert_eq!(keep_busy_labels(None), ("Keep busy: off".into(), false));
        let mut s = meshharbor_localapi::KeepBusyInfo {
            available: true,
            on: true,
            phase: "paused".into(),
            pattern: "heart".into(),
            ..Default::default()
        };
        assert_eq!(
            keep_busy_labels(Some(&s)),
            ("Stop keep busy (Heart · paused)".into(), true)
        );
        // FR-92 P10 — off where it can run: the person's own Start.
        s.on = false;
        assert_eq!(keep_busy_labels(Some(&s)), ("Start keep busy".into(), true));
        // Off where it cannot (owner, org, permission, desktop): no Start.
        assert_eq!(
            keep_busy_labels(Some(&meshharbor_localapi::KeepBusyInfo::unavailable())),
            ("Keep busy: unavailable".into(), false)
        );
    }

    /// FR-92 field row 49 — a click is named by what it did. A successful
    /// Stop answers `on: false` with `reason: stopped_locally`, the same shape
    /// as a refused Start, and used to be logged as "did not start".
    #[test]
    fn a_keep_busy_click_is_named_by_the_action_taken() {
        let stopped = meshharbor_localapi::KeepBusyInfo {
            available: true,
            on: false,
            phase: "off".into(),
            reason: Some("stopped_locally".into()),
            ..Default::default()
        };
        assert_eq!(keep_busy_click(true, &stopped), KeepBusyClick::Stopped);
        // The same answer to a Start is a refusal.
        assert_eq!(keep_busy_click(false, &stopped), KeepBusyClick::DidNotStart);
        let running = meshharbor_localapi::KeepBusyInfo {
            available: true,
            on: true,
            phase: "running".into(),
            ..Default::default()
        };
        assert_eq!(keep_busy_click(false, &running), KeepBusyClick::Started);
        assert_eq!(keep_busy_click(true, &running), KeepBusyClick::DidNotStop);
        // Accepted but unable to move the pointer (a Mac without the
        // Accessibility grant answers `on: true`, `phase: unavailable`).
        let no_permission = meshharbor_localapi::KeepBusyInfo {
            on: true,
            phase: "unavailable".into(),
            reason: Some("no_permission".into()),
            ..Default::default()
        };
        assert_eq!(
            keep_busy_click(false, &no_permission),
            KeepBusyClick::DidNotStart
        );
    }

    /// FR-85 — the tray says what the recorder is doing, and a service
    /// without a recorder (or none at all) leaves the item disabled rather
    /// than offering a Start that can only fail.
    #[test]
    fn the_record_item_follows_the_recorder() {
        let idle = meshharbor_localapi::RecordingState {
            available: true,
            ..Default::default()
        };
        assert_eq!(
            record_labels(Some(&idle)),
            ("Start recording".into(), true, "MeshHarbor".into())
        );
        // A service that cannot record here (no recorder, or SYSTEM/root
        // until P1e) answers idle — and the item stays greyed out.
        let cannot =
            meshharbor_localapi::RecordingState::unavailable(meshharbor_localapi::NO_RECORDER);
        assert!(!record_labels(Some(&cannot)).1);
        let live = meshharbor_localapi::RecordingState {
            available: true,
            active: true,
            duration_ms: 83_900,
            ..Default::default()
        };
        assert_eq!(
            record_labels(Some(&live)),
            (
                "Stop recording (1:23)".into(),
                true,
                "MeshHarbor — recording 1:23".into()
            )
        );
        assert_eq!(
            record_labels(None),
            ("Start recording".into(), false, "MeshHarbor".into())
        );
        // A controller's recording names them: the person at the device sees
        // who is recording, not just that something is.
        let remote = meshharbor_localapi::RecordingState {
            available: true,
            active: true,
            duration_ms: 5_000,
            remote_controller: Some("Tester".into()),
            ..Default::default()
        };
        assert_eq!(
            record_labels(Some(&remote)),
            (
                "Stop recording (0:05)".into(),
                true,
                "MeshHarbor — Tester is recording, 0:05".into()
            )
        );
    }

    /// FR-85 — the red follows the service's answers, and a poll that fails
    /// changes nothing: a busy pipe mid-recording must not take the red off
    /// (nor put it on). Both inputs: the recorder, and a controller's mark on
    /// a session, which only a session RECORDING sets (a viewer's does not).
    #[test]
    fn only_an_answer_moves_the_red() {
        let idle = meshharbor_localapi::RecordingState {
            available: true,
            ..Default::default()
        };
        let live = meshharbor_localapi::RecordingState {
            available: true,
            active: true,
            ..Default::default()
        };
        assert!(
            recorder_running(Some(Some(&live)), false),
            "a recording started"
        );
        assert!(
            !recorder_running(Some(Some(&idle)), true),
            "a recording ended"
        );
        assert!(
            recorder_running(None, true),
            "a failed poll took the red off"
        );
        assert!(
            !recorder_running(None, false),
            "a failed poll turned it red"
        );
        // No service at all is an answer: nothing records without it.
        assert!(
            !recorder_running(Some(None), true),
            "the red outlived the device service"
        );
        use std::io::{Error, ErrorKind};
        assert!(no_service(&Error::from(ErrorKind::NotFound)));
        assert!(no_service(&Error::from(ErrorKind::ConnectionRefused)));
        for busy in [ErrorKind::TimedOut, ErrorKind::WouldBlock, ErrorKind::Other] {
            assert!(
                !no_service(&Error::from(busy)),
                "{busy:?} read as no service"
            );
        }

        let session = |recording| meshharbor_localapi::RcSessionInfo {
            session_id: "0".repeat(24),
            recording,
            ..Default::default()
        };
        let watched = [session(false)];
        let recorded = [session(false), session(true)];
        assert!(
            remote_marked(Some(&recorded), false),
            "a controller records"
        );
        assert!(!remote_marked(Some(&watched), true), "a viewer is not red");
        assert!(!remote_marked(Some(&[]), true), "no session is not red");
        assert!(remote_marked(None, true), "a failed poll took the red off");
        assert!(!remote_marked(None, false), "a failed poll turned it red");
    }

    /// The red, fully opaque pixels of `img`, anywhere or only in its
    /// bottom-right quarter.
    fn red_pixels(img: &tauri::image::Image<'_>, bottom_right_only: bool) -> usize {
        let (w, h) = (img.width() as usize, img.height() as usize);
        img.rgba()
            .chunks_exact(4)
            .enumerate()
            .filter(|(i, p)| {
                let (x, y) = (i % w, i / w);
                (!bottom_right_only || (x >= w / 2 && y >= h / 2))
                    && p[0] > 200
                    && p[1] < 100
                    && p[2] < 100
                    && p[3] > 200
            })
            .count()
    }

    /// FR-85 — a recording turns the tray red (docs/remote-control.md
    /// §11.3). The icon swapped in has a red dot, in its bottom-right corner
    /// and nowhere else; the idle one has no red at all; the red one is never
    /// a macOS template (the system would tint it) and is the idle one's
    /// size, so the menu bar does not jump.
    /// A dark Windows taskbar gets the white mark, a light one the black;
    /// a recording is red on either.
    #[test]
    fn the_idle_mark_follows_the_taskbar_and_the_recording_stays_red() {
        fn lightness(img: &tauri::image::Image<'_>) -> u64 {
            let (mut sum, mut n) = (0u64, 0u64);
            for px in img.rgba().chunks(4) {
                if px[3] > 128 {
                    sum += u64::from(px[0]) + u64::from(px[1]) + u64::from(px[2]);
                    n += 1;
                }
            }
            sum / (3 * n.max(1))
        }
        let (dark, dark_template) = tray_look_for(false, true);
        let (light, _) = tray_look_for(false, false);
        assert!(dark_template);
        assert!(lightness(&dark) > 200, "white on a dark taskbar");
        assert!(lightness(&light) < 60, "black on a light one");
        let (rec, rec_template) = tray_look_for(true, true);
        assert!(!rec_template && red_pixels(&rec, true) > 100);
    }

    #[test]
    fn a_recording_turns_the_tray_red() {
        let (rec, rec_template) = tray_look_for(true, false);
        let (idle, idle_template) = tray_look_for(false, false);
        assert!(!rec_template, "a template would be tinted, never red");
        assert!(idle_template, "the idle tray is the menu-bar template");
        assert!(
            red_pixels(&rec, true) > 100,
            "the recording icon has no red dot"
        );
        assert_eq!(
            red_pixels(&rec, false),
            red_pixels(&rec, true),
            "red outside the dot's corner"
        );
        assert_eq!(red_pixels(&idle, false), 0, "the idle icon has red in it");
        assert_eq!((rec.width(), rec.height()), (idle.width(), idle.height()));
    }
}

// ─── account: status line, Log in…, Network devices (Tailscale-style) ─────

/// What the tray's sign-in is doing right now (one at a time).
#[derive(Default)]
struct LoginUi {
    busy: bool,
    login_waiting: bool,
    code: Option<String>,
    /// `(operation, raw_or_wire_error, timestamp)`.
    error: Option<(String, String, std::time::Instant)>,
}

static LOGIN_UI: Mutex<LoginUi> = Mutex::new(LoginUi {
    busy: false,
    login_waiting: false,
    code: None,
    error: None,
});

static ACCOUNT_WATCH_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) const LOGIN_ITEM_ID: &str = "login";
pub(crate) const ACCOUNTS_SUBMENU_ID: &str = "accounts";
pub(crate) const ADD_ACCOUNT_ITEM_ID: &str = "accounts:add";
pub(crate) const MANAGE_PROFILES_ITEM_ID: &str = "accounts:manage";
pub(crate) const SWITCH_ACCOUNT_ITEM_ID: &str = "user_switch_account";
pub(crate) const SIGN_OUT_ITEM_ID: &str = "user_sign_out";
pub(crate) const JOIN_ITEM_ID: &str = "join";
const PROFILE_ITEM_PREFIX: &str = "prof:";
const DEVICE_ITEM_PREFIX: &str = "dev:";
/// `inv:<invitation id>` — leave that invitation.
const INVITE_ITEM_PREFIX: &str = "inv:";

fn start_add_account_from_tray<R: Runtime>(app: &AppHandle<R>) {
    let state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
    if matches!(state, TRAY_ACCOUNT_SIGNED_IN | TRAY_ACCOUNT_REAUTH_REQUIRED) {
        start_switch_account(app);
    } else {
        start_login(app);
    }
}

fn open_manage_profiles_modal<R: Runtime>(app: &AppHandle<R>) {
    crate::window_mgr::request_show(app, crate::window_mgr::OpenIntent::open_manage_profiles());
}

/// `Log in…` / `Sign in…`: start a device login through the unified coordinator,
/// open the approval page in the browser, wait for approval, and commit.
fn start_login<R: Runtime>(app: &AppHandle<R>) {
    {
        let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
        let waiting_in_coordinator = crate::commands::active_auth_operation()
            .is_some_and(|op| op.stage == "awaiting_browser");
        if ui.login_waiting || waiting_in_coordinator {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = crate::commands::login_cancel_impl(&app, None).await;
                wake_account_watch();
            });
            return;
        }
        if ui.busy || crate::commands::active_auth_operation().is_some() {
            return;
        }
        ui.busy = true;
        ui.login_waiting = true;
        ui.code = None;
        ui.error = None;
    }
    let is_reauth = TRAY_ACCOUNT_STATE.load(Ordering::Acquire) == TRAY_ACCOUNT_REAUTH_REQUIRED;
    wake_account_watch();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let (server, name) = if is_reauth {
            (String::new(), String::new())
        } else {
            (
                meshharbor_node_core::desktop_state::default_server_url().unwrap_or_default(),
                crate::commands::cmd_default_device_name(),
            )
        };
        let outcome =
            match crate::commands::login_start_impl(&app, server, name.clone()).await {
                Ok(started) => {
                    LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()).code =
                        Some(started.user_code.clone());
                    wake_account_watch();
                    if !started.opened {
                        // No browser could be opened: the window shows the link.
                        show_window(&app, "/onboarding");
                    }
                    crate::commands::login_wait_impl(&app, name, Some(started.op_id))
                        .await
                        .map(|_| ())
                }
                Err(e) => Err(e),
            };
        {
            let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
            ui.busy = false;
            ui.login_waiting = false;
            ui.code = None;
            match outcome {
                Ok(()) => tracing::info!("tray: signed in"),
                Err(e) if e == meshharbor_node_core::device_login::CANCELLED_ERROR => {
                    tracing::info!("tray: sign-in cancelled");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "tray: sign-in did not complete");
                    ui.error = Some(("sign_in".to_string(), e, std::time::Instant::now()));
                }
            }
        }
        wake_account_watch();
    });
}

/// `Switch account…`: start an `EnrollmentAndUserSession` browser approval
/// flow through the unified coordinator and replace the primary enrollment.
fn start_switch_account<R: Runtime>(app: &AppHandle<R>) {
    {
        let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
        let waiting_in_coordinator = crate::commands::active_auth_operation()
            .is_some_and(|op| op.stage == "awaiting_browser");
        if ui.login_waiting || waiting_in_coordinator {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = crate::commands::login_cancel_impl(&app, None).await;
                wake_account_watch();
            });
            return;
        }
        if ui.busy || crate::commands::active_auth_operation().is_some() {
            return;
        }
        ui.busy = true;
        ui.login_waiting = true;
        ui.code = None;
        ui.error = None;
    }
    wake_account_watch();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let name = crate::commands::cmd_default_device_name();
        let outcome =
            match crate::commands::switch_account_start_impl(&app, name.clone()).await {
                Ok(started) => {
                    LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()).code =
                        Some(started.user_code.clone());
                    wake_account_watch();
                    if !started.opened {
                        // Browser failed to open: raise and focus the main
                        // desktop window so the sidebar immediately surfaces
                        // the verification code + copyable manual URL from
                        // shared `AccountStateSnapshot`.
                        raise_main_window(&app);
                    }
                    crate::commands::switch_account_wait_impl(&app, name, Some(started.op_id))
                        .await
                        .map(|_| ())
                }
                Err(e) => Err(e),
            };
        {
            let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
            ui.busy = false;
            ui.login_waiting = false;
            ui.code = None;
            match outcome {
                Ok(()) => tracing::info!("tray: switched account"),
                Err(e) if e == meshharbor_node_core::device_login::CANCELLED_ERROR => {
                    tracing::info!("tray: account switch cancelled");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "tray: account switch did not complete");
                    ui.error = Some(("switch_account".to_string(), e, std::time::Instant::now()));
                }
            }
        }
        wake_account_watch();
    });
}

/// `Sign out…`: retire the personal enrollment locally and clear the OS vault
/// through the unified coordinator (same path as the Desktop UI).
fn start_sign_out<R: Runtime>(app: &AppHandle<R>) {
    {
        let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
        if ui.busy || crate::commands::is_sign_out_in_progress() {
            return;
        }
        ui.busy = true;
        ui.login_waiting = false;
        ui.code = None;
        ui.error = None;
    }
    wake_account_watch();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let outcome = crate::commands::sign_out_impl(&app, None, None, None, None).await;
        {
            let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
            ui.busy = false;
            ui.login_waiting = false;
            ui.code = None;
            match outcome {
                Err(error) => {
                    tracing::warn!(%error, "tray: sign-out failed");
                    ui.error = Some(("sign_out".to_string(), error, std::time::Instant::now()));
                }
                Ok(res) if res.reload_pending => {
                    let lang = tray_i18n::current_lang();
                    let msg = res.reload_error.unwrap_or_else(|| {
                        tray_i18n::signed_out_reload_pending(lang).to_string()
                    });
                    tracing::warn!(error = %msg, "tray: signed out locally with reload pending");
                    ui.error = Some(("sign_out".to_string(), msg, std::time::Instant::now()));
                }
                Ok(_) => {
                    tracing::info!("tray: signed out");
                }
            }
        }
        wake_account_watch();
    });
}

#[derive(Clone, PartialEq, Eq)]
struct TrayProfileRow {
    profile_id: String,
    label: String,
    active: bool,
    enabled: bool,
}

/// One poll's view of the account, for the account rows.
#[derive(Clone, PartialEq, Eq)]
struct AccountView {
    status: String,
    login_text: String,
    login_enabled: bool,
    switch_account_enabled: bool,
    sign_out_enabled: bool,
    admin_enabled: bool,
    join_enabled: bool,
    add_account_enabled: bool,
    manage_profiles_enabled: bool,
    /// Confirmed personal account enrollment (signed in and not guest/reauth).
    personal: bool,
    /// The machine holds only invitations (no account of its own): Guest Access.
    temporary: bool,
    /// Selected personal account lost device access and must re-authenticate.
    reauth_required: bool,
    devices: Vec<String>,
    /// (invitation id, menu text), soonest end first.
    invitations: Vec<(String, String)>,
    /// Saved profiles rendered inside `Accounts ▸`.
    profiles: Vec<TrayProfileRow>,
}

fn apply_account_menu_gates(
    view: &mut AccountView,
    busy_now: bool,
    sign_out_in_progress: bool,
    has_vault_identity: bool,
) {
    if sign_out_in_progress {
        view.personal = false;
        view.reauth_required = false;
        view.devices.clear();
    }
    view.switch_account_enabled =
        !busy_now && !sign_out_in_progress && (view.personal || view.reauth_required);
    view.sign_out_enabled = !busy_now
        && !sign_out_in_progress
        && (view.personal || view.reauth_required || (!view.temporary && has_vault_identity));
    view.admin_enabled = view.personal && !sign_out_in_progress && has_vault_identity;
    view.add_account_enabled = !busy_now && !sign_out_in_progress;
    view.manage_profiles_enabled = !busy_now && !sign_out_in_progress;
    if busy_now || sign_out_in_progress {
        for row in &mut view.profiles {
            row.enabled = false;
        }
    }
}

fn tray_account_state_for(view: &AccountView) -> u8 {
    if view.reauth_required {
        TRAY_ACCOUNT_REAUTH_REQUIRED
    } else if view.personal {
        TRAY_ACCOUNT_SIGNED_IN
    } else if view.temporary {
        TRAY_ACCOUNT_GUEST
    } else {
        TRAY_ACCOUNT_IDLE
    }
}

fn server_endpoint_label(server_url: &str, server_host: &str) -> String {
    let trimmed_url = server_url.trim();
    if let Ok(parsed) = tauri::Url::parse(trimmed_url)
        && let Some(host) = parsed.host_str()
    {
        let host_port = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let path = parsed.path().trim_end_matches('/');
        if !path.is_empty() {
            return format!("{host_port}{path}");
        }
        return host_port;
    }
    server_host.trim().to_string()
}

fn short_tenant_id(tenant_id: &str) -> String {
    let t = tenant_id.trim();
    let count = t.chars().count();
    if count <= 10 {
        return t.to_string();
    }
    let head: String = t.chars().take(4).collect();
    let tail: String = t
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

fn profile_rows_for(
    saved_profiles: &[crate::commands::SavedProfileSummary],
    lang: Lang,
    busy_ui: bool,
) -> Vec<TrayProfileRow> {
    let mut name_counts = std::collections::HashMap::<String, usize>::new();
    let mut host_counts = std::collections::HashMap::<String, usize>::new();
    let mut name_endpoint_org_counts =
        std::collections::HashMap::<(String, String, String), usize>::new();

    for p in saved_profiles {
        let display = p
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(p.label.as_str())
            .to_ascii_lowercase();
        let endpoint = server_endpoint_label(&p.server_url, &p.server_host).to_ascii_lowercase();
        let host_key = p.server_host.trim().to_ascii_lowercase();
        let org_key = p
            .org_name
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        *name_counts.entry(display.clone()).or_insert(0) += 1;
        if !host_key.is_empty() {
            *host_counts.entry(host_key).or_insert(0) += 1;
        }
        *name_endpoint_org_counts
            .entry((display, endpoint, org_key))
            .or_insert(0) += 1;
    }

    saved_profiles
        .iter()
        .map(|p| {
            let display = p
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(p.label.as_str());
            let name_key = display.to_ascii_lowercase();
            let host_key = p.server_host.trim().to_ascii_lowercase();
            let endpoint = server_endpoint_label(&p.server_url, &p.server_host);
            let endpoint_key = endpoint.to_ascii_lowercase();
            let org = p
                .org_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let org_key = org.unwrap_or("").to_ascii_lowercase();

            let duplicate_name = name_counts.get(&name_key).copied().unwrap_or(0) > 1;
            let duplicate_host =
                !host_key.is_empty() && host_counts.get(&host_key).copied().unwrap_or(0) > 1;
            let disambiguate = duplicate_name || duplicate_host;

            let server_hint = if disambiguate && !endpoint.is_empty() {
                Some(endpoint.as_str())
            } else {
                None
            };
            let tenant_hint = if disambiguate {
                let duplicate_org_at_endpoint = name_endpoint_org_counts
                    .get(&(name_key, endpoint_key, org_key))
                    .copied()
                    .unwrap_or(0)
                    > 1;
                let tid = p.tenant_id.trim();
                match org {
                    Some(org_name) if duplicate_org_at_endpoint && !tid.is_empty() => {
                        Some(format!("{org_name} ({})", short_tenant_id(tid)))
                    }
                    Some(org_name) => Some(org_name.to_string()),
                    None if !tid.is_empty() => Some(short_tenant_id(tid)),
                    None => p
                        .device_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                }
            } else {
                None
            };

            TrayProfileRow {
                profile_id: p.profile_id.clone(),
                label: tray_i18n::profile_menu_label_with_tenant(
                    lang,
                    display,
                    server_hint,
                    tenant_hint.as_deref(),
                    p.active,
                    &p.credential_state,
                ),
                active: p.active,
                enabled: !p.active && !busy_ui,
            }
        })
        .collect()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn who(g: &meshharbor_node_core::device_invite::GrantInfo, lang: Lang) -> String {
    match (g.inviter.is_empty(), g.org.is_empty()) {
        (false, false) => format!("{} ({})", g.inviter, g.org),
        (false, true) => g.inviter.clone(),
        (true, false) => g.org.clone(),
        (true, true) => tray_i18n::an_organization(lang).to_string(),
    }
}

fn resolve_tray_server(
    file_enrolled: bool,
    file_server: String,
    node: Option<&meshharbor_localapi::NodeStatus>,
) -> String {
    let daemon_authoritative = node.is_some_and(|n| {
        crate::commands::is_daemon_standby(n) || n.system_privileged.or(n.privileged) == Some(true)
    });
    if let Some(daemon_srv) = node
        .and_then(|n| n.orgs.iter().find(|o| o.primary))
        .map(|o| o.server_url.trim().trim_end_matches('/').to_string())
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        && (!file_enrolled || daemon_authoritative)
    {
        return daemon_srv;
    }
    if daemon_authoritative && node.is_some_and(crate::commands::is_daemon_standby) {
        return meshharbor_node_core::device_login::DEFAULT_SERVER.to_string();
    }
    if file_enrolled {
        return file_server;
    }
    file_server
}

#[cfg(test)]
fn account_view_at(
    enrolled: bool,
    node: Option<&meshharbor_localapi::NodeStatus>,
    peers: &[meshharbor_localapi::PeerInfo],
    invitations: Option<crate::commands::Invitations>,
    now_ms: i64,
) -> AccountView {
    account_view_at_in(enrolled, node, peers, invitations, now_ms, Lang::En)
}

fn account_view_at_in(
    enrolled: bool,
    node: Option<&meshharbor_localapi::NodeStatus>,
    peers: &[meshharbor_localapi::PeerInfo],
    invitations: Option<crate::commands::Invitations>,
    now_ms: i64,
    lang: Lang,
) -> AccountView {
    account_view_at_with_profiles(
        enrolled,
        node,
        peers,
        invitations,
        now_ms,
        lang,
        None,
        None,
        &[],
    )
}

fn resolve_reauth_org_label(
    reauth_org: Option<&str>,
    node: Option<&meshharbor_localapi::NodeStatus>,
) -> String {
    if let Some(org) = reauth_org.map(str::trim).filter(|s| !s.is_empty()) {
        return org.to_string();
    }
    if let Some(primary) = node.and_then(|n| n.orgs.iter().find(|o| o.primary)) {
        let label = primary.label.trim();
        if !label.is_empty() && label != "primary" {
            return label.to_string();
        }
        if let Some(host) = primary
            .server_url
            .trim()
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .filter(|h| !h.is_empty())
        {
            return host.to_string();
        }
    }
    String::new()
}

#[allow(clippy::too_many_arguments)]
fn account_view_at_with_profiles(
    enrolled: bool,
    node: Option<&meshharbor_localapi::NodeStatus>,
    peers: &[meshharbor_localapi::PeerInfo],
    invitations: Option<crate::commands::Invitations>,
    now_ms: i64,
    lang: Lang,
    active_email: Option<&str>,
    reauth_org: Option<&str>,
    saved_profiles: &[crate::commands::SavedProfileSummary],
) -> AccountView {
    let standby = node.is_some_and(crate::commands::is_daemon_standby);
    let daemon_enrolled = node.is_some_and(|n| {
        !n.node_id.is_empty() && n.tenant_id.as_deref().is_some_and(|t| !t.is_empty())
    });
    let file_enrolled = enrolled && !standby;
    let enrolled = file_enrolled || daemon_enrolled;
    let invitations = invitations.filter(|_| enrolled);
    let grants = invitations
        .as_ref()
        .map(|i| i.grants.clone())
        .unwrap_or_default();
    // Signed in nowhere but by invitations (either from readable temporary.json
    // or reported over LocalAPI by a root/SYSTEM daemon whose config is 0600).
    let temporary = !standby
        && (invitations.as_ref().is_some_and(|i| !i.own_account)
            || node.is_some_and(|n| !n.node_id.is_empty() && is_node_invited_only(n)));
    let needs_reauth = node.is_some_and(crate::commands::daemon_needs_reauth);
    let reauth_required = enrolled && !temporary && !standby && needs_reauth;
    let personal = enrolled && !temporary && !standby && !reauth_required;

    let ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
    let coord_op = crate::commands::active_auth_operation();
    let shared_code = ui
        .code
        .clone()
        .or_else(|| crate::commands::pending_browser_approval().user_code);
    let busy_ui = ui.busy || coord_op.is_some();
    let waiting_ui =
        ui.login_waiting || coord_op.as_ref().is_some_and(|o| o.stage == "awaiting_browser");
    let recent_error = ui
        .error
        .as_ref()
        .filter(|(_, _, at)| at.elapsed() < std::time::Duration::from_secs(60))
        .map(|(op, e, _)| (op.clone(), e.clone()));
    drop(ui);

    let status = if busy_ui {
        match &shared_code {
            Some(code) => tray_i18n::approve_in_browser(lang, code),
            None => tray_i18n::working(lang).to_string(),
        }
    } else if let Some((op, e)) = recent_error {
        let summary = tray_i18n::format_tray_error(lang, &op, &e);
        tray_i18n::failed(lang, &summary)
    } else if !enrolled {
        tray_i18n::not_signed_in(lang).to_string()
    } else if temporary && grants.is_empty() {
        tray_i18n::invited_only(lang).to_string()
    } else if temporary {
        tray_i18n::guest_access_count(lang, grants.len())
    } else if reauth_required {
        let org = resolve_reauth_org_label(reauth_org, node);
        tray_i18n::reauth_status_org(lang, &org)
    } else {
        match node {
            None => tray_i18n::service_not_running(lang).to_string(),
            Some(n) => {
                let ip = n
                    .overlay_ip
                    .as_deref()
                    .unwrap_or_else(|| tray_i18n::no_address_yet(lang));
                tray_i18n::signed_in_status(lang, active_email, &n.name, ip, n.connected)
            }
        }
    };
    let (login_text, login_enabled) = if waiting_ui {
        let label = match &shared_code {
            Some(c) => tray_i18n::waiting_code_cancel(lang, c),
            None => tray_i18n::waiting_cancel(lang).to_string(),
        };
        (label, true)
    } else if busy_ui {
        (tray_i18n::working(lang).to_string(), false)
    } else if reauth_required {
        (tray_i18n::sign_in_again_ellipsis(lang).to_string(), true)
    } else if personal {
        (tray_i18n::signed_in(lang).to_string(), false)
    } else {
        // Signing in keeps/parks any standalone invitations on the device.
        (tray_i18n::login_ellipsis(lang).to_string(), true)
    };
    let temp_orgs: std::collections::HashSet<&str> = node
        .map(|n| {
            n.orgs
                .iter()
                .filter(|o| o.temporary)
                .map(|o| o.label.as_str())
                .collect()
        })
        .unwrap_or_default();
    let mut devices: Vec<String> = if !personal {
        Vec::new()
    } else {
        peers
            .iter()
            .filter(|p| p.org.is_empty() || !temp_orgs.contains(p.org.as_str()))
            .map(|p| {
                let ip = p.overlay_ip.as_deref().unwrap_or("-");
                let mark = if p.online { "●" } else { "○" };
                format!("{mark} {}  {ip}", p.name)
            })
            .collect()
    };
    devices.sort_by(|a, b| a.get(4..).cmp(&b.get(4..)));
    let invitations = if reauth_required {
        Vec::new()
    } else {
        grants
            .iter()
            .map(|(_, g)| {
                (
                    g.invite_id.clone(),
                    tray_i18n::leave_invite(
                        lang,
                        &who(g, lang),
                        &tray_i18n::format_remaining(lang, g.access_until_ms, now_ms),
                    ),
                )
            })
            .collect()
    };
    let profiles = profile_rows_for(saved_profiles, lang, busy_ui);
    AccountView {
        status,
        login_text,
        login_enabled,
        switch_account_enabled: !busy_ui && (personal || reauth_required),
        sign_out_enabled: false,
        admin_enabled: false,
        join_enabled: !busy_ui,
        add_account_enabled: !busy_ui,
        manage_profiles_enabled: !busy_ui,
        personal,
        temporary,
        reauth_required,
        devices,
        invitations,
        profiles,
    }
}

struct AccountMenuItems<R: Runtime> {
    status: MenuItem<R>,
    login: MenuItem<R>,
    accounts: Submenu<R>,
    sign_out: MenuItem<R>,
    join: MenuItem<R>,
    invites: Submenu<R>,
    devices: Submenu<R>,
    open_globe: MenuItem<R>,
    admin: MenuItem<R>,
}

/// Account mode tracked by [`spawn_account_watch`] so Idle, Guest, SignedIn,
/// and ReauthRequired NEVER collapse into the same identity tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedAccountMode {
    Idle,
    Guest,
    SignedIn,
    ReauthRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedTrayState {
    mode: ObservedAccountMode,
    server_url: Option<String>,
    tenant_id: Option<String>,
    agent_id: Option<String>,
    invitations_count: usize,
    invite_ids: Vec<String>,
    attention_reason: Option<String>,
    needs_reauth: bool,
}

fn observed_tray_state(
    node: Option<&meshharbor_localapi::NodeStatus>,
    server: &str,
    view: &AccountView,
) -> ObservedTrayState {
    let mode = if view.reauth_required {
        ObservedAccountMode::ReauthRequired
    } else if view.personal {
        ObservedAccountMode::SignedIn
    } else if view.temporary {
        ObservedAccountMode::Guest
    } else {
        ObservedAccountMode::Idle
    };
    let invite_ids: Vec<String> = view.invitations.iter().map(|(id, _)| id.clone()).collect();
    let invitations_count = invite_ids.len();
    let attention_reason = node.and_then(|n| n.attention_reason.clone());
    let needs_reauth = node.is_some_and(crate::commands::daemon_needs_reauth);
    if mode == ObservedAccountMode::Idle {
        return ObservedTrayState {
            mode,
            server_url: None,
            tenant_id: None,
            agent_id: None,
            invitations_count,
            invite_ids,
            attention_reason,
            needs_reauth,
        };
    }
    let primary = node.and_then(|n| n.orgs.iter().find(|o| o.primary));
    let server_url = primary
        .map(|o| o.server_url.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let s = server.trim().trim_end_matches('/');
            (!s.is_empty()).then(|| s.to_string())
        });
    let tenant_id = primary
        .and_then(|o| o.tenant_id.clone())
        .or_else(|| node.and_then(|n| n.tenant_id.clone()))
        .filter(|s| !s.is_empty());
    let agent_id = primary
        .and_then(|o| o.agent_id.clone())
        .or_else(|| node.map(|n| n.node_id.clone()))
        .filter(|s| !s.is_empty());
    ObservedTrayState {
        mode,
        server_url,
        tenant_id,
        agent_id,
        invitations_count,
        invite_ids,
        attention_reason,
        needs_reauth,
    }
}

/// Returns `true` when the transition changes the active account mode
/// (e.g. Idle <-> Guest, SignedIn <-> Idle/Guest/ReauthRequired), changes
/// re-authentication attention status, or changes the personal identity
/// (server/tenant/agent). Adding/removing a secondary invitation while the SAME
/// personal account remains signed in returns `false` so we emit a fresh
/// snapshot without tearing down the user's auth windows.
fn observed_state_changed_identity(prev: &ObservedTrayState, next: &ObservedTrayState) -> bool {
    if prev.mode != next.mode || prev.needs_reauth != next.needs_reauth {
        return true;
    }
    if matches!(
        next.mode,
        ObservedAccountMode::SignedIn | ObservedAccountMode::ReauthRequired
    ) {
        return prev.server_url != next.server_url
            || prev.tenant_id != next.tenant_id
            || prev.agent_id != next.agent_id;
    }
    false
}

struct AccountsSubmenuCache<R: Runtime> {
    initialized: bool,
    profile_ids: Vec<String>,
    empty_item: Option<MenuItem<R>>,
    profile_items: Vec<(MenuItem<R>, String, bool)>,
    add_item: Option<MenuItem<R>>,
    manage_item: Option<MenuItem<R>>,
}

impl<R: Runtime> Default for AccountsSubmenuCache<R> {
    fn default() -> Self {
        Self {
            initialized: false,
            profile_ids: Vec::new(),
            empty_item: None,
            profile_items: Vec::new(),
            add_item: None,
            manage_item: None,
        }
    }
}

struct InvitesSubmenuCache<R: Runtime> {
    initialized: bool,
    invite_ids: Vec<String>,
    invite_items: Vec<(MenuItem<R>, String)>,
    features_item: Option<MenuItem<R>>,
}

impl<R: Runtime> Default for InvitesSubmenuCache<R> {
    fn default() -> Self {
        Self {
            initialized: false,
            invite_ids: Vec::new(),
            invite_items: Vec::new(),
            features_item: None,
        }
    }
}

struct DevicesSubmenuCache<R: Runtime> {
    initialized: bool,
    none_item: Option<MenuItem<R>>,
    items: Vec<(MenuItem<R>, String)>,
}

impl<R: Runtime> Default for DevicesSubmenuCache<R> {
    fn default() -> Self {
        Self {
            initialized: false,
            none_item: None,
            items: Vec::new(),
        }
    }
}

fn spawn_account_watch<R: Runtime>(app: AppHandle<R>, items: AccountMenuItems<R>) {
    let AccountMenuItems {
        status,
        login,
        accounts,
        sign_out,
        join,
        invites,
        devices,
        open_globe,
        admin,
    } = items;
    tauri::async_runtime::spawn(async move {
        let mut shown: Option<AccountView> = None;
        let mut shown_lang: Option<Lang> = None;
        let mut last_observed: Option<ObservedTrayState> = None;
        let mut last_epoch = crate::commands::current_auth_epoch();
        let mut accounts_cache = AccountsSubmenuCache::<R>::default();
        let mut invites_cache = InvitesSubmenuCache::<R>::default();
        let mut devices_cache = DevicesSubmenuCache::<R>::default();
        loop {
            let epoch = crate::commands::current_auth_epoch();
            if epoch != last_epoch {
                // Identity epoch advanced: wipe cached tray state immediately
                // so the menu rebuilds cleanly without carrying over A's items.
                shown = None;
                last_observed = None;
                last_epoch = epoch;
            }
            let lang = tray_i18n::current_lang();
            // P0-1 & P0-2: connect to the pooled LocalAPI FIRST and read status,
            // peers, invitations, and saved profiles over ONE connection. Never
            // spawn service-management subprocesses while the daemon is live!
            let live_bundle = crate::localapi_pool::with_client(|c| {
                Box::pin(async move {
                    let node = c.status().await?;
                    let peers = if crate::commands::is_personal_access_allowed(&node)
                        && !crate::commands::daemon_needs_reauth(&node)
                    {
                        crate::localapi_pool::opt_non_transport(c.peers().await)?
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let daemon_invites_raw =
                        crate::localapi_pool::opt_non_transport(c.invitations_list().await)?;
                    let daemon_invites = daemon_invites_raw
                        .clone()
                        .map(crate::commands::invitations_from_localapi);
                    let daemon_profiles = crate::localapi_pool::opt_non_transport(
                        crate::commands::load_profiles_state_from_client(c).await,
                    )?
                    .map(|(_, _, items)| items);
                    Ok((node, peers, daemon_invites_raw, daemon_invites, daemon_profiles))
                })
            })
            .await
            .ok();

            let (node, peers, daemon_invites_raw, daemon_invites, saved_profiles) =
                match live_bundle {
                    Some((node, peers, daemon_invites_raw, daemon_invites, daemon_profiles)) => {
                        crate::commands::record_live_service_state(&node);
                        let saved = match daemon_profiles {
                            Some(items) => items,
                            None => crate::commands::cmd_profiles_list()
                                .await
                                .unwrap_or_default(),
                        };
                        (Some(node), peers, daemon_invites_raw, daemon_invites, saved)
                    }
                    None => {
                        crate::commands::invalidate_live_service_on_disconnect();
                        let saved = crate::commands::cmd_profiles_list()
                            .await
                            .unwrap_or_default();
                        (None, Vec::new(), None, None, saved)
                    }
                };

            // Derive enrollment / server / invites from live daemon metadata
            // whenever complete (zero disk reads, zero subprocesses!). Fall back
            // to disk config only when offline or when a legacy daemon omits
            // server_url / invitations_list.
            let (enrolled, active_invites, server) = match node.as_ref() {
                Some(n) if crate::commands::is_daemon_standby(n) => (
                    false,
                    None,
                    meshharbor_node_core::device_login::DEFAULT_SERVER.to_string(),
                ),
                Some(n) => {
                    let daemon_enrolled = !n.node_id.is_empty()
                        && n.tenant_id.as_deref().is_some_and(|t| !t.is_empty());
                    let daemon_server = n
                        .orgs
                        .iter()
                        .find(|o| o.primary)
                        .map(|o| o.server_url.trim().trim_end_matches('/').to_string())
                        .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
                    if daemon_enrolled && daemon_invites.is_some() && daemon_server.is_some() {
                        (
                            true,
                            None,
                            daemon_server.unwrap_or_else(|| {
                                meshharbor_node_core::device_login::DEFAULT_SERVER.to_string()
                            }),
                        )
                    } else {
                        let live_is_scm = crate::commands::service_kind_from_node_status(n)
                            .map(|k| k == "scmService");
                        tokio::task::spawn_blocking(move || match live_is_scm {
                            Some(is_scm) => crate::commands::active_account_probe_for(is_scm),
                            None => crate::commands::active_account_probe(),
                        })
                        .await
                        .unwrap_or_else(|_| {
                            (
                                false,
                                None,
                                meshharbor_node_core::device_login::DEFAULT_SERVER.to_string(),
                            )
                        })
                    }
                }
                None => tokio::task::spawn_blocking(crate::commands::active_account_probe)
                    .await
                    .unwrap_or_else(|_| {
                        (
                            false,
                            None,
                            meshharbor_node_core::device_login::DEFAULT_SERVER.to_string(),
                        )
                    }),
            };
            let active_profile = saved_profiles.iter().find(|p| p.active);
            let active_profile_email = active_profile.and_then(|p| p.email.clone());
            let reauth_org = active_profile.and_then(|p| {
                p.org_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| (!p.server_host.trim().is_empty()).then(|| p.server_host.clone()))
            });

            let effective_invites = daemon_invites.or(active_invites);
            let server = resolve_tray_server(enrolled, server, node.as_ref());
            let active_device_id = node
                .as_ref()
                .and_then(crate::commands::active_personal_device_id);
            let initial_email = active_profile_email.clone().or_else(|| {
                crate::user_account::cached_email_for(Some(&server), active_device_id.as_deref())
            });
            let mut view = account_view_at_with_profiles(
                enrolled,
                node.as_ref(),
                &peers,
                effective_invites,
                now_ms(),
                lang,
                initial_email.as_deref(),
                reauth_org.as_deref(),
                &saved_profiles,
            );
            let sign_out_in_progress = crate::commands::is_sign_out_in_progress();
            let busy_now = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()).busy
                || crate::commands::active_auth_operation().is_some();
            // Require confirmed `personal` enrollment AND matching active
            // personal `device_id` before loading or displaying a cached email
            // — NEVER load cached email in idle, guest, or reauthRequired!
            let has_vault_identity = if view.personal
                && !sign_out_in_progress
                && !node
                    .as_ref()
                    .is_some_and(crate::commands::is_retired_daemon_still_alive)
            {
                crate::user_account::load_cached_identity(
                    server.clone(),
                    active_device_id.clone(),
                )
                .await;
                if !busy_now {
                    let daemon_needs_reauth = node
                        .as_ref()
                        .is_some_and(crate::commands::daemon_needs_reauth);
                    let (label, enabled) = crate::user_account::label_in(
                        &server,
                        active_device_id.as_deref(),
                        node.as_ref().is_some_and(|n| n.connected) && !daemon_needs_reauth,
                        lang,
                    );
                    view.login_text = label;
                    view.login_enabled = enabled;
                    if let Some(n) = node.as_ref() {
                        let resolved_email = active_profile_email.clone().or_else(|| {
                            crate::user_account::cached_email_for(
                                Some(&server),
                                active_device_id.as_deref(),
                            )
                        });
                        if LOGIN_UI
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .error
                            .as_ref()
                            .is_none_or(|(_, _, at)| at.elapsed() >= std::time::Duration::from_secs(60))
                        {
                            let ip = n
                                .overlay_ip
                                .as_deref()
                                .unwrap_or_else(|| tray_i18n::no_address_yet(lang));
                            view.status = tray_i18n::signed_in_status(
                                lang,
                                resolved_email.as_deref(),
                                &n.name,
                                ip,
                                n.connected,
                            );
                        }
                    }
                }
                crate::user_account::has_identity_for(&server, active_device_id.as_deref())
            } else {
                if node
                    .as_ref()
                    .is_some_and(crate::commands::is_retired_daemon_still_alive)
                {
                    view.personal = false;
                    view.reauth_required = false;
                    view.devices.clear();
                }
                false
            };
            apply_account_menu_gates(
                &mut view,
                busy_now,
                sign_out_in_progress,
                has_vault_identity,
            );

            // Recheck identity epoch IMMEDIATELY before publishing tray state
            // or menu mutations so a late poll from account A is discarded!
            let epoch_now = crate::commands::current_auth_epoch();
            if epoch_now != epoch {
                shown = None;
                last_observed = None;
                last_epoch = epoch_now;
                continue;
            }

            let next_state = tray_account_state_for(&view);
            let prev_state = TRAY_ACCOUNT_STATE.swap(next_state, Ordering::AcqRel);
            if prev_state != next_state {
                RECORD_WATCH_WAKE.notify_one();
                KEEP_BUSY_WATCH_WAKE.notify_one();
                GPU_WATCH_WAKE.notify_one();
                GPU_ALERT_WATCH_WAKE.notify_one();
                VPN_WATCH_WAKE.notify_one();
            }

            // Detect external identity or mode changes (CLI login/logout/join/leave,
            // token revocation, or replacement daemon confirmation) and broadcast
            // `meshharbor:auth-changed` to the main window.
            let reload_cleared =
                crate::commands::reconcile_reload_pending_with_daemon_and_invites(
                    node.as_ref(),
                    daemon_invites_raw.as_ref(),
                );
            let observed = observed_tray_state(node.as_ref(), &server, &view);
            if let Some(prev) = last_observed.as_ref() {
                if crate::commands::active_auth_operation().is_none() {
                    if prev != &observed {
                        if observed_state_changed_identity(prev, &observed) {
                            crate::commands::notify_external_auth_change(&app).await;
                            last_epoch = crate::commands::current_auth_epoch();
                        } else {
                            crate::commands::notify_external_invitation_change(&app).await;
                        }
                    } else if reload_cleared {
                        crate::commands::notify_external_invitation_change(&app).await;
                    }
                }
            } else if reload_cleared && crate::commands::active_auth_operation().is_none() {
                crate::commands::notify_external_invitation_change(&app).await;
            }
            last_observed = Some(observed);

            let lang_changed = shown_lang != Some(lang);
            if shown.as_ref() != Some(&view) || lang_changed {
                let _ = status.set_text(&view.status);
                let _ = login.set_text(&view.login_text);
                let _ = login.set_enabled(view.login_enabled);
                let _ = sign_out.set_enabled(view.sign_out_enabled);
                let _ = join.set_enabled(view.join_enabled);
                let _ = devices.set_enabled(view.personal);
                let _ = open_globe.set_enabled(view.personal);
                let _ = admin.set_enabled(view.admin_enabled);
                let _ = invites.set_enabled(!view.invitations.is_empty());

                let profiles_changed = shown.as_ref().map(|s| &s.profiles) != Some(&view.profiles)
                    || shown
                        .as_ref()
                        .map(|s| (s.add_account_enabled, s.manage_profiles_enabled))
                        != Some((view.add_account_enabled, view.manage_profiles_enabled));
                if profiles_changed || lang_changed {
                    let next_profile_ids: Vec<String> = view
                        .profiles
                        .iter()
                        .map(|r| r.profile_id.clone())
                        .collect();
                    let same_structure = accounts_cache.initialized
                        && accounts_cache.profile_ids == next_profile_ids
                        && (next_profile_ids.is_empty() == accounts_cache.empty_item.is_some());
                    if same_structure {
                        // P1-22: mutate existing native items in place (0 WM_COMMAND ID allocations).
                        if let Some(ref empty) = accounts_cache.empty_item {
                            let _ = empty.set_text(tray_i18n::no_saved_accounts(lang));
                        }
                        for ((item, prev_label, prev_en), row) in accounts_cache
                            .profile_items
                            .iter_mut()
                            .zip(view.profiles.iter())
                        {
                            if *prev_label != row.label {
                                let _ = item.set_text(&row.label);
                                *prev_label = row.label.clone();
                            }
                            if *prev_en != row.enabled {
                                let _ = item.set_enabled(row.enabled);
                                *prev_en = row.enabled;
                            }
                        }
                        if let Some(ref add_item) = accounts_cache.add_item {
                            if lang_changed {
                                let _ = add_item.set_text(tray_i18n::add_account_ellipsis(lang));
                            }
                            let _ = add_item.set_enabled(view.add_account_enabled);
                        }
                        if let Some(ref manage_item) = accounts_cache.manage_item {
                            if lang_changed {
                                let _ =
                                    manage_item.set_text(tray_i18n::manage_profiles_ellipsis(lang));
                            }
                            let _ = manage_item.set_enabled(view.manage_profiles_enabled);
                        }
                    } else {
                        if let Ok(existing) = accounts.items() {
                            for item in existing {
                                let _ = accounts.remove(&item);
                            }
                        }
                        accounts_cache.empty_item = None;
                        accounts_cache.profile_items.clear();
                        accounts_cache.add_item = None;
                        accounts_cache.manage_item = None;
                        if view.profiles.is_empty() {
                            if let Ok(empty_row) = MenuItem::with_id(
                                &app,
                                "prof:none",
                                tray_i18n::no_saved_accounts(lang),
                                false,
                                None::<&str>,
                            ) && accounts.append(&empty_row).is_ok()
                            {
                                accounts_cache.empty_item = Some(empty_row);
                            }
                        } else {
                            for row in &view.profiles {
                                if let Ok(item) = MenuItem::with_id(
                                    &app,
                                    format!("{PROFILE_ITEM_PREFIX}{}", row.profile_id),
                                    &row.label,
                                    row.enabled,
                                    None::<&str>,
                                ) && accounts.append(&item).is_ok()
                                {
                                    accounts_cache.profile_items.push((
                                        item,
                                        row.label.clone(),
                                        row.enabled,
                                    ));
                                }
                            }
                        }
                        if let Ok(sub_sep) = PredefinedMenuItem::separator(&app) {
                            let _ = accounts.append(&sub_sep);
                        }
                        if let Ok(add_item) = MenuItem::with_id(
                            &app,
                            ADD_ACCOUNT_ITEM_ID,
                            tray_i18n::add_account_ellipsis(lang),
                            view.add_account_enabled,
                            None::<&str>,
                        ) && accounts.append(&add_item).is_ok()
                        {
                            accounts_cache.add_item = Some(add_item);
                        }
                        if let Ok(manage_item) = MenuItem::with_id(
                            &app,
                            MANAGE_PROFILES_ITEM_ID,
                            tray_i18n::manage_profiles_ellipsis(lang),
                            view.manage_profiles_enabled,
                            None::<&str>,
                        ) && accounts.append(&manage_item).is_ok()
                        {
                            accounts_cache.manage_item = Some(manage_item);
                        }
                        accounts_cache.profile_ids = next_profile_ids;
                        accounts_cache.initialized = true;
                    }
                }

                if shown.as_ref().map(|s| &s.invitations) != Some(&view.invitations) || lang_changed
                {
                    let next_invite_ids: Vec<String> =
                        view.invitations.iter().map(|(id, _)| id.clone()).collect();
                    let same_structure = invites_cache.initialized
                        && invites_cache.invite_ids == next_invite_ids
                        && (next_invite_ids.is_empty() == invites_cache.features_item.is_none());
                    if same_structure {
                        // P1-22: update invitation countdown labels in place (0 allocations).
                        for ((item, prev_label), (_, label)) in invites_cache
                            .invite_items
                            .iter_mut()
                            .zip(view.invitations.iter())
                        {
                            if *prev_label != *label {
                                let _ = item.set_text(label);
                                *prev_label = label.clone();
                            }
                        }
                        if lang_changed
                            && let Some(ref feat) = invites_cache.features_item
                        {
                            let _ = feat.set_text(tray_i18n::choose_exposed_features(lang));
                        }
                    } else {
                        if let Ok(items) = invites.items() {
                            for item in items {
                                let _ = invites.remove(&item);
                            }
                        }
                        invites_cache.invite_items.clear();
                        invites_cache.features_item = None;
                        for (id, label) in &view.invitations {
                            if let Ok(item) = MenuItem::with_id(
                                &app,
                                format!("{INVITE_ITEM_PREFIX}{id}"),
                                label,
                                true,
                                None::<&str>,
                            ) && invites.append(&item).is_ok()
                            {
                                invites_cache.invite_items.push((item, label.clone()));
                            }
                        }
                        if !view.invitations.is_empty()
                            && let Ok(item) = MenuItem::with_id(
                                &app,
                                "invite-features",
                                tray_i18n::choose_exposed_features(lang),
                                true,
                                None::<&str>,
                            )
                            && invites.append(&item).is_ok()
                        {
                            invites_cache.features_item = Some(item);
                        }
                        invites_cache.invite_ids = next_invite_ids;
                        invites_cache.initialized = true;
                    }
                }
                if shown.as_ref().map(|s| &s.devices) != Some(&view.devices) || lang_changed {
                    // P1-22: mutate device labels strictly in place and only append/remove
                    // count deltas so 100-device fleets never exhaust Win32 16-bit WM_COMMAND IDs.
                    if view.devices.is_empty() {
                        if devices_cache.initialized
                            && devices_cache.items.is_empty()
                            && let Some(ref none) = devices_cache.none_item
                        {
                            if lang_changed {
                                let _ = none.set_text(tray_i18n::no_devices_yet(lang));
                            }
                        } else {
                            if let Ok(items) = devices.items() {
                                for item in items {
                                    let _ = devices.remove(&item);
                                }
                            }
                            devices_cache.items.clear();
                            devices_cache.none_item = None;
                            if let Ok(none) = MenuItem::with_id(
                                &app,
                                "dev:none",
                                tray_i18n::no_devices_yet(lang),
                                false,
                                None::<&str>,
                            ) && devices.append(&none).is_ok()
                            {
                                devices_cache.none_item = Some(none);
                            }
                            devices_cache.initialized = true;
                        }
                    } else {
                        if !devices_cache.initialized {
                            if let Ok(items) = devices.items() {
                                for item in items {
                                    let _ = devices.remove(&item);
                                }
                            }
                            devices_cache.initialized = true;
                        }
                        if let Some(none) = devices_cache.none_item.take() {
                            let _ = devices.remove(&none);
                        }
                        let common = devices_cache.items.len().min(view.devices.len());
                        for i in 0..common {
                            if devices_cache.items[i].1 != view.devices[i] {
                                let _ = devices_cache.items[i].0.set_text(&view.devices[i]);
                                devices_cache.items[i].1 = view.devices[i].clone();
                            }
                        }
                        while devices_cache.items.len() > view.devices.len() {
                            if let Some((extra, _)) = devices_cache.items.pop() {
                                let _ = devices.remove(&extra);
                            }
                        }
                        while devices_cache.items.len() < view.devices.len() {
                            let i = devices_cache.items.len();
                            let label = &view.devices[i];
                            match MenuItem::with_id(
                                &app,
                                format!("{DEVICE_ITEM_PREFIX}{i}"),
                                label,
                                true,
                                None::<&str>,
                            ) {
                                Ok(item) if devices.append(&item).is_ok() => {
                                    devices_cache.items.push((item, label.clone()));
                                }
                                _ => break,
                            }
                        }
                    }
                }
                shown = Some(view);
                shown_lang = Some(lang);
            }
            let (login_busy, error_ttl_rem) = {
                let ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
                let rem = ui.error.as_ref().and_then(|(_, _, at)| {
                    let ttl = std::time::Duration::from_secs(60);
                    let elapsed = at.elapsed();
                    (elapsed < ttl)
                        .then(|| ttl.saturating_sub(elapsed).max(std::time::Duration::from_secs(1)))
                });
                (ui.busy, rem)
            };
            let busy = login_busy || crate::commands::active_auth_operation().is_some();
            let reload_pending = crate::commands::is_reload_pending();
            let active = busy || reload_pending;
            let active_interval = if busy {
                std::time::Duration::from_secs(1)
            } else {
                std::time::Duration::from_secs(4)
            };
            let delay = crate::event_stream::next_poll_delay(
                crate::event_stream::state(),
                crate::is_main_window_hidden(),
                active,
                active_interval,
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL,
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL,
                crate::event_stream::CONNECTED_VISIBLE_SAFETY,
                error_ttl_rem,
            );
            crate::event_stream::wait_for_next_tick(delay, &ACCOUNT_WATCH_WAKE).await;
        }
    });
}

#[cfg(test)]
mod account_tests {
    use super::*;

    static LOGIN_UI_TEST_MUTEX: Mutex<()> = Mutex::new(());

    struct LoginUiTestGuard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl LoginUiTestGuard {
        fn acquire() -> Self {
            let guard = LOGIN_UI_TEST_MUTEX
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()) = LoginUi::default();
            Self(guard)
        }
    }

    impl Drop for LoginUiTestGuard {
        fn drop(&mut self) {
            *LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()) = LoginUi::default();
        }
    }

    #[test]
    fn root_or_system_daemon_with_unreadable_config_still_shows_signed_in() {
        let _guard = LoginUiTestGuard::acquire();
        let mut st: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "root-workstation",
            "version": "0.4.162",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "system_privileged": true,
            "tenant_id": "65f000000000000000000001",
            "overlay_ip": "100.64.0.42",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://custom.meshharbor.example/",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000099",
                "primary": true,
                "enabled": true,
                "connected": true,
                "updates_ignored": 0,
                "overlay_mode": "tun"
            }]
        }))
        .unwrap();
        let v = account_view_at(false, Some(&st), &[], None, 0);
        assert_eq!(v.status, "root-workstation · 100.64.0.42");
        assert!(!v.temporary);
        assert_eq!(v.login_text, "Signed in");
        assert_eq!(
            resolve_tray_server(
                false,
                "https://www.itachi.fans/meshharbor".into(),
                Some(&st)
            ),
            "https://custom.meshharbor.example"
        );

        st.personal_enrolled = Some(false);
        let daemon_temp_invites = crate::commands::Invitations {
            own_account: false,
            grants: vec![grant("cc", "Alex", 50 * 3_600_000)],
        };
        let v_temp = account_view_at(false, Some(&st), &[], Some(daemon_temp_invites), 0);
        assert!(v_temp.temporary);
        assert_eq!(v_temp.status, "Guest Access · 1");
        assert_eq!(v_temp.login_text, "Sign in…");
        assert!(v_temp.login_enabled);
        assert_eq!(
            v_temp.invitations,
            vec![(
                "cc".to_string(),
                "Leave · Alex (Acme) · 2 d 2 h left".to_string()
            )],
            "root/SYSTEM daemon invitations from LocalAPI must appear even when config file is 0600"
        );
    }

    #[test]
    fn tray_devices_hide_peers_from_temporary_orgs_and_gpu_detects_invited_only() {
        let _guard = LoginUiTestGuard::acquire();
        let st: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000099",
            "name": "my-laptop",
            "version": "0.5.4",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "overlay_ip": "100.64.0.42",
            "connected": true,
            "orgs": [
                {
                    "label": "primary",
                    "server_url": "https://mesh.example",
                    "tenant_id": "65f000000000000000000001",
                    "agent_id": "65f000000000000000000099",
                    "primary": true,
                    "enabled": true,
                    "connected": true,
                    "temporary": false
                },
                {
                    "label": "inviter-org",
                    "server_url": "https://mesh.example",
                    "tenant_id": "65f000000000000000000002",
                    "agent_id": "65f000000000000000000088",
                    "primary": false,
                    "enabled": true,
                    "connected": true,
                    "temporary": true
                }
            ]
        }))
        .unwrap();
        assert!(!is_node_invited_only(&st));

        let peers: Vec<meshharbor_localapi::PeerInfo> = serde_json::from_value(serde_json::json!([
            {
                "node_id": "own-peer",
                "name": "home-desktop",
                "org": "primary",
                "overlay_ip": "100.64.0.10",
                "online": true,
                "connection": "direct"
            },
            {
                "node_id": "inviter-peer",
                "name": "inviter-gpu-server",
                "org": "inviter-org",
                "overlay_ip": "100.64.9.9",
                "online": true,
                "connection": "direct"
            }
        ]))
        .unwrap();
        let own_with_inv = crate::commands::Invitations {
            own_account: true,
            grants: vec![grant("dd", "Alex", 3_600_000)],
        };
        let v = account_view_at(false, Some(&st), &peers, Some(own_with_inv), 0);
        assert!(!v.temporary);
        assert_eq!(v.devices, vec!["● home-desktop  100.64.0.10".to_string()]);
        assert_eq!(v.invitations.len(), 1);

        let mut invited_only_st = st.clone();
        invited_only_st.personal_enrolled = None;
        invited_only_st.orgs[0].temporary = true;
        assert!(is_node_invited_only(&invited_only_st));
    }

    #[test]
    fn gpu_poll_gate_fails_closed_until_personal_confirmed() {
        let _guard = LoginUiTestGuard::acquire();
        let mut personal_st: meshharbor_localapi::NodeStatus =
            serde_json::from_value(serde_json::json!({
                "node_id": "65f000000000000000000099",
                "name": "my-laptop",
                "version": "0.5.4",
                "mode": "service",
                "privileged": true,
                "personal_enrolled": true,
                "tenant_id": "65f000000000000000000001",
                "connected": true,
                "orgs": [{
                    "label": "primary",
                    "server_url": "https://mesh.example",
                    "tenant_id": "65f000000000000000000001",
                    "agent_id": "65f000000000000000000099",
                    "primary": true,
                    "enabled": true,
                    "connected": true,
                    "temporary": false
                }]
            }))
            .unwrap();

        // Missing status (Err from LocalAPI) always fails closed.
        assert!(!gpu_poll_allowed(None, TRAY_ACCOUNT_IDLE));
        assert!(!gpu_poll_allowed(None, TRAY_ACCOUNT_SIGNED_IN));
        assert!(!gpu_poll_allowed(None, TRAY_ACCOUNT_GUEST));
        assert!(!gpu_poll_allowed(None, TRAY_ACCOUNT_REAUTH_REQUIRED));

        // Confirmed personal node is allowed unless account watcher marked GUEST/REAUTH.
        assert!(gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_IDLE));
        assert!(gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_SIGNED_IN));
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_GUEST));
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_REAUTH_REQUIRED));

        // Older daemon without `personal_enrolled`: fail closed while IDLE,
        // allow once account watcher confirms SIGNED_IN, fail closed if temporary or reauth.
        personal_st.personal_enrolled = None;
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_IDLE));
        assert!(gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_SIGNED_IN));
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_GUEST));
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_REAUTH_REQUIRED));

        personal_st.orgs[0].temporary = true;
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_SIGNED_IN));

        personal_st.orgs[0].temporary = false;
        personal_st.personal_enrolled = Some(false);
        assert!(!gpu_poll_allowed(Some(&personal_st), TRAY_ACCOUNT_SIGNED_IN));

        // Recording and keep-busy background poll gates.
        assert!(!recording_poll_allowed(TRAY_ACCOUNT_IDLE, false));
        assert!(!recording_poll_allowed(TRAY_ACCOUNT_GUEST, false));
        assert!(!recording_poll_allowed(TRAY_ACCOUNT_REAUTH_REQUIRED, false));
        assert!(recording_poll_allowed(TRAY_ACCOUNT_SIGNED_IN, false));
        assert!(!recording_poll_allowed(TRAY_ACCOUNT_SIGNED_IN, true));

        assert!(!keep_busy_poll_allowed(TRAY_ACCOUNT_IDLE, false));
        assert!(keep_busy_poll_allowed(TRAY_ACCOUNT_GUEST, false));
        assert!(!keep_busy_poll_allowed(TRAY_ACCOUNT_REAUTH_REQUIRED, false));
        assert!(keep_busy_poll_allowed(TRAY_ACCOUNT_SIGNED_IN, false));
        assert!(!keep_busy_poll_allowed(TRAY_ACCOUNT_SIGNED_IN, true));

        // AccountView 4-state mapping.
        let unenrolled = account_view_at(false, None, &[], None, 0);
        assert!(!unenrolled.personal);
        assert_eq!(tray_account_state_for(&unenrolled), TRAY_ACCOUNT_IDLE);

        let invited = account_view_at(
            true,
            None,
            &[],
            Some(crate::commands::Invitations {
                own_account: false,
                grants: vec![grant("aa", "Alex", 3_600_000)],
            }),
            0,
        );
        assert!(!invited.personal);
        assert_eq!(tray_account_state_for(&invited), TRAY_ACCOUNT_GUEST);

        let personal = account_view_at(true, None, &[], None, 0);
        assert!(personal.personal);
        assert_eq!(tray_account_state_for(&personal), TRAY_ACCOUNT_SIGNED_IN);
    }

    #[test]
    fn login_waiting_exposes_clickable_cancel_label_in_tray() {
        let _guard = LoginUiTestGuard::acquire();
        {
            let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
            ui.busy = true;
            ui.login_waiting = true;
            ui.code = Some("BCDFG-HJKLM".to_string());
        }
        let v = account_view_at(false, None, &[], None, 0);
        assert_eq!(v.login_text, "Waiting (BCDFG-HJKLM) · click to cancel");
        assert!(v.login_enabled, "waiting row must be clickable to cancel");
    }

    #[test]
    fn the_status_line_follows_the_account_like_tailscale() {
        let _guard = LoginUiTestGuard::acquire();
        let v = account_view_at(false, None, &[], None, 0);
        assert_eq!(v.status, "Not signed in");
        assert_eq!((v.login_text.as_str(), v.login_enabled), ("Sign in…", true));
        assert!(v.devices.is_empty());
        let v = account_view_at(true, None, &[], None, 0);
        assert_eq!(v.status, "MeshHarbor service is not running");
        assert_eq!(
            (v.login_text.as_str(), v.login_enabled),
            ("Signed in", false)
        );
        assert!(
            v.join_enabled && !v.temporary,
            "a signed-in machine may still accept an invitation"
        );
    }

    fn grant(
        id: &str,
        who: &str,
        until: i64,
    ) -> (String, meshharbor_node_core::device_invite::GrantInfo) {
        (
            "agent".into(),
            meshharbor_node_core::device_invite::GrantInfo {
                invite_id: id.into(),
                inviter: who.into(),
                org: "Acme".into(),
                access_until_ms: until,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            },
        )
    }

    #[test]
    fn a_temporary_device_shows_its_manager_and_time_and_no_devices() {
        let _guard = LoginUiTestGuard::acquire();
        let t = crate::commands::Invitations {
            own_account: false,
            grants: vec![grant("aa", "Alex", 50 * 3_600_000)],
        };
        let v = account_view_at(true, None, &[], Some(t.clone()), 0);
        assert_eq!(v.status, "Guest Access · 1");
        assert_eq!(
            (v.login_text.as_str(), v.login_enabled),
            ("Sign in…", true),
            "signing in keeps it"
        );
        assert!(v.temporary && v.join_enabled && v.devices.is_empty());
        assert_eq!(
            v.invitations,
            vec![(
                "aa".to_string(),
                "Leave · Alex (Acme) · 2 d 2 h left".to_string()
            )]
        );
        // A marker left behind on a machine that is no longer enrolled is
        // not a temporary device.
        let v = account_view_at(false, None, &[], Some(t), 0);
        assert_eq!(v.status, "Not signed in");
        assert!(v.join_enabled && !v.temporary && v.invitations.is_empty());
    }

    #[test]
    fn several_invitations_are_listed_and_the_owners_account_stays_in_charge() {
        let _guard = LoginUiTestGuard::acquire();
        let only = crate::commands::Invitations {
            own_account: false,
            grants: vec![
                grant("aa", "Alex", 3_600_000),
                grant("bb", "Bo", 50 * 3_600_000),
            ],
        };
        let v = account_view_at(true, None, &[], Some(only), 0);
        assert_eq!(v.status, "Guest Access · 2");
        assert_eq!(v.invitations.len(), 2);
        // Signed in with its own account: the account rows are the owner's,
        // the invitations are still listed with their leave.
        let own = crate::commands::Invitations {
            own_account: true,
            grants: vec![grant("aa", "Alex", 3_600_000)],
        };
        let v = account_view_at(true, None, &[], Some(own), 0);
        assert_eq!(v.status, "MeshHarbor service is not running");
        assert_eq!(
            (v.login_text.as_str(), v.login_enabled),
            ("Signed in", false)
        );
        assert!(!v.temporary && v.join_enabled && v.invitations.len() == 1);
    }

    #[test]
    fn localized_zh_cn_tray_labels_cover_account_recording_and_keep_busy() {
        let _guard = LoginUiTestGuard::acquire();
        let v = account_view_at_in(false, None, &[], None, 0, Lang::ZhCn);
        assert_eq!(v.status, "未登录");
        assert_eq!((v.login_text.as_str(), v.login_enabled), ("登录…", true));

        let temp = crate::commands::Invitations {
            own_account: false,
            grants: vec![grant("aa", "Alex", 50 * 3_600_000)],
        };
        let vt = account_view_at_in(true, None, &[], Some(temp), 0, Lang::ZhCn);
        assert_eq!(vt.status, "访客访问 · 1");
        assert_eq!(
            vt.invitations,
            vec![(
                "aa".to_string(),
                "退出邀请 · Alex (Acme) · 剩余 2 天 2 小时".to_string()
            )]
        );

        let rec = meshharbor_localapi::RecordingState {
            available: true,
            active: true,
            duration_ms: 83_900,
            ..Default::default()
        };
        assert_eq!(
            record_labels_in(Some(&rec), Lang::ZhCn),
            (
                "停止录制 (1:23)".into(),
                true,
                "MeshHarbor — 正在录制 1:23".into()
            )
        );

        let kb = meshharbor_localapi::KeepBusyInfo {
            available: true,
            on: true,
            phase: "paused".into(),
            pattern: "heart".into(),
            ..Default::default()
        };
        assert_eq!(
            keep_busy_labels_in(Some(&kb), Lang::ZhCn),
            ("停止保持活跃（Heart · paused）".into(), true)
        );
    }

    #[test]
    fn update_menu_label_reflects_ready_available_and_idle_states() {
        assert_eq!(update_menu_label(None, Lang::En), "Check for Updates");
        assert_eq!(update_menu_label(None, Lang::ZhCn), "检查更新");

        let ready = meshharbor_localapi::UpdateStatusInfo {
            current: "0.4.216".into(),
            latest: Some("agent-v0.4.217".into()),
            stage: "ready".into(),
            update_available: true,
            staged_ready: true,
            ..Default::default()
        };
        assert_eq!(
            update_menu_label(Some(&ready), Lang::En),
            "Update Ready (0.4.217) — Install"
        );
        assert_eq!(
            update_menu_label(Some(&ready), Lang::ZhCn),
            "有新版本（0.4.217）· 点击升级"
        );

        let avail = meshharbor_localapi::UpdateStatusInfo {
            current: "0.4.216".into(),
            latest: Some("agent-v0.4.217".into()),
            stage: "available".into(),
            update_available: true,
            staged_ready: false,
            ..Default::default()
        };
        assert_eq!(
            update_menu_label(Some(&avail), Lang::En),
            "Update Available (0.4.217)"
        );
        assert_eq!(
            update_menu_label(Some(&avail), Lang::ZhCn),
            "发现新版本（0.4.217）"
        );

        // P1-33: generation-style versions display as v7 / v7.1 / v7.1.2.
        let gen_ready = meshharbor_localapi::UpdateStatusInfo {
            current: "7.0.0".into(),
            latest: Some("agent-v8.0.0".into()),
            stage: "ready".into(),
            update_available: true,
            staged_ready: true,
            ..Default::default()
        };
        assert_eq!(
            update_menu_label(Some(&gen_ready), Lang::En),
            "Update Ready (v8) — Install"
        );
        assert_eq!(
            update_menu_label(Some(&gen_ready), Lang::ZhCn),
            "有新版本（v8）· 点击升级"
        );
        let gen_minor = meshharbor_localapi::UpdateStatusInfo {
            current: "7.0.0".into(),
            latest: Some("7.1.0".into()),
            stage: "available".into(),
            update_available: true,
            staged_ready: false,
            ..Default::default()
        };
        assert_eq!(
            update_menu_label(Some(&gen_minor), Lang::En),
            "Update Available (v7.1)"
        );
    }

    #[test]
    fn temporary_with_empty_grants_shows_invited_only_bilingual() {
        let _guard = LoginUiTestGuard::acquire();
        let temp_empty = crate::commands::Invitations {
            own_account: false,
            grants: Vec::new(),
        };
        let en = account_view_at_in(true, None, &[], Some(temp_empty.clone()), 0, Lang::En);
        assert!(en.temporary);
        assert!(!en.personal);
        assert_eq!(en.status, "Guest Access");

        let zh = account_view_at_in(true, None, &[], Some(temp_empty), 0, Lang::ZhCn);
        assert!(zh.temporary);
        assert!(!zh.personal);
        assert_eq!(zh.status, "访客访问");
    }

    #[test]
    fn standby_and_signed_out_gate_personal_tray_items_cleanly() {
        let _guard = LoginUiTestGuard::acquire();
        let standby: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "standby-host",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "connected": false,
            "orgs": []
        }))
        .unwrap();

        // GPU polling must fail closed on standby.
        assert!(!gpu_poll_allowed(Some(&standby), TRAY_ACCOUNT_SIGNED_IN));
        assert!(!gpu_poll_allowed(Some(&standby), TRAY_ACCOUNT_IDLE));

        // Standby daemon overrides stale file_enrolled=true and shows signed out.
        let mut signed_out = account_view_at(true, Some(&standby), &[], None, 0);
        apply_account_menu_gates(&mut signed_out, false, false, false);
        assert!(!signed_out.personal);
        assert!(!signed_out.temporary);
        assert_eq!(signed_out.status, "Not signed in");
        assert!(!signed_out.switch_account_enabled);
        assert!(!signed_out.sign_out_enabled);
        assert!(!signed_out.admin_enabled);
        assert!(signed_out.devices.is_empty());

        // Personal signed in WITH vault identity enables switch, sign-out, and admin.
        let mut personal = account_view_at(true, None, &[], None, 0);
        apply_account_menu_gates(&mut personal, false, false, true);
        assert!(personal.personal);
        assert!(personal.switch_account_enabled);
        assert!(personal.sign_out_enabled);
        assert!(personal.admin_enabled);

        // Personal signed in WITHOUT vault identity gates admin closed while
        // still allowing switch account and sign out.
        let mut no_vault = account_view_at(true, None, &[], None, 0);
        apply_account_menu_gates(&mut no_vault, false, false, false);
        assert!(no_vault.personal);
        assert!(no_vault.switch_account_enabled);
        assert!(no_vault.sign_out_enabled);
        assert!(!no_vault.admin_enabled);

        // Sign-out in progress hides personal surfaces and disables all three.
        let mut signing_out = account_view_at(true, None, &[], None, 0);
        apply_account_menu_gates(&mut signing_out, true, true, true);
        assert!(!signing_out.personal);
        assert!(!signing_out.switch_account_enabled);
        assert!(!signing_out.sign_out_enabled);
        assert!(!signing_out.admin_enabled);
        assert!(signing_out.devices.is_empty());
    }

    #[test]
    fn watcher_state_tuple_distinguishes_standby_vs_invited_only_and_personal() {
        let _guard = LoginUiTestGuard::acquire();
        let standby_node: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "connected": false,
            "orgs": []
        }))
        .unwrap();
        let invited_node: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000055",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": false,
            "tenant_id": "65f000000000000000000009",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000009",
                "agent_id": "65f000000000000000000055",
                "primary": true,
                "temporary": true,
                "enabled": true,
                "connected": true
            }]
        }))
        .unwrap();
        let personal_node: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000011",
            "name": "box",
            "version": "0.5.7",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "connected": true,
            "orgs": [{
                "label": "primary",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000011",
                "primary": true,
                "temporary": false,
                "enabled": true,
                "connected": true
            }]
        }))
        .unwrap();

        let standby_view = account_view_at(false, Some(&standby_node), &[], None, 0);
        let invited_view = account_view_at(
            true,
            Some(&invited_node),
            &[],
            Some(crate::commands::Invitations {
                own_account: false,
                grants: vec![grant("inv1", "Alex", 3_600_000)],
            }),
            0,
        );
        let personal_view_0 = account_view_at(true, Some(&personal_node), &[], None, 0);
        let personal_view_1 = account_view_at(
            true,
            Some(&personal_node),
            &[],
            Some(crate::commands::Invitations {
                own_account: true,
                grants: vec![grant("inv2", "Bob", 3_600_000)],
            }),
            0,
        );

        let s_standby =
            observed_tray_state(Some(&standby_node), "https://mesh.example", &standby_view);
        let s_invited =
            observed_tray_state(Some(&invited_node), "https://mesh.example", &invited_view);
        let s_personal_0 =
            observed_tray_state(Some(&personal_node), "https://mesh.example", &personal_view_0);
        let s_personal_1 =
            observed_tray_state(Some(&personal_node), "https://mesh.example", &personal_view_1);

        // Standby and Guest MUST differ and MUST trigger an identity/mode change!
        assert_ne!(s_standby, s_invited);
        assert_eq!(s_standby.mode, ObservedAccountMode::Idle);
        assert_eq!(s_invited.mode, ObservedAccountMode::Guest);
        assert_eq!(s_invited.invitations_count, 1);
        assert!(observed_state_changed_identity(&s_standby, &s_invited));
        assert!(observed_state_changed_identity(&s_invited, &s_standby));

        // Adding a secondary invitation to the same personal account changes
        // the observed state (triggering snapshot emit) WITHOUT claiming the
        // personal identity changed (so auth webviews stay intact).
        assert_ne!(s_personal_0, s_personal_1);
        assert!(!observed_state_changed_identity(&s_personal_0, &s_personal_1));

        // Transitioning into daemon-reported auth_rejected enters ReauthRequired,
        // clears devices, enables Sign Out + Sign in again, and triggers an
        // identity/auth change notification.
        let mut rejected_node = personal_node.clone();
        rejected_node.connected = false;
        rejected_node.attention_reason = Some("auth_rejected".into());
        let mut rejected_view = account_view_at_with_profiles(
            true,
            Some(&rejected_node),
            &[],
            None,
            0,
            Lang::En,
            Some("alice@example.com"),
            Some("Acme Org"),
            &[],
        );
        apply_account_menu_gates(&mut rejected_view, false, false, false);
        assert!(rejected_view.reauth_required);
        assert!(!rejected_view.personal);
        assert!(rejected_view.devices.is_empty());
        assert!(rejected_view.sign_out_enabled);
        assert_eq!(rejected_view.status, "Sign in again — Acme Org");
        assert_eq!(rejected_view.login_text, "Sign in again…");
        assert!(rejected_view.login_enabled);
        assert_eq!(
            tray_account_state_for(&rejected_view),
            TRAY_ACCOUNT_REAUTH_REQUIRED
        );

        let s_rejected = observed_tray_state(
            Some(&rejected_node),
            "https://mesh.example",
            &rejected_view,
        );
        assert_eq!(s_rejected.mode, ObservedAccountMode::ReauthRequired);
        assert!(s_rejected.needs_reauth);
        assert_eq!(
            s_rejected.attention_reason.as_deref(),
            Some("auth_rejected")
        );
        assert_ne!(s_personal_0, s_rejected);
        assert!(observed_state_changed_identity(&s_personal_0, &s_rejected));
    }

    #[test]
    fn signed_in_status_and_accounts_submenu_rows_follow_tailscale_layout() {
        let _guard = LoginUiTestGuard::acquire();
        let personal_node: meshharbor_localapi::NodeStatus = serde_json::from_value(serde_json::json!({
            "node_id": "65f000000000000000000011",
            "name": "studio-mac",
            "version": "0.5.9",
            "mode": "service",
            "privileged": true,
            "personal_enrolled": true,
            "tenant_id": "65f000000000000000000001",
            "overlay_ip": "100.64.0.15",
            "connected": true,
            "orgs": [{
                "label": "Acme",
                "server_url": "https://mesh.example",
                "tenant_id": "65f000000000000000000001",
                "agent_id": "65f000000000000000000011",
                "primary": true,
                "temporary": false,
                "enabled": true,
                "connected": true
            }]
        }))
        .unwrap();
        let profiles = vec![
            crate::commands::SavedProfileSummary {
                profile_id: "p1".into(),
                label: "alice@example.com".into(),
                email: Some("alice@example.com".into()),
                tenant_id: "t1".into(),
                org_name: Some("Acme".into()),
                server_url: "https://mesh.example".into(),
                server_host: "mesh.example".into(),
                node_id: Some("n1".into()),
                device_name: Some("studio-mac".into()),
                overlay_ip: Some("100.64.0.15".into()),
                credential_state: "active".into(),
                last_used_at_ms: 200,
                has_saved_credentials: true,
                active: true,
            },
            crate::commands::SavedProfileSummary {
                profile_id: "p2".into(),
                label: "alice@example.com".into(),
                email: Some("alice@example.com".into()),
                tenant_id: "t2".into(),
                org_name: Some("Beta".into()),
                server_url: "https://beta.example".into(),
                server_host: "beta.example".into(),
                node_id: Some("n2".into()),
                device_name: Some("studio-mac".into()),
                overlay_ip: None,
                credential_state: "signedOut".into(),
                last_used_at_ms: 100,
                has_saved_credentials: false,
                active: false,
            },
        ];
        let view = account_view_at_with_profiles(
            true,
            Some(&personal_node),
            &[],
            None,
            0,
            Lang::En,
            Some("alice@example.com"),
            Some("Acme"),
            &profiles,
        );
        assert_eq!(view.status, "alice@example.com · studio-mac (100.64.0.15)");
        assert_eq!(view.profiles.len(), 2);
        assert!(view.profiles[0].label.starts_with("✓ alice@example.com (mesh.example)"));
        assert!(!view.profiles[0].enabled);
        assert!(view.profiles[1].label.contains("beta.example"));
        assert!(view.profiles[1].label.contains("Signed out"));
        assert!(view.profiles[1].enabled);
    }

    #[test]
    fn accounts_submenu_disambiguates_same_email_and_host_across_tenants_and_paths() {
        let mk = |id: &str, org: Option<&str>, tenant: &str, url: &str, host: &str| {
            crate::commands::SavedProfileSummary {
                profile_id: id.into(),
                label: "alice@example.com".into(),
                email: Some("alice@example.com".into()),
                tenant_id: tenant.into(),
                org_name: org.map(str::to_string),
                server_url: url.into(),
                server_host: host.into(),
                node_id: Some(format!("node-{id}")),
                device_name: Some("mac-pro".into()),
                overlay_ip: None,
                credential_state: "active".into(),
                last_used_at_ms: 100,
                has_saved_credentials: true,
                active: id == "p1",
            }
        };

        // Case 1: Same email AND same host, different tenants.
        let same_host = vec![
            mk("p1", Some("Acme"), "65f000000000000000000001", "https://mesh.example", "mesh.example"),
            mk("p2", Some("Beta"), "65f000000000000000000002", "https://mesh.example", "mesh.example"),
        ];
        let rows_same_host = profile_rows_for(&same_host, Lang::En, false);
        assert_ne!(rows_same_host[0].label, rows_same_host[1].label);
        assert!(rows_same_host[0].label.contains("mesh.example") && rows_same_host[0].label.contains("Acme"));
        assert!(rows_same_host[1].label.contains("mesh.example") && rows_same_host[1].label.contains("Beta"));

        // Case 2: Same email AND same host, different deployment paths & no org_name.
        let diff_paths = vec![
            mk("p1", None, "65f000000000000000000001", "https://portal.example/acme", "portal.example"),
            mk("p2", None, "65f000000000000000000002", "https://portal.example/beta", "portal.example"),
        ];
        let rows_diff_paths = profile_rows_for(&diff_paths, Lang::En, false);
        assert_ne!(rows_diff_paths[0].label, rows_diff_paths[1].label);
        assert!(rows_diff_paths[0].label.contains("portal.example/acme"));
        assert!(rows_diff_paths[1].label.contains("portal.example/beta"));
        assert!(rows_diff_paths[0].label.contains("65f0…0001"));
        assert!(rows_diff_paths[1].label.contains("65f0…0002"));
    }

    #[test]
    fn utf8_multibyte_tray_error_never_panics_and_never_leaks_raw_strings() {
        let _guard = LoginUiTestGuard::acquire();
        {
            let mut ui = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner());
            ui.error = Some((
                "record_toggle".to_string(),
                "localapi error: this is the person-at-the-device socket — run sudo mh — 中文长错误文本测试避免字节截断崩溃中文长错误文本测试".to_string(),
                std::time::Instant::now(),
            ));
        }
        let zh = account_view_at_in(false, None, &[], None, 0, Lang::ZhCn);
        assert!(zh.status.contains("此处无法执行此操作"));
        assert!(!zh.status.contains("sudo"));
        assert!(!zh.status.contains("person-at-the-device"));
    }

    #[test]
    fn late_tray_gpu_and_alert_replies_are_rejected_after_epoch_advance() {
        // Matching epoch + signed_in + not signing out -> allowed.
        assert!(should_publish_tray_gpu_update(
            5,
            5,
            TRAY_ACCOUNT_SIGNED_IN,
            false
        ));
        // Epoch advanced (logout or switch from A to B) -> rejected!
        assert!(!should_publish_tray_gpu_update(
            5,
            6,
            TRAY_ACCOUNT_SIGNED_IN,
            false
        ));
        // Sign-out in progress -> rejected!
        assert!(!should_publish_tray_gpu_update(
            5,
            5,
            TRAY_ACCOUNT_SIGNED_IN,
            true
        ));
        // Transitioned to guest, reauthRequired, or idle -> rejected!
        assert!(!should_publish_tray_gpu_update(
            5,
            5,
            TRAY_ACCOUNT_GUEST,
            false
        ));
        assert!(!should_publish_tray_gpu_update(
            5,
            5,
            TRAY_ACCOUNT_REAUTH_REQUIRED,
            false
        ));
        assert!(!should_publish_tray_gpu_update(
            5,
            5,
            TRAY_ACCOUNT_IDLE,
            false
        ));
    }

    #[test]
    fn queued_gpu_notification_rechecks_epoch_inside_blocking_closure() {
        let mut posted = 0usize;
        // Epoch still matches + signed_in + not signing out -> posts once.
        assert!(maybe_notify_os_gpu_alert_for_epoch(
            7,
            || 7,
            || TRAY_ACCOUNT_SIGNED_IN,
            || false,
            || posted += 1,
        ));
        assert_eq!(posted, 1);

        // Epoch advanced while queued in spawn_blocking -> MUST NOT post!
        assert!(!maybe_notify_os_gpu_alert_for_epoch(
            7,
            || 8,
            || TRAY_ACCOUNT_SIGNED_IN,
            || false,
            || posted += 1,
        ));
        assert_eq!(posted, 1);

        // Sign-out started while queued in spawn_blocking -> MUST NOT post!
        assert!(!maybe_notify_os_gpu_alert_for_epoch(
            7,
            || 7,
            || TRAY_ACCOUNT_SIGNED_IN,
            || true,
            || posted += 1,
        ));
        assert_eq!(posted, 1);
    }
}


// ─── Pillar 2: Native OS Tray Quick-Control VPN Menu ───────────────────────

const VPN_STATUS_ITEM_ID: &str = "tray_vpn_status";
const VPN_SYSPROXY_ITEM_ID: &str = "tray_vpn_sysproxy";
const VPN_TUN_ITEM_ID: &str = "tray_vpn_tun";
const VPN_MODE_SUBMENU_ID: &str = "tray_vpn_mode";
const VPN_MODE_RULE_ID: &str = "tray_vpn_mode:rule";
const VPN_MODE_GLOBAL_ID: &str = "tray_vpn_mode:global";
const VPN_MODE_DIRECT_ID: &str = "tray_vpn_mode:direct";
const VPN_GROUP_SUBMENU_ID: &str = "tray_vpn_group";
const VPN_ALL_GROUPS_ITEM_ID: &str = "tray_vpn_open_all";
const VPN_GROUP_MEMBER_PREFIX: &str = "tray_vpn_grp:";
const VPN_GROUP_SUB_PREFIX: &str = "tray_vpn_gsub:";
const VPN_GROUP_BUCKET_PREFIX: &str = "tray_vpn_gbkt:";
const VPN_PROFILES_SUBMENU_ID: &str = "tray_vpn_profiles";
const VPN_PROFILE_ITEM_PREFIX: &str = "tray_vpn_prof:";
const VPN_PROFILE_REFRESH_ID: &str = "tray_vpn_prof_refresh";
const VPN_PROBE_ACTIVE_ITEM_ID: &str = "tray_vpn_probe_active";
const VPN_STOP_ITEM_ID: &str = "tray_vpn_stop";
const VPN_OPEN_ITEM_ID: &str = "tray_vpn_open";
const VPN_PRIMARY_GROUP_NAME: &str = "🚀 节点选择";
const VPN_GLOBAL_GROUP_NAME: &str = "GLOBAL";
const VPN_TRAY_MAX_GROUPS: usize = 64;
const VPN_TRAY_MAX_MEMBERS_PER_GROUP: usize = 600;
const VPN_TRAY_BUCKET_THRESHOLD: usize = 30;
const VPN_TRAY_BUCKET_SIZE: usize = 25;
const VPN_TRAY_LABEL_MAX_CHARS: usize = 48;
const VPN_ERROR_TTL: std::time::Duration = std::time::Duration::from_secs(30);
/// End-to-end deadline for tray VPN LocalAPI mutations (P1-20).
const VPN_TRAY_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Bounded re-probe interval when a daemon previously reported VPN unavailable (P1-17).
const VPN_UNAVAILABLE_REPROBE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// Static VPN tray menu handles created once in [`install`] and mutated purely
/// in-place via `muda` setters (ZERO `TrayIcon::set_menu()` calls after install).
struct VpnMenuItems<R: Runtime> {
    status: MenuItem<R>,
    sysproxy: CheckMenuItem<R>,
    tun: CheckMenuItem<R>,
    mode_sub: Submenu<R>,
    mode_rule: CheckMenuItem<R>,
    mode_global: CheckMenuItem<R>,
    mode_direct: CheckMenuItem<R>,
    group_sub: Submenu<R>,
    profiles_sub: Submenu<R>,
    probe_active: MenuItem<R>,
    stop: MenuItem<R>,
    open: MenuItem<R>,
}

// Manual `Clone` avoids requiring `R: Clone` on generic `<R: Runtime>` callers.
impl<R: Runtime> Clone for VpnMenuItems<R> {
    fn clone(&self) -> Self {
        Self {
            status: self.status.clone(),
            sysproxy: self.sysproxy.clone(),
            tun: self.tun.clone(),
            mode_sub: self.mode_sub.clone(),
            mode_rule: self.mode_rule.clone(),
            mode_global: self.mode_global.clone(),
            mode_direct: self.mode_direct.clone(),
            group_sub: self.group_sub.clone(),
            profiles_sub: self.profiles_sub.clone(),
            probe_active: self.probe_active.clone(),
            stop: self.stop.clone(),
            open: self.open.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnGroupMemberSnapshot {
    raw_name: String,
    rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnSelectableGroupSnapshot {
    raw_name: String,
    selected: Option<String>,
    /// All direct members kept in exact stable order (bucketed in UI when >30).
    members: Vec<VpnGroupMemberSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnProfileEntrySnapshot {
    id: String,
    /// Empty string for `auto` when no custom label was sent (renders localized `MeshHarbor Auto`).
    raw_label: String,
    is_auto: bool,
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnProfilesSnapshot {
    active_id: String,
    entries: Vec<VpnProfileEntrySnapshot>,
}

impl VpnProfilesSnapshot {
    fn from_view(view: &meshharbor_localapi::LocalVpnSubscriptionsView) -> Self {
        let active_id = {
            let trimmed = view.active_subscription_id.trim();
            if trimmed.is_empty() {
                "auto".to_string()
            } else {
                trimmed.to_string()
            }
        };
        let auto_active = active_id.eq_ignore_ascii_case("auto");
        let auto_label = view
            .auto_profile
            .as_ref()
            .map(|a| a.label.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();

        let mut entries = vec![VpnProfileEntrySnapshot {
            id: "auto".to_string(),
            raw_label: auto_label,
            is_auto: true,
            active: auto_active,
        }];
        let mut seen = std::collections::HashSet::new();
        seen.insert("auto".to_string());

        for sub in &view.custom_subscriptions {
            if !sub.enabled {
                continue;
            }
            let id = sub.id.trim();
            if id.is_empty() || id.eq_ignore_ascii_case("auto") || !seen.insert(id.to_string()) {
                continue;
            }
            let name = sub.name.trim();
            let raw_label = if name.is_empty() {
                id.to_string()
            } else {
                name.to_string()
            };
            entries.push(VpnProfileEntrySnapshot {
                id: id.to_string(),
                raw_label,
                is_auto: false,
                active: !auto_active && active_id == id,
            });
        }

        Self { active_id, entries }
    }

    fn fallback_from_status(status: &meshharbor_localapi::LocalVpnStatus) -> Self {
        let active_id = status
            .active_subscription_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("auto")
            .to_string();
        let auto_active = active_id.eq_ignore_ascii_case("auto");
        let mut entries = vec![VpnProfileEntrySnapshot {
            id: "auto".to_string(),
            raw_label: String::new(),
            is_auto: true,
            active: auto_active,
        }];
        if !auto_active {
            let label = status
                .active_profile_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(active_id.as_str())
                .to_string();
            entries.push(VpnProfileEntrySnapshot {
                id: active_id.clone(),
                raw_label: label,
                is_auto: false,
                active: true,
            });
        }
        Self { active_id, entries }
    }
}

/// Confirmed VPN snapshot stored for diffing & checkmark restoration.
/// Deliberately excludes volatile traffic counters (`bytes_tx`, `bytes_rx`,
/// `tx_bps`, `rx_bps`, and active TCP/UDP flow counts) so background traffic
/// never churns the native OS tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnConfirmedSnapshot {
    auth_epoch: u64,
    /// Strictly derived from confirmed runtime `status.running` (P1-13).
    enabled: bool,
    /// Present when VPN is configured to a non-off mode (or `apply_state` is
    /// failed/error) yet runtime failed to start (`!status.running`). Empty
    /// string indicates a failed start with no detail text.
    configured_failed_error: Option<String>,
    gateway_mode: String,
    route_mode: String,
    system_proxy_enabled: bool,
    active_target: Option<String>,
    groups: Vec<VpnSelectableGroupSnapshot>,
    groups_stale: bool,
    profiles: VpnProfilesSnapshot,
    unsupported: bool,
}

impl VpnConfirmedSnapshot {
    fn from_status_with_profiles(
        status: &meshharbor_localapi::LocalVpnStatus,
        subs_view: Option<&meshharbor_localapi::LocalVpnSubscriptionsView>,
        prev_profiles: Option<&VpnProfilesSnapshot>,
        auth_epoch: u64,
    ) -> Self {
        let unsupported = status.apply_state.eq_ignore_ascii_case("unsupported");
        let gateway_mode = normalize_vpn_gateway_mode(&status.gateway_mode).to_string();
        let route_mode = normalize_vpn_route_mode(&status.route_mode).to_string();
        // P1-13: checked/enabled state strictly reflects confirmed running status.
        let enabled = !unsupported && status.running;
        let apply_failed = status.apply_state.eq_ignore_ascii_case("failed")
            || status.apply_state.eq_ignore_ascii_case("error");
        let configured_failed_error =
            if !unsupported && !status.running && (gateway_mode != "off" || apply_failed) {
                let detail = status
                    .apply_error
                    .as_deref()
                    .or(status.last_error.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_default();
                Some(detail)
            } else {
                None
            };
        let groups = extract_selectable_vpn_groups(&status.groups);
        let preferred_group = primary_vpn_group_for_mode(&route_mode, &groups);
        let active_target = if route_mode == "direct" {
            Some("Direct".to_string())
        } else if route_mode == "global" {
            // In Global mode, ONLY the real "GLOBAL" selector determines the active target;
            // never fall back to Rule-mode active_paths when GLOBAL is unavailable.
            preferred_group.and_then(|g| g.selected.clone())
        } else {
            status
                .active_paths
                .first()
                .map(|p| p.target.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| preferred_group.and_then(|g| g.selected.clone()))
        };
        let profiles = match subs_view {
            Some(view) => VpnProfilesSnapshot::from_view(view),
            None => prev_profiles
                .cloned()
                .unwrap_or_else(|| VpnProfilesSnapshot::fallback_from_status(status)),
        };
        Self {
            auth_epoch,
            enabled,
            configured_failed_error,
            system_proxy_enabled: enabled && gateway_mode == "proxy" && status.system_proxy_enabled,
            gateway_mode,
            route_mode,
            active_target,
            groups,
            groups_stale: status.groups_stale,
            profiles,
            unsupported,
        }
    }

    #[cfg(test)]
    fn from_status(status: &meshharbor_localapi::LocalVpnStatus, auth_epoch: u64) -> Self {
        Self::from_status_with_profiles(status, None, None, auth_epoch)
    }

    fn tun_enabled(&self) -> bool {
        self.enabled && self.gateway_mode == "tun"
    }

    fn active_group(&self) -> Option<&VpnSelectableGroupSnapshot> {
        primary_vpn_group_for_mode(&self.route_mode, &self.groups)
    }

    fn set_route_mode(&mut self, mode: &str) {
        self.route_mode = normalize_vpn_route_mode(mode).to_string();
        self.active_target = if self.route_mode == "direct" {
            Some("Direct".to_string())
        } else {
            self.active_group().and_then(|g| g.selected.clone())
        };
    }

    fn active_group_name(&self) -> Option<&str> {
        self.active_group().map(|g| g.raw_name.as_str())
    }

    fn selected_member_for(&self, group_name: &str) -> Option<&str> {
        self.groups
            .iter()
            .find(|g| g.raw_name == group_name)
            .and_then(|g| g.selected.as_deref())
    }

    fn apply_selected_member(&mut self, group_name: &str, member_name: &str) {
        let is_active_group = self.active_group_name() == Some(group_name);
        if let Some(grp) = self.groups.iter_mut().find(|g| g.raw_name == group_name) {
            grp.selected = Some(member_name.to_string());
        }
        if is_active_group {
            self.active_target = Some(member_name.to_string());
        }
    }

    fn apply_probe_delays(&mut self, delays: &std::collections::BTreeMap<String, Option<u32>>) {
        for grp in &mut self.groups {
            for member in &mut grp.members {
                if let Some(&rtt_opt) = delays.get(&member.raw_name) {
                    member.rtt_ms = rtt_opt.filter(|&ms| ms > 0);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnGroupSlotEntry {
    auth_epoch: u64,
    group_gen: u64,
    raw_group: String,
    raw_member: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnProfileSlotEntry {
    auth_epoch: u64,
    profile_gen: u64,
    profile_id: String,
}

#[derive(Default)]
struct VpnTrayState {
    write_in_flight: bool,
    op_gen: u64,
    group_gen: u64,
    group_slots: HashMap<String, VpnGroupSlotEntry>,
    profile_gen: u64,
    profile_slots: HashMap<String, VpnProfileSlotEntry>,
    last_confirmed: Option<VpnConfirmedSnapshot>,
    runtime_unavailable_epoch: Option<u64>,
    runtime_unavailable_conn_gen: u64,
    runtime_unavailable_at: Option<std::time::Instant>,
    /// Dedicated VPN tray error state (strictly separate from `LOGIN_UI.error`).
    vpn_error: Option<(String, std::time::Instant)>,
    /// Force reconciliation of static top-level VPN controls (status/sysproxy/tun/mode/buttons).
    force_static_reconcile: bool,
    /// Force full member reconciliation (epoch change, capability reset, or explicit error recovery).
    /// Ordinary writes and probes leave this `false` so `diff_member_fields` mutates only changed members (`P2-13`).
    force_member_reconcile: bool,
    /// When a fast-path RPC (`SetMode`, `SelectMember`, `ProbeGroup`) just
    /// updated `last_confirmed` authoritatively, render immediately without an
    /// extra `vpn_status()` round-trip on that wake tick.
    skip_next_poll: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VpnClickTarget {
    Sysproxy,
    Tun,
    RouteMode,
    GroupMember(String),
    Profile(String),
    NonCheckAction,
}

fn can_commit_vpn_poll_result(
    write_in_flight: bool,
    current_op_gen: u64,
    poll_op_gen: u64,
) -> bool {
    !write_in_flight && current_op_gen == poll_op_gen
}

static VPN_TRAY_STATE: std::sync::LazyLock<Mutex<VpnTrayState>> =
    std::sync::LazyLock::new(|| Mutex::new(VpnTrayState::default()));

/// Invalidate cached VPN runtime-unavailable capability state when the daemon
/// event stream connects or reconnects (P1-17) so replacing an older daemon
/// with a VPN-capable build using the same identity immediately restores controls.
pub(crate) fn invalidate_vpn_runtime_unavailable() {
    let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if st.runtime_unavailable_epoch.is_some()
        || st.last_confirmed.as_ref().is_some_and(|c| c.unsupported)
    {
        st.runtime_unavailable_epoch = None;
        st.runtime_unavailable_conn_gen = 0;
        st.runtime_unavailable_at = None;
        if st.last_confirmed.as_ref().is_some_and(|c| c.unsupported) {
            st.last_confirmed = None;
        }
        st.force_static_reconcile = true;
        st.force_member_reconcile = true;
    }
}

/// RAII Drop guard ensuring `VpnTrayState::write_in_flight` can never stay
/// wedged on timeout, cancellation, or panic (P1-20).
struct VpnWriteBusyGuard {
    op_gen: u64,
    armed: bool,
}

impl VpnWriteBusyGuard {
    fn new(op_gen: u64) -> Self {
        Self {
            op_gen,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for VpnWriteBusyGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if st.op_gen == self.op_gen && st.write_in_flight {
            st.write_in_flight = false;
            st.force_static_reconcile = true;
            drop(st);
            VPN_WATCH_WAKE.notify_one();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnGroupMemberModel {
    raw_name: String,
    display_label: String,
    is_selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnMemberBucketModel {
    label: String,
    start_idx: usize,
    end_idx: usize,
    members: Vec<VpnGroupMemberModel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VpnGroupMembersLayout {
    Flat(Vec<VpnGroupMemberModel>),
    Bucketed(Vec<VpnMemberBucketModel>),
}

impl VpnGroupMembersLayout {
    fn raw_member_names(&self) -> Vec<String> {
        match self {
            Self::Flat(list) => list.iter().map(|m| m.raw_name.clone()).collect(),
            Self::Bucketed(buckets) => buckets
                .iter()
                .flat_map(|b| b.members.iter().map(|m| m.raw_name.clone()))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnGroupSubmenuModel {
    raw_name: String,
    display_title: String,
    layout: VpnGroupMembersLayout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnProfileMenuModel {
    profile_id: String,
    display_label: String,
    is_active: bool,
}

/// Rendered VPN menu model used for in-place diffing. Compares BOTH `(lang, lang_gen)`
/// and excludes volatile traffic byte/flow counters.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VpnMenuModel {
    lang: Lang,
    lang_gen: u64,
    status_text: String,
    controls_enabled: bool,
    sysproxy_checked: bool,
    tun_checked: bool,
    route_mode: String,
    group_sub_text: String,
    group_sub_enabled: bool,
    groups_stale: bool,
    group_selection_enabled: bool,
    empty_groups_text: String,
    groups: Vec<VpnGroupSubmenuModel>,
    open_all_enabled: bool,
    profiles_sub_enabled: bool,
    profiles: Vec<VpnProfileMenuModel>,
    profile_refresh_enabled: bool,
    probe_active_enabled: bool,
    stop_enabled: bool,
    open_enabled: bool,
}

fn normalize_vpn_gateway_mode(raw: &str) -> &'static str {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("tun") {
        "tun"
    } else if s.eq_ignore_ascii_case("router_mix") || s.eq_ignore_ascii_case("router-mix") {
        "router_mix"
    } else if s.eq_ignore_ascii_case("proxy") {
        "proxy"
    } else {
        "off"
    }
}

fn normalize_vpn_route_mode(raw: &str) -> &'static str {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("global") {
        "global"
    } else if s.eq_ignore_ascii_case("direct") {
        "direct"
    } else {
        "rule"
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Sanitize untrusted group/member/profile labels for native OS menus:
/// strips control and Unicode BiDi characters, collapses whitespace, truncates
/// to `max_chars` Unicode scalar values, and escapes `&` -> `&&` so Win32/GTK
/// `muda` never interprets `&` as an accelerator mnemonic.
fn sanitize_tray_label(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            if matches!(ch, '\n' | '\r' | '\t') && !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim_end();
    let truncated = if max_chars > 0 && trimmed.chars().count() > max_chars {
        let take_n = max_chars.saturating_sub(1);
        let mut out: String = trimmed.chars().take(take_n).collect();
        out.push('…');
        out
    } else {
        trimmed.to_string()
    };
    truncated.replace('&', "&&")
}

fn format_vpn_member_label(raw_name: &str, rtt_ms: Option<u32>) -> String {
    match rtt_ms.filter(|&ms| ms > 0) {
        Some(ms) => {
            let suffix = format!(" · {ms} ms");
            let max_name = VPN_TRAY_LABEL_MAX_CHARS.saturating_sub(suffix.chars().count());
            let clean = sanitize_tray_label(raw_name, max_name.max(12));
            format!("{clean}{suffix}")
        }
        None => sanitize_tray_label(raw_name, VPN_TRAY_LABEL_MAX_CHARS),
    }
}

fn format_vpn_group_title(raw_name: &str, selected: Option<&str>) -> String {
    match selected.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sel) => {
            let clean_group = sanitize_tray_label(raw_name, 22);
            let clean_sel = sanitize_tray_label(sel, 22);
            format!("{clean_group} ({clean_sel})")
        }
        None => sanitize_tray_label(raw_name, VPN_TRAY_LABEL_MAX_CHARS),
    }
}

/// Format an opaque generation-bound menu ID: `tray_vpn_grp:<gen_hex>:<slot_hex>`.
fn format_vpn_group_member_id(group_gen: u64, slot_idx: usize) -> String {
    format!("{VPN_GROUP_MEMBER_PREFIX}{group_gen:08x}:{slot_idx:02x}")
}

/// Parse `tray_vpn_grp:<gen_hex>:<slot_hex>` into `(group_gen, slot_idx)`.
fn parse_vpn_group_member_id(id: &str) -> Option<(u64, usize)> {
    let rest = id.strip_prefix(VPN_GROUP_MEMBER_PREFIX)?;
    let (gen_hex, slot_hex) = rest.split_once(':')?;
    let group_gen = u64::from_str_radix(gen_hex, 16).ok()?;
    let slot = usize::from_str_radix(slot_hex, 16).ok()?;
    Some((group_gen, slot))
}

fn format_vpn_group_sub_id(group_gen: u64, group_idx: usize) -> String {
    format!("{VPN_GROUP_SUB_PREFIX}{group_gen:08x}:{group_idx:02x}")
}

fn format_vpn_group_bucket_id(group_gen: u64, group_idx: usize, bucket_idx: usize) -> String {
    format!("{VPN_GROUP_BUCKET_PREFIX}{group_gen:08x}:{group_idx:02x}:{bucket_idx:02x}")
}

/// Format an opaque generation-bound profile menu ID: `tray_vpn_prof:<gen_hex>:<slot_hex>`.
fn format_vpn_profile_id(profile_gen: u64, slot_idx: usize) -> String {
    format!("{VPN_PROFILE_ITEM_PREFIX}{profile_gen:08x}:{slot_idx:02x}")
}

/// Parse `tray_vpn_prof:<gen_hex>:<slot_hex>` into `(profile_gen, slot_idx)`.
fn parse_vpn_profile_id(id: &str) -> Option<(u64, usize)> {
    let rest = id.strip_prefix(VPN_PROFILE_ITEM_PREFIX)?;
    let (gen_hex, slot_hex) = rest.split_once(':')?;
    let profile_gen = u64::from_str_radix(gen_hex, 16).ok()?;
    let slot = usize::from_str_radix(slot_hex, 16).ok()?;
    Some((profile_gen, slot))
}

fn is_manual_selector_group(group: &serde_json::Value) -> bool {
    match group
        .get("type")
        .or_else(|| group.get("kind"))
        .and_then(|v| v.as_str())
        .map(str::trim)
    {
        None | Some("") => true,
        Some(kind) => kind.eq_ignore_ascii_case("select") || kind.eq_ignore_ascii_case("selector"),
    }
}

const fn vpn_global_group_unavailable(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Global group unavailable",
        Lang::ZhCn => "全局策略组不可用",
    }
}

fn vpn_proxy_groups_stale_submenu(lang: Lang) -> String {
    match lang {
        Lang::En => format!("{} (Stale)", tray_i18n::vpn_proxy_groups_submenu(lang)),
        Lang::ZhCn => format!("{}（已过期）", tray_i18n::vpn_proxy_groups_submenu(lang)),
    }
}

fn vpn_status_with_stale(lang: Lang, base: String) -> String {
    match lang {
        Lang::En => format!("{base} · Stale"),
        Lang::ZhCn => format!("{base} · 状态过期"),
    }
}

fn primary_vpn_group_for_mode<'a>(
    route_mode: &str,
    groups: &'a [VpnSelectableGroupSnapshot],
) -> Option<&'a VpnSelectableGroupSnapshot> {
    if route_mode == "direct" {
        return None;
    }
    if route_mode == "global" {
        // In Global mode, ONLY the real "GLOBAL" selector is valid;
        // never silently substitute a Rule-mode selector such as "🚀 节点选择".
        return groups.iter().find(|g| g.raw_name == VPN_GLOBAL_GROUP_NAME);
    }
    groups
        .iter()
        .find(|g| g.raw_name == VPN_PRIMARY_GROUP_NAME)
        .or_else(|| groups.iter().find(|g| g.raw_name != VPN_GLOBAL_GROUP_NAME))
        .or_else(|| groups.first())
}

/// Extract ALL selectable policy groups in exact daemon order (removing the old
/// 1-group / 12-member caps), retaining live `rtt_ms` per member and stable order.
fn extract_selectable_vpn_groups(groups_val: &serde_json::Value) -> Vec<VpnSelectableGroupSnapshot> {
    let Some(arr) = groups_val
        .as_array()
        .or_else(|| groups_val.get("groups").and_then(|v| v.as_array()))
    else {
        return Vec::new();
    };

    let mut seen_groups = std::collections::HashSet::new();
    let mut out = Vec::new();

    for g in arr {
        if !is_manual_selector_group(g) {
            continue;
        }
        let Some(raw_name) = g.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let is_priority =
            raw_name == VPN_GLOBAL_GROUP_NAME || raw_name == VPN_PRIMARY_GROUP_NAME;
        if out.len() >= VPN_TRAY_MAX_GROUPS && !is_priority {
            continue;
        }
        if raw_name.is_empty() || !seen_groups.insert(raw_name.to_string()) {
            continue;
        }
        let selected = g
            .get("selected")
            .or_else(|| g.get("now"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let Some(raw_members) = g
            .get("members")
            .or_else(|| g.get("all"))
            .and_then(|v| v.as_array())
        else {
            continue;
        };

        let mut seen_members = std::collections::HashSet::new();
        let mut members = Vec::new();
        for item in raw_members {
            if members.len() >= VPN_TRAY_MAX_MEMBERS_PER_GROUP {
                break;
            }
            let name = item
                .as_str()
                .or_else(|| item.get("name").and_then(|v| v.as_str()))
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty() || !seen_members.insert(name.to_string()) {
                continue;
            }
            let rtt_ms = item
                .get("rtt_ms")
                .or_else(|| item.get("delay"))
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .filter(|&ms| ms > 0);
            members.push(VpnGroupMemberSnapshot {
                raw_name: name.to_string(),
                rtt_ms,
            });
        }
        if members.is_empty() {
            continue;
        }
        if out.len() >= VPN_TRAY_MAX_GROUPS {
            if let Some(evict_pos) = out.iter().rposition(|existing: &VpnSelectableGroupSnapshot| {
                existing.raw_name != VPN_GLOBAL_GROUP_NAME
                    && existing.raw_name != VPN_PRIMARY_GROUP_NAME
            }) {
                out.remove(evict_pos);
            } else {
                continue;
            }
        }
        out.push(VpnSelectableGroupSnapshot {
            raw_name: raw_name.to_string(),
            selected,
            members,
        });
    }

    out
}

/// Keep <= 30 members directly inside a group submenu; bucket larger groups into
/// crisp 25-member submenus (marking whichever bucket holds the active node).
fn bucket_vpn_group_members(members: Vec<VpnGroupMemberModel>) -> VpnGroupMembersLayout {
    if members.len() <= VPN_TRAY_BUCKET_THRESHOLD {
        return VpnGroupMembersLayout::Flat(members);
    }
    let mut buckets = Vec::new();
    let mut offset = 0usize;
    for chunk in members.chunks(VPN_TRAY_BUCKET_SIZE) {
        let start_idx = offset + 1;
        let end_idx = offset + chunk.len();
        offset = end_idx;
        let active_in_bucket = chunk.iter().find(|m| m.is_selected);
        let label = match active_in_bucket {
            Some(sel) => {
                let clean_sel = sanitize_tray_label(&sel.raw_name, 20);
                format!("✓ {start_idx}–{end_idx} ({clean_sel})")
            }
            None => format!("{start_idx}–{end_idx}"),
        };
        buckets.push(VpnMemberBucketModel {
            label,
            start_idx,
            end_idx,
            members: chunk.to_vec(),
        });
    }
    VpnGroupMembersLayout::Bucketed(buckets)
}

fn is_vpn_runtime_unavailable_error(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("not available")
        || low.contains("not compiled")
        || low.contains("unsupported")
        || low.contains("unknown variant")
        || low.contains("bad request")
        || low.contains("incompatible_service")
}

fn vpn_poll_allowed(account_state: u8, signing_out: bool) -> bool {
    !signing_out && account_state == TRAY_ACCOUNT_SIGNED_IN
}

/// Clash Verge Rev decoupled lifecycle: turning System Proxy ON activates VPN
/// directly in `proxy` mode with OS system proxy enabled; turning it OFF keeps
/// the local mixed-port core alive (`keep_core_running: Some(true)`).
fn build_vpn_sysproxy_req(desired: bool) -> meshharbor_localapi::LocalVpnApplyReq {
    meshharbor_localapi::LocalVpnApplyReq {
        enabled: Some(true),
        gateway_mode: Some("proxy".to_string()),
        system_proxy: Some(desired),
        keep_core_running: Some(true),
        ..Default::default()
    }
}

/// Clash Verge Rev decoupled lifecycle: turning TUN Mode ON activates VPN in
/// `tun` mode (clearing OS system proxy); turning it OFF drops back to local
/// mixed-port `proxy` mode while keeping core alive (`keep_core_running: Some(true)`).
fn build_vpn_tun_req(desired: bool) -> meshharbor_localapi::LocalVpnApplyReq {
    if desired {
        meshharbor_localapi::LocalVpnApplyReq {
            enabled: Some(true),
            gateway_mode: Some("tun".to_string()),
            system_proxy: Some(false),
            keep_core_running: Some(true),
            ..Default::default()
        }
    } else {
        meshharbor_localapi::LocalVpnApplyReq {
            enabled: Some(true),
            gateway_mode: Some("proxy".to_string()),
            system_proxy: Some(false),
            keep_core_running: Some(true),
            ..Default::default()
        }
    }
}

/// Explicit Stop VPN action: stops OS takeover AND shuts down the local core.
fn build_vpn_stop_req() -> meshharbor_localapi::LocalVpnApplyReq {
    meshharbor_localapi::LocalVpnApplyReq {
        enabled: Some(false),
        gateway_mode: Some("off".to_string()),
        system_proxy: Some(false),
        keep_core_running: Some(false),
        ..Default::default()
    }
}

fn build_vpn_menu_model(
    signed_in: bool,
    runtime_unavailable: bool,
    write_in_flight: bool,
    confirmed: Option<&VpnConfirmedSnapshot>,
    vpn_error: Option<&str>,
    lang: Lang,
    lang_gen: u64,
) -> VpnMenuModel {
    let default_profiles = vec![VpnProfileMenuModel {
        profile_id: "auto".to_string(),
        display_label: tray_i18n::vpn_profile_auto(lang).to_string(),
        is_active: true,
    }];

    if !signed_in {
        return VpnMenuModel {
            lang,
            lang_gen,
            status_text: tray_i18n::vpn_status_unavailable(lang).to_string(),
            controls_enabled: false,
            sysproxy_checked: false,
            tun_checked: false,
            route_mode: "rule".to_string(),
            group_sub_text: tray_i18n::vpn_proxy_groups_submenu(lang).to_string(),
            group_sub_enabled: false,
            groups_stale: false,
            group_selection_enabled: false,
            empty_groups_text: tray_i18n::vpn_no_nodes(lang).to_string(),
            groups: Vec::new(),
            open_all_enabled: false,
            profiles_sub_enabled: false,
            profiles: default_profiles,
            profile_refresh_enabled: false,
            probe_active_enabled: false,
            stop_enabled: false,
            open_enabled: false,
        };
    }

    let unsupported = runtime_unavailable || confirmed.is_some_and(|c| c.unsupported);
    if unsupported {
        return VpnMenuModel {
            lang,
            lang_gen,
            status_text: tray_i18n::vpn_status_unavailable(lang).to_string(),
            controls_enabled: false,
            sysproxy_checked: false,
            tun_checked: false,
            route_mode: "rule".to_string(),
            group_sub_text: tray_i18n::vpn_proxy_groups_submenu(lang).to_string(),
            group_sub_enabled: false,
            groups_stale: false,
            group_selection_enabled: false,
            empty_groups_text: tray_i18n::vpn_no_nodes(lang).to_string(),
            groups: Vec::new(),
            open_all_enabled: false,
            profiles_sub_enabled: false,
            profiles: default_profiles,
            profile_refresh_enabled: false,
            probe_active_enabled: false,
            stop_enabled: false,
            open_enabled: true,
        };
    }

    let Some(snap) = confirmed else {
        let status_text = if write_in_flight {
            tray_i18n::vpn_status_applying(lang).to_string()
        } else if let Some(err) = vpn_error {
            let summary = sanitize_tray_label(
                &tray_i18n::format_tray_error(lang, "vpn_apply", err),
                VPN_TRAY_LABEL_MAX_CHARS,
            );
            tray_i18n::vpn_status_error(lang, &summary)
        } else {
            tray_i18n::vpn_status_unavailable(lang).to_string()
        };
        return VpnMenuModel {
            lang,
            lang_gen,
            status_text,
            controls_enabled: false,
            sysproxy_checked: false,
            tun_checked: false,
            route_mode: "rule".to_string(),
            group_sub_text: tray_i18n::vpn_proxy_groups_submenu(lang).to_string(),
            group_sub_enabled: false,
            groups_stale: false,
            group_selection_enabled: false,
            empty_groups_text: tray_i18n::vpn_no_nodes(lang).to_string(),
            groups: Vec::new(),
            open_all_enabled: true,
            profiles_sub_enabled: false,
            profiles: default_profiles,
            profile_refresh_enabled: false,
            probe_active_enabled: false,
            stop_enabled: false,
            open_enabled: true,
        };
    };

    let status_text = if write_in_flight {
        tray_i18n::vpn_status_applying(lang).to_string()
    } else if let Some(err) = vpn_error {
        let summary = sanitize_tray_label(
            &tray_i18n::format_tray_error(lang, "vpn_apply", err),
            VPN_TRAY_LABEL_MAX_CHARS,
        );
        tray_i18n::vpn_status_error(lang, &summary)
    } else if snap.enabled {
        let target = if snap.route_mode == "direct" {
            None
        } else {
            snap.active_target
                .as_deref()
                .map(|t| sanitize_tray_label(t, 28))
                .filter(|s| !s.is_empty())
        };
        let base = tray_i18n::vpn_status_on(
            lang,
            &snap.gateway_mode,
            snap.system_proxy_enabled,
            &snap.route_mode,
            target.as_deref(),
        );
        if snap.groups_stale {
            vpn_status_with_stale(lang, base)
        } else {
            base
        }
    } else if let Some(ref cfg_err) = snap.configured_failed_error {
        if cfg_err.is_empty() {
            tray_i18n::vpn_status_start_failed(lang).to_string()
        } else {
            let summary = sanitize_tray_label(
                &tray_i18n::format_tray_error(lang, "vpn_apply", cfg_err),
                VPN_TRAY_LABEL_MAX_CHARS,
            );
            tray_i18n::vpn_status_error(lang, &summary)
        }
    } else {
        tray_i18n::vpn_status_off(lang).to_string()
    };

    let controls_enabled = !write_in_flight;
    let group_selection_enabled = controls_enabled && !snap.groups_stale;
    let mut ordered_groups: Vec<&VpnSelectableGroupSnapshot> = if snap.route_mode == "global" {
        // In Global mode, ONLY expose the real "GLOBAL" selector; when GLOBAL is
        // unavailable, leave groups empty (showing disabled "Global group unavailable")
        // rather than substituting Rule-mode groups.
        snap.groups
            .iter()
            .filter(|g| g.raw_name == VPN_GLOBAL_GROUP_NAME)
            .collect()
    } else {
        snap.groups
            .iter()
            .filter(|g| g.raw_name != VPN_GLOBAL_GROUP_NAME)
            .collect()
    };
    if snap.route_mode == "rule"
        && let Some(pos) = ordered_groups
            .iter()
            .position(|g| g.raw_name == VPN_PRIMARY_GROUP_NAME)
    {
        let g = ordered_groups.remove(pos);
        ordered_groups.insert(0, g);
    }

    let groups: Vec<VpnGroupSubmenuModel> = ordered_groups
        .into_iter()
        .map(|g| {
            let display_title = format_vpn_group_title(&g.raw_name, g.selected.as_deref());
            let members: Vec<VpnGroupMemberModel> = g
                .members
                .iter()
                .map(|m| VpnGroupMemberModel {
                    raw_name: m.raw_name.clone(),
                    display_label: format_vpn_member_label(&m.raw_name, m.rtt_ms),
                    is_selected: g.selected.as_deref() == Some(m.raw_name.as_str()),
                })
                .collect();
            VpnGroupSubmenuModel {
                raw_name: g.raw_name.clone(),
                display_title,
                layout: bucket_vpn_group_members(members),
            }
        })
        .collect();

    let profiles: Vec<VpnProfileMenuModel> = snap
        .profiles
        .entries
        .iter()
        .map(|p| {
            let display_label = if p.is_auto && p.raw_label.trim().is_empty() {
                tray_i18n::vpn_profile_auto(lang).to_string()
            } else {
                sanitize_tray_label(&p.raw_label, VPN_TRAY_LABEL_MAX_CHARS)
            };
            VpnProfileMenuModel {
                profile_id: p.id.clone(),
                display_label,
                is_active: p.active,
            }
        })
        .collect();

    let group_sub_text = if snap.groups_stale {
        vpn_proxy_groups_stale_submenu(lang)
    } else {
        tray_i18n::vpn_proxy_groups_submenu(lang).to_string()
    };
    let empty_groups_text = if snap.route_mode == "global" && groups.is_empty() {
        vpn_global_group_unavailable(lang).to_string()
    } else {
        tray_i18n::vpn_no_nodes(lang).to_string()
    };

    VpnMenuModel {
        lang,
        lang_gen,
        status_text,
        controls_enabled,
        sysproxy_checked: snap.system_proxy_enabled,
        tun_checked: snap.tun_enabled(),
        route_mode: snap.route_mode.clone(),
        group_sub_text,
        group_sub_enabled: true,
        groups_stale: snap.groups_stale,
        group_selection_enabled,
        empty_groups_text,
        groups,
        open_all_enabled: true,
        profiles_sub_enabled: true,
        profiles,
        profile_refresh_enabled: controls_enabled,
        probe_active_enabled: group_selection_enabled && snap.active_group_name().is_some(),
        stop_enabled: controls_enabled && snap.enabled,
        open_enabled: true,
    }
}

fn restore_single_group_member_checkmark<R: Runtime>(
    submenu: &Submenu<R>,
    menu_id: &str,
    confirmed: Option<&VpnConfirmedSnapshot>,
    group_slots: &HashMap<String, VpnGroupSlotEntry>,
) -> bool {
    let Ok(children) = submenu.items() else {
        return false;
    };
    for kind in children {
        match kind {
            tauri::menu::MenuItemKind::Check(chk) if chk.id().as_ref() == menu_id => {
                let is_sel = group_slots.get(menu_id).is_some_and(|slot| {
                    confirmed.and_then(|c| c.selected_member_for(&slot.raw_group))
                        == Some(slot.raw_member.as_str())
                });
                let _ = chk.set_checked(is_sel);
                return true;
            }
            tauri::menu::MenuItemKind::Submenu(child_sub) => {
                if restore_single_group_member_checkmark(&child_sub, menu_id, confirmed, group_slots)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Immediately revert ONLY the clicked OS native `CheckMenuItem`'s auto-toggle
/// back to the last confirmed state so unrelated group members are never
/// recursively rewritten on every click (`P2-13`).
fn restore_affected_vpn_checkmark<R: Runtime>(
    items: &VpnMenuItems<R>,
    target: &VpnClickTarget,
    confirmed: Option<&VpnConfirmedSnapshot>,
    group_slots: &HashMap<String, VpnGroupSlotEntry>,
    profile_slots: &HashMap<String, VpnProfileSlotEntry>,
) {
    match target {
        VpnClickTarget::Sysproxy => {
            let sysproxy_checked = confirmed.is_some_and(|c| c.system_proxy_enabled);
            let _ = items.sysproxy.set_checked(sysproxy_checked);
        }
        VpnClickTarget::Tun => {
            let tun_checked = confirmed.is_some_and(VpnConfirmedSnapshot::tun_enabled);
            let _ = items.tun.set_checked(tun_checked);
        }
        VpnClickTarget::RouteMode => {
            let route_mode = confirmed
                .map(|c| c.route_mode.as_str())
                .unwrap_or("rule");
            let _ = items.mode_rule.set_checked(route_mode == "rule");
            let _ = items.mode_global.set_checked(route_mode == "global");
            let _ = items.mode_direct.set_checked(route_mode == "direct");
        }
        VpnClickTarget::GroupMember(menu_id) => {
            let _ = restore_single_group_member_checkmark(
                &items.group_sub,
                menu_id,
                confirmed,
                group_slots,
            );
        }
        VpnClickTarget::Profile(menu_id) => {
            let active_profile_id = confirmed
                .map(|c| c.profiles.active_id.as_str())
                .unwrap_or("auto");
            if let Ok(children) = items.profiles_sub.items() {
                for kind in children {
                    if let tauri::menu::MenuItemKind::Check(chk) = kind
                        && chk.id().as_ref() == menu_id
                    {
                        let is_sel = profile_slots.get(menu_id).is_some_and(|slot| {
                            slot.profile_id.eq_ignore_ascii_case(active_profile_id)
                        });
                        let _ = chk.set_checked(is_sel);
                        break;
                    }
                }
            }
        }
        VpnClickTarget::NonCheckAction => {}
    }
}

struct VpnCachedBucketSubmenu<R: Runtime> {
    submenu: Submenu<R>,
    last_label: String,
    last_enabled: bool,
}

struct VpnCachedMemberItem<R: Runtime> {
    item: CheckMenuItem<R>,
    last_label: String,
    last_enabled: bool,
    last_checked: bool,
}

struct VpnCachedGroupSubmenu<R: Runtime> {
    submenu: Submenu<R>,
    last_title: String,
    last_enabled: bool,
    bucket_submenus: Vec<VpnCachedBucketSubmenu<R>>,
    member_items: Vec<VpnCachedMemberItem<R>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemberFieldDiff {
    update_label: bool,
    update_enabled: bool,
    update_checked: bool,
}

fn diff_member_fields(
    force: bool,
    prev_label: &str,
    prev_enabled: bool,
    prev_checked: bool,
    next_label: &str,
    next_enabled: bool,
    next_checked: bool,
) -> MemberFieldDiff {
    MemberFieldDiff {
        update_label: force || prev_label != next_label,
        update_enabled: force || prev_enabled != next_enabled,
        update_checked: force || prev_checked != next_checked,
    }
}

/// Cached handles for `vpn_group_sub` so selection, live RTT updates, busy, and
/// language changes mutate existing `Submenu`/`CheckMenuItem`/`MenuItem` handles
/// strictly in place with zero native Win32 `WM_COMMAND` ID allocations (P1-22).
struct VpnGroupSubmenuCache<R: Runtime> {
    initialized: bool,
    auth_epoch: u64,
    structure: Vec<(String, Vec<String>)>,
    groups: Vec<VpnCachedGroupSubmenu<R>>,
    empty_item: Option<MenuItem<R>>,
    all_item: Option<MenuItem<R>>,
}

impl<R: Runtime> Default for VpnGroupSubmenuCache<R> {
    fn default() -> Self {
        Self {
            initialized: false,
            auth_epoch: 0,
            structure: Vec::new(),
            groups: Vec::new(),
            empty_item: None,
            all_item: None,
        }
    }
}

/// Cached handles for `vpn_profiles_sub` so active profile switches, busy, and
/// language changes mutate existing handles strictly in place.
struct VpnProfilesSubmenuCache<R: Runtime> {
    initialized: bool,
    auth_epoch: u64,
    profile_ids: Vec<String>,
    profile_items: Vec<CheckMenuItem<R>>,
    refresh_item: Option<MenuItem<R>>,
}

impl<R: Runtime> Default for VpnProfilesSubmenuCache<R> {
    fn default() -> Self {
        Self {
            initialized: false,
            auth_epoch: 0,
            profile_ids: Vec::new(),
            profile_items: Vec::new(),
            refresh_item: None,
        }
    }
}

/// Apply `model` to `items` purely in-place via `muda` setters.
/// Separates `force_static` (status/top-level toggles) from `force_members`
/// so probe completion and ordinary writes preserve per-member field diffs (`P2-13`).
/// Commits `*rendered = Some(model)` ONLY after every setter returns `Ok(())`.
#[allow(clippy::too_many_arguments)]
fn apply_vpn_menu_model<R: Runtime>(
    app: &AppHandle<R>,
    items: &VpnMenuItems<R>,
    rendered: &mut Option<VpnMenuModel>,
    group_cache: &mut VpnGroupSubmenuCache<R>,
    profiles_cache: &mut VpnProfilesSubmenuCache<R>,
    model: VpnMenuModel,
    auth_epoch: u64,
    force_static: bool,
    force_members: bool,
) {
    let force = force_static || force_members;
    if !force && rendered.as_ref() == Some(&model) {
        return;
    }

    let prev = rendered.as_ref();
    let lang_changed = prev.is_none_or(|p| p.lang != model.lang || p.lang_gen != model.lang_gen);
    let mut all_ok = true;

    if force_static || force_members || prev.is_none_or(|p| p.status_text != model.status_text) {
        all_ok &= items.status.set_text(&model.status_text).is_ok();
    }

    if force || lang_changed {
        all_ok &= items
            .sysproxy
            .set_text(tray_i18n::vpn_system_proxy(model.lang))
            .is_ok();
        all_ok &= items
            .tun
            .set_text(tray_i18n::vpn_tun_mode(model.lang))
            .is_ok();
        all_ok &= items
            .mode_sub
            .set_text(tray_i18n::vpn_mode_submenu(model.lang))
            .is_ok();
        all_ok &= items
            .mode_rule
            .set_text(tray_i18n::vpn_mode_rule(model.lang))
            .is_ok();
        all_ok &= items
            .mode_global
            .set_text(tray_i18n::vpn_mode_global(model.lang))
            .is_ok();
        all_ok &= items
            .mode_direct
            .set_text(tray_i18n::vpn_mode_direct(model.lang))
            .is_ok();
        all_ok &= items
            .profiles_sub
            .set_text(tray_i18n::vpn_profiles_submenu(model.lang))
            .is_ok();
        all_ok &= items
            .probe_active
            .set_text(tray_i18n::vpn_test_active_group(model.lang))
            .is_ok();
        all_ok &= items
            .stop
            .set_text(tray_i18n::vpn_stop(model.lang))
            .is_ok();
        all_ok &= items
            .open
            .set_text(tray_i18n::vpn_open(model.lang))
            .is_ok();
    }

    if force || prev.is_none_or(|p| p.controls_enabled != model.controls_enabled) {
        all_ok &= items.sysproxy.set_enabled(model.controls_enabled).is_ok();
        all_ok &= items.tun.set_enabled(model.controls_enabled).is_ok();
        all_ok &= items.mode_sub.set_enabled(model.controls_enabled).is_ok();
        all_ok &= items.mode_rule.set_enabled(model.controls_enabled).is_ok();
        all_ok &= items
            .mode_global
            .set_enabled(model.controls_enabled)
            .is_ok();
        all_ok &= items
            .mode_direct
            .set_enabled(model.controls_enabled)
            .is_ok();
    }

    if force || prev.is_none_or(|p| p.sysproxy_checked != model.sysproxy_checked) {
        all_ok &= items.sysproxy.set_checked(model.sysproxy_checked).is_ok();
    }

    if force || prev.is_none_or(|p| p.tun_checked != model.tun_checked) {
        all_ok &= items.tun.set_checked(model.tun_checked).is_ok();
    }

    if force || prev.is_none_or(|p| p.route_mode != model.route_mode) {
        all_ok &= items
            .mode_rule
            .set_checked(model.route_mode == "rule")
            .is_ok();
        all_ok &= items
            .mode_global
            .set_checked(model.route_mode == "global")
            .is_ok();
        all_ok &= items
            .mode_direct
            .set_checked(model.route_mode == "direct")
            .is_ok();
    }

    if force || prev.is_none_or(|p| p.probe_active_enabled != model.probe_active_enabled) {
        all_ok &= items
            .probe_active
            .set_enabled(model.probe_active_enabled)
            .is_ok();
    }
    if force || prev.is_none_or(|p| p.stop_enabled != model.stop_enabled) {
        all_ok &= items.stop.set_enabled(model.stop_enabled).is_ok();
    }
    if force || prev.is_none_or(|p| p.open_enabled != model.open_enabled) {
        all_ok &= items.open.set_enabled(model.open_enabled).is_ok();
    }

    if force || prev.is_none_or(|p| p.group_sub_text != model.group_sub_text) {
        all_ok &= items.group_sub.set_text(&model.group_sub_text).is_ok();
    }

    if force || prev.is_none_or(|p| p.group_sub_enabled != model.group_sub_enabled) {
        all_ok &= items
            .group_sub
            .set_enabled(model.group_sub_enabled)
            .is_ok();
    }

    // ── Proxy Groups ▶ <Group> ▶ <Members (bucketed when >30)> ──────────
    let next_structure: Vec<(String, Vec<String>)> = model
        .groups
        .iter()
        .map(|g| (g.raw_name.clone(), g.layout.raw_member_names()))
        .collect();
    let has_groups = !next_structure.is_empty();
    let group_structure_unchanged = group_cache.initialized
        && group_cache.auth_epoch == auth_epoch
        && group_cache.structure == next_structure
        && (has_groups == group_cache.empty_item.is_none());

    if group_structure_unchanged {
        let group_state_changed = force_members
            || lang_changed
            || prev.is_none_or(|p| {
                p.groups != model.groups
                    || p.group_selection_enabled != model.group_selection_enabled
                    || p.empty_groups_text != model.empty_groups_text
                    || p.open_all_enabled != model.open_all_enabled
            });
        if group_state_changed {
            for (cached_grp, grp_model) in group_cache.groups.iter_mut().zip(model.groups.iter()) {
                if force_members || cached_grp.last_title != grp_model.display_title {
                    let ok = cached_grp.submenu.set_text(&grp_model.display_title).is_ok();
                    if ok {
                        cached_grp.last_title = grp_model.display_title.clone();
                    }
                    all_ok &= ok;
                }
                if force_members || cached_grp.last_enabled != model.group_selection_enabled {
                    let ok = cached_grp
                        .submenu
                        .set_enabled(model.group_selection_enabled)
                        .is_ok();
                    if ok {
                        cached_grp.last_enabled = model.group_selection_enabled;
                    }
                    all_ok &= ok;
                }
                match &grp_model.layout {
                    VpnGroupMembersLayout::Flat(members) => {
                        for (cm, m) in cached_grp.member_items.iter_mut().zip(members.iter()) {
                            let d = diff_member_fields(
                                force_members,
                                &cm.last_label,
                                cm.last_enabled,
                                cm.last_checked,
                                &m.display_label,
                                model.group_selection_enabled,
                                m.is_selected,
                            );
                            if d.update_label {
                                let ok = cm.item.set_text(&m.display_label).is_ok();
                                if ok {
                                    cm.last_label = m.display_label.clone();
                                }
                                all_ok &= ok;
                            }
                            if d.update_enabled {
                                let ok = cm.item.set_enabled(model.group_selection_enabled).is_ok();
                                if ok {
                                    cm.last_enabled = model.group_selection_enabled;
                                }
                                all_ok &= ok;
                            }
                            if d.update_checked {
                                let ok = cm.item.set_checked(m.is_selected).is_ok();
                                if ok {
                                    cm.last_checked = m.is_selected;
                                }
                                all_ok &= ok;
                            }
                        }
                    }
                    VpnGroupMembersLayout::Bucketed(buckets) => {
                        for (b_cached, bucket) in
                            cached_grp.bucket_submenus.iter_mut().zip(buckets.iter())
                        {
                            if force_members || b_cached.last_label != bucket.label {
                                let ok = b_cached.submenu.set_text(&bucket.label).is_ok();
                                if ok {
                                    b_cached.last_label = bucket.label.clone();
                                }
                                all_ok &= ok;
                            }
                            if force_members || b_cached.last_enabled != model.group_selection_enabled {
                                let ok = b_cached
                                    .submenu
                                    .set_enabled(model.group_selection_enabled)
                                    .is_ok();
                                if ok {
                                    b_cached.last_enabled = model.group_selection_enabled;
                                }
                                all_ok &= ok;
                            }
                        }
                        for (cm, m) in cached_grp
                            .member_items
                            .iter_mut()
                            .zip(buckets.iter().flat_map(|b| b.members.iter()))
                        {
                            let d = diff_member_fields(
                                force_members,
                                &cm.last_label,
                                cm.last_enabled,
                                cm.last_checked,
                                &m.display_label,
                                model.group_selection_enabled,
                                m.is_selected,
                            );
                            if d.update_label {
                                let ok = cm.item.set_text(&m.display_label).is_ok();
                                if ok {
                                    cm.last_label = m.display_label.clone();
                                }
                                all_ok &= ok;
                            }
                            if d.update_enabled {
                                let ok = cm.item.set_enabled(model.group_selection_enabled).is_ok();
                                if ok {
                                    cm.last_enabled = model.group_selection_enabled;
                                }
                                all_ok &= ok;
                            }
                            if d.update_checked {
                                let ok = cm.item.set_checked(m.is_selected).is_ok();
                                if ok {
                                    cm.last_checked = m.is_selected;
                                }
                                all_ok &= ok;
                            }
                        }
                    }
                }
            }
            if let Some(ref empty) = group_cache.empty_item
                && (force
                    || lang_changed
                    || prev.is_none_or(|p| p.empty_groups_text != model.empty_groups_text))
            {
                all_ok &= empty.set_text(&model.empty_groups_text).is_ok();
            }
            if let Some(ref all_item) = group_cache.all_item {
                if force || lang_changed {
                    all_ok &= all_item
                        .set_text(tray_i18n::vpn_all_groups_and_nodes(model.lang))
                        .is_ok();
                }
                if force || prev.is_none_or(|p| p.open_all_enabled != model.open_all_enabled) {
                    all_ok &= all_item.set_enabled(model.open_all_enabled).is_ok();
                }
            }
        }
    } else {
        let mut new_slots = HashMap::new();
        let next_gen = {
            let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.group_gen = st.group_gen.saturating_add(1).max(1);
            st.group_gen
        };

        if let Ok(existing) = items.group_sub.items() {
            for item in existing {
                all_ok &= items.group_sub.remove(&item).is_ok();
            }
        } else {
            all_ok = false;
        }

        group_cache.groups.clear();
        group_cache.empty_item = None;
        group_cache.all_item = None;

        if !model.groups.is_empty() {
            let mut slot_idx = 0usize;
            for (group_idx, grp_model) in model.groups.iter().enumerate() {
                let gsub_id = format_vpn_group_sub_id(next_gen, group_idx);
                let Ok(gsub) = Submenu::with_id(
                    app,
                    &gsub_id,
                    &grp_model.display_title,
                    model.group_selection_enabled,
                ) else {
                    all_ok = false;
                    continue;
                };
                let mut bucket_submenus = Vec::new();
                let mut member_items = Vec::new();
                match &grp_model.layout {
                    VpnGroupMembersLayout::Flat(members) => {
                        for m in members {
                            let item_id = format_vpn_group_member_id(next_gen, slot_idx);
                            slot_idx += 1;
                            match CheckMenuItem::with_id(
                                app,
                                &item_id,
                                &m.display_label,
                                model.group_selection_enabled,
                                m.is_selected,
                                None::<&str>,
                            ) {
                                Ok(chk) => {
                                    if gsub.append(&chk).is_ok() {
                                        member_items.push(VpnCachedMemberItem {
                                            item: chk,
                                            last_label: m.display_label.clone(),
                                            last_enabled: model.group_selection_enabled,
                                            last_checked: m.is_selected,
                                        });
                                        new_slots.insert(
                                            item_id,
                                            VpnGroupSlotEntry {
                                                auth_epoch,
                                                group_gen: next_gen,
                                                raw_group: grp_model.raw_name.clone(),
                                                raw_member: m.raw_name.clone(),
                                            },
                                        );
                                    } else {
                                        all_ok = false;
                                    }
                                }
                                Err(_) => {
                                    all_ok = false;
                                }
                            }
                        }
                    }
                    VpnGroupMembersLayout::Bucketed(buckets) => {
                        for (bucket_idx, bucket) in buckets.iter().enumerate() {
                            let bsub_id =
                                format_vpn_group_bucket_id(next_gen, group_idx, bucket_idx);
                            let Ok(bsub) = Submenu::with_id(
                                app,
                                &bsub_id,
                                &bucket.label,
                                model.group_selection_enabled,
                            ) else {
                                all_ok = false;
                                continue;
                            };
                            for m in &bucket.members {
                                let item_id = format_vpn_group_member_id(next_gen, slot_idx);
                                slot_idx += 1;
                                match CheckMenuItem::with_id(
                                    app,
                                    &item_id,
                                    &m.display_label,
                                    model.group_selection_enabled,
                                    m.is_selected,
                                    None::<&str>,
                                ) {
                                    Ok(chk) => {
                                        if bsub.append(&chk).is_ok() {
                                            member_items.push(VpnCachedMemberItem {
                                                item: chk,
                                                last_label: m.display_label.clone(),
                                                last_enabled: model.group_selection_enabled,
                                                last_checked: m.is_selected,
                                            });
                                            new_slots.insert(
                                                item_id,
                                                VpnGroupSlotEntry {
                                                    auth_epoch,
                                                    group_gen: next_gen,
                                                    raw_group: grp_model.raw_name.clone(),
                                                    raw_member: m.raw_name.clone(),
                                                },
                                            );
                                        } else {
                                            all_ok = false;
                                        }
                                    }
                                    Err(_) => {
                                        all_ok = false;
                                    }
                                }
                            }
                            if gsub.append(&bsub).is_ok() {
                                bucket_submenus.push(VpnCachedBucketSubmenu {
                                    submenu: bsub,
                                    last_label: bucket.label.clone(),
                                    last_enabled: model.group_selection_enabled,
                                });
                            } else {
                                all_ok = false;
                            }
                        }
                    }
                }
                if items.group_sub.append(&gsub).is_ok() {
                    group_cache.groups.push(VpnCachedGroupSubmenu {
                        submenu: gsub,
                        last_title: grp_model.display_title.clone(),
                        last_enabled: model.group_selection_enabled,
                        bucket_submenus,
                        member_items,
                    });
                } else {
                    all_ok = false;
                }
            }
        } else {
            match MenuItem::with_id(
                app,
                "tray_vpn_grp:empty",
                &model.empty_groups_text,
                false,
                None::<&str>,
            ) {
                Ok(empty) => {
                    if items.group_sub.append(&empty).is_ok() {
                        group_cache.empty_item = Some(empty);
                    } else {
                        all_ok = false;
                    }
                }
                Err(_) => {
                    all_ok = false;
                }
            }
        }

        match PredefinedMenuItem::separator(app) {
            Ok(sep) => {
                all_ok &= items.group_sub.append(&sep).is_ok();
            }
            Err(_) => {
                all_ok = false;
            }
        }
        match MenuItem::with_id(
            app,
            VPN_ALL_GROUPS_ITEM_ID,
            tray_i18n::vpn_all_groups_and_nodes(model.lang),
            model.open_all_enabled,
            None::<&str>,
        ) {
            Ok(all_item) => {
                if items.group_sub.append(&all_item).is_ok() {
                    group_cache.all_item = Some(all_item);
                } else {
                    all_ok = false;
                }
            }
            Err(_) => {
                all_ok = false;
            }
        }

        let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if st.group_gen == next_gen {
            st.group_slots = new_slots;
        }
        group_cache.auth_epoch = auth_epoch;
        group_cache.structure = next_structure;
        group_cache.initialized = all_ok;
    }

    // ── Profiles ▶ [auto + enabled custom profiles + Refresh Active] ───
    if force || prev.is_none_or(|p| p.profiles_sub_enabled != model.profiles_sub_enabled) {
        all_ok &= items
            .profiles_sub
            .set_enabled(model.profiles_sub_enabled)
            .is_ok();
    }

    let next_profile_ids: Vec<String> = model
        .profiles
        .iter()
        .map(|p| p.profile_id.clone())
        .collect();
    let profiles_structure_unchanged = profiles_cache.initialized
        && profiles_cache.auth_epoch == auth_epoch
        && profiles_cache.profile_ids == next_profile_ids;

    if profiles_structure_unchanged {
        let profiles_state_changed = force
            || lang_changed
            || prev.is_none_or(|p| {
                p.profiles != model.profiles
                    || p.controls_enabled != model.controls_enabled
                    || p.profile_refresh_enabled != model.profile_refresh_enabled
            });
        if profiles_state_changed {
            for (chk, p) in profiles_cache
                .profile_items
                .iter()
                .zip(model.profiles.iter())
            {
                all_ok &= chk.set_text(&p.display_label).is_ok();
                all_ok &= chk.set_enabled(model.controls_enabled).is_ok();
                all_ok &= chk.set_checked(p.is_active).is_ok();
            }
            if let Some(ref refresh_item) = profiles_cache.refresh_item {
                if force || lang_changed {
                    all_ok &= refresh_item
                        .set_text(tray_i18n::vpn_profile_refresh_active(model.lang))
                        .is_ok();
                }
                all_ok &= refresh_item
                    .set_enabled(model.profile_refresh_enabled)
                    .is_ok();
            }
        }
    } else {
        let mut new_profile_slots = HashMap::new();
        let next_pgen = {
            let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.profile_gen = st.profile_gen.saturating_add(1).max(1);
            st.profile_gen
        };

        if let Ok(existing) = items.profiles_sub.items() {
            for item in existing {
                all_ok &= items.profiles_sub.remove(&item).is_ok();
            }
        } else {
            all_ok = false;
        }

        profiles_cache.profile_items.clear();
        profiles_cache.refresh_item = None;

        for (slot_idx, p) in model.profiles.iter().enumerate() {
            let item_id = format_vpn_profile_id(next_pgen, slot_idx);
            match CheckMenuItem::with_id(
                app,
                &item_id,
                &p.display_label,
                model.controls_enabled,
                p.is_active,
                None::<&str>,
            ) {
                Ok(chk) => {
                    if items.profiles_sub.append(&chk).is_ok() {
                        profiles_cache.profile_items.push(chk);
                        new_profile_slots.insert(
                            item_id,
                            VpnProfileSlotEntry {
                                auth_epoch,
                                profile_gen: next_pgen,
                                profile_id: p.profile_id.clone(),
                            },
                        );
                    } else {
                        all_ok = false;
                    }
                }
                Err(_) => {
                    all_ok = false;
                }
            }
        }

        match PredefinedMenuItem::separator(app) {
            Ok(sep) => {
                all_ok &= items.profiles_sub.append(&sep).is_ok();
            }
            Err(_) => {
                all_ok = false;
            }
        }
        match MenuItem::with_id(
            app,
            VPN_PROFILE_REFRESH_ID,
            tray_i18n::vpn_profile_refresh_active(model.lang),
            model.profile_refresh_enabled,
            None::<&str>,
        ) {
            Ok(refresh_item) => {
                if items.profiles_sub.append(&refresh_item).is_ok() {
                    profiles_cache.refresh_item = Some(refresh_item);
                } else {
                    all_ok = false;
                }
            }
            Err(_) => {
                all_ok = false;
            }
        }

        let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if st.profile_gen == next_pgen {
            st.profile_slots = new_profile_slots;
        }
        profiles_cache.auth_epoch = auth_epoch;
        profiles_cache.profile_ids = next_profile_ids;
        profiles_cache.initialized = all_ok;
    }

    if all_ok {
        *rendered = Some(model);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VpnTrayWriteOp {
    Apply(Box<meshharbor_localapi::LocalVpnApplyReq>),
    SetMode(String),
    SelectMember { group: String, member: String },
    ProbeGroup { group: String },
    SelectProfile(String),
    SyncProfile(Option<String>),
}

enum VpnTrayWriteOutcome {
    Status(Box<meshharbor_localapi::LocalVpnStatus>),
    ModeSet(meshharbor_localapi::LocalVpnModeResult),
    MemberSelected(meshharbor_localapi::LocalVpnSelectMemberResult),
    GroupProbed(meshharbor_localapi::LocalVpnProbeGroupResult),
    Subscriptions(Box<meshharbor_localapi::LocalVpnSubscriptionsView>),
}

fn prepare_vpn_mode_op(st: &VpnTrayState, target_mode: &str) -> Option<VpnTrayWriteOp> {
    let cur = st.last_confirmed.as_ref()?;
    let norm = normalize_vpn_route_mode(target_mode);
    if cur.route_mode == norm {
        return None;
    }
    Some(VpnTrayWriteOp::SetMode(norm.to_string()))
}

fn prepare_vpn_group_member_op(
    st: &VpnTrayState,
    auth_epoch: u64,
    menu_id: &str,
) -> Option<VpnTrayWriteOp> {
    let (parsed_gen, _slot_idx) = parse_vpn_group_member_id(menu_id)?;
    if parsed_gen != st.group_gen {
        return None;
    }
    let slot = st.group_slots.get(menu_id)?;
    if slot.group_gen != st.group_gen || slot.auth_epoch != auth_epoch {
        return None;
    }
    let cur = st.last_confirmed.as_ref()?;
    if cur.groups_stale {
        return None;
    }
    if cur.route_mode == "global" && slot.raw_group != VPN_GLOBAL_GROUP_NAME {
        return None;
    }
    if cur.selected_member_for(&slot.raw_group) == Some(slot.raw_member.as_str()) {
        return None;
    }
    Some(VpnTrayWriteOp::SelectMember {
        group: slot.raw_group.clone(),
        member: slot.raw_member.clone(),
    })
}

fn prepare_vpn_profile_select_op(
    st: &VpnTrayState,
    auth_epoch: u64,
    menu_id: &str,
) -> Option<VpnTrayWriteOp> {
    let (parsed_gen, _slot_idx) = parse_vpn_profile_id(menu_id)?;
    if parsed_gen != st.profile_gen {
        return None;
    }
    let slot = st.profile_slots.get(menu_id)?;
    if slot.profile_gen != st.profile_gen || slot.auth_epoch != auth_epoch {
        return None;
    }
    let cur = st.last_confirmed.as_ref()?;
    if cur.profiles.active_id.eq_ignore_ascii_case(&slot.profile_id) {
        return None;
    }
    Some(VpnTrayWriteOp::SelectProfile(slot.profile_id.clone()))
}

fn prepare_vpn_profile_refresh_op(st: &VpnTrayState) -> Option<VpnTrayWriteOp> {
    let cur = st.last_confirmed.as_ref()?;
    let active = cur.profiles.active_id.trim();
    let target = if active.is_empty() {
        "auto".to_string()
    } else {
        active.to_string()
    };
    Some(VpnTrayWriteOp::SyncProfile(Some(target)))
}

fn prepare_vpn_probe_active_op(st: &VpnTrayState) -> Option<VpnTrayWriteOp> {
    let cur = st.last_confirmed.as_ref()?;
    if cur.groups_stale {
        return None;
    }
    let group = cur.active_group_name()?.to_string();
    Some(VpnTrayWriteOp::ProbeGroup { group })
}

fn prepare_vpn_stop_op(st: &VpnTrayState) -> Option<VpnTrayWriteOp> {
    let cur = st.last_confirmed.as_ref()?;
    if !cur.enabled {
        return None;
    }
    Some(VpnTrayWriteOp::Apply(Box::new(build_vpn_stop_req())))
}

fn dispatch_vpn_tray_write<R: Runtime>(
    app: &AppHandle<R>,
    click_target: VpnClickTarget,
    prepare: impl FnOnce(&VpnTrayState, u64) -> Option<VpnTrayWriteOp>,
) {
    let Some(items_state) = app.try_state::<VpnMenuItems<R>>() else {
        return;
    };
    let items = items_state.inner().clone();
    let auth_epoch = crate::commands::current_auth_epoch();
    let signed_in = vpn_poll_allowed(
        TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
        crate::commands::is_sign_out_in_progress(),
    );

    let (maybe_job, confirmed_snapshot, group_slots, profile_slots, needs_reconcile_wake) = {
        let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let confirmed_clone = st.last_confirmed.clone();
        let group_slots_clone = st.group_slots.clone();
        let profile_slots_clone = st.profile_slots.clone();
        let stale_or_missing = confirmed_clone
            .as_ref()
            .is_none_or(|c| !c.unsupported && c.auth_epoch != auth_epoch);

        if !signed_in
            || st.write_in_flight
            || st.runtime_unavailable_epoch == Some(auth_epoch)
            || confirmed_clone
                .as_ref()
                .is_none_or(|c| c.unsupported || c.auth_epoch != auth_epoch)
        {
            let wake_reconcile = signed_in
                && !st.write_in_flight
                && st.runtime_unavailable_epoch != Some(auth_epoch)
                && stale_or_missing;
            if wake_reconcile {
                // P1-18: immediately reconcile on stale-epoch click instead of staying inert.
                st.force_static_reconcile = true;
            }
            (
                None,
                confirmed_clone,
                group_slots_clone,
                profile_slots_clone,
                wake_reconcile,
            )
        } else if let Some(op) = prepare(&st, auth_epoch) {
            st.write_in_flight = true;
            st.op_gen = st.op_gen.saturating_add(1);
            st.vpn_error = None;
            st.force_static_reconcile = true;
            (
                Some((op, st.op_gen, VpnWriteBusyGuard::new(st.op_gen))),
                confirmed_clone,
                group_slots_clone,
                profile_slots_clone,
                false,
            )
        } else {
            (
                None,
                confirmed_clone,
                group_slots_clone,
                profile_slots_clone,
                false,
            )
        }
    };

    // Restore ONLY the clicked native CheckMenuItem's checkmark (never recursively
    // rewriting unrelated group member checkmarks on every click — P2-13).
    restore_affected_vpn_checkmark(
        &items,
        &click_target,
        confirmed_snapshot.as_ref(),
        &group_slots,
        &profile_slots,
    );

    let Some((op, my_op_gen, mut busy_guard)) = maybe_job else {
        if needs_reconcile_wake {
            VPN_WATCH_WAKE.notify_one();
        }
        return;
    };

    let lang = tray_i18n::current_lang();
    let _ = items.status.set_text(tray_i18n::vpn_status_applying(lang));
    let _ = items.sysproxy.set_enabled(false);
    let _ = items.tun.set_enabled(false);
    let _ = items.mode_sub.set_enabled(false);
    let _ = items.profiles_sub.set_enabled(false);
    let _ = items.probe_active.set_enabled(false);
    let _ = items.stop.set_enabled(false);
    VPN_WATCH_WAKE.notify_one();

    let is_apply_op = matches!(op, VpnTrayWriteOp::Apply(_));

    tauri::async_runtime::spawn(async move {
        // P1-20: enforce an end-to-end deadline + RAII Drop guard so a hung
        // LocalAPI call can never permanently wedge tray VPN controls.
        let outcome: Result<VpnTrayWriteOutcome, String> =
            match tokio::time::timeout(VPN_TRAY_WRITE_TIMEOUT, async {
                match op {
                    VpnTrayWriteOp::Apply(req) => crate::commands::cmd_vpn_apply(*req)
                        .await
                        .map(|st| VpnTrayWriteOutcome::Status(Box::new(st))),
                    VpnTrayWriteOp::SetMode(mode) => crate::commands::cmd_vpn_set_mode(mode)
                        .await
                        .map(VpnTrayWriteOutcome::ModeSet),
                    VpnTrayWriteOp::SelectMember { group, member } => {
                        crate::commands::cmd_vpn_select_member(group, member)
                            .await
                            .map(VpnTrayWriteOutcome::MemberSelected)
                    }
                    VpnTrayWriteOp::ProbeGroup { group } => {
                        crate::commands::cmd_vpn_probe_group(group, None, None)
                            .await
                            .map(VpnTrayWriteOutcome::GroupProbed)
                    }
                    VpnTrayWriteOp::SelectProfile(profile_id) => {
                        crate::commands::cmd_vpn_subscription_select(profile_id)
                            .await
                            .map(|v| VpnTrayWriteOutcome::Subscriptions(Box::new(v)))
                    }
                    VpnTrayWriteOp::SyncProfile(profile_id) => {
                        crate::commands::cmd_vpn_subscription_sync(profile_id)
                            .await
                            .map(|v| VpnTrayWriteOutcome::Subscriptions(Box::new(v)))
                    }
                }
            })
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    crate::localapi_pool::clear();
                    Err("VPN command timed out".to_string())
                }
            };

        let epoch_now = crate::commands::current_auth_epoch();
        let still_signed_in = vpn_poll_allowed(
            TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
            crate::commands::is_sign_out_in_progress(),
        );
        let conn_gen = crate::event_stream::connection_generation();

        {
            let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
            if st.op_gen != my_op_gen {
                // Superseded by an epoch change or newer op; drop silently.
                busy_guard.disarm();
                return;
            }
            st.write_in_flight = false;
            busy_guard.disarm();
            // Restore static top-level controls (exiting busy state) WITHOUT forcing
            // member-level rewrites so probe completion diffs only changed member RTTs (`P2-13`).
            st.force_static_reconcile = true;
            if epoch_now != auth_epoch || !still_signed_in {
                VPN_WATCH_WAKE.notify_one();
                return;
            }
            match outcome {
                Ok(VpnTrayWriteOutcome::Status(status)) => {
                    let prev_profiles = st.last_confirmed.as_ref().map(|c| c.profiles.clone());
                    let snap = VpnConfirmedSnapshot::from_status_with_profiles(
                        &status,
                        None,
                        prev_profiles.as_ref(),
                        epoch_now,
                    );
                    if snap.unsupported {
                        st.runtime_unavailable_epoch = Some(epoch_now);
                        st.runtime_unavailable_conn_gen = conn_gen;
                        st.runtime_unavailable_at = Some(std::time::Instant::now());
                    }
                    st.last_confirmed = Some(snap);
                    st.vpn_error = None;
                    st.skip_next_poll = true;
                }
                Ok(VpnTrayWriteOutcome::ModeSet(res)) => {
                    if res.ok {
                        if let Some(ref mut snap) = st.last_confirmed {
                            snap.set_route_mode(&res.mode);
                        }
                        st.vpn_error = None;
                        st.skip_next_poll = true;
                    } else {
                        st.vpn_error = Some((
                            res.error
                                .unwrap_or_else(|| "Failed to switch routing mode".to_string()),
                            std::time::Instant::now(),
                        ));
                    }
                }
                Ok(VpnTrayWriteOutcome::MemberSelected(res)) => {
                    if let Some(ref mut snap) = st.last_confirmed {
                        snap.apply_selected_member(&res.group, &res.selected);
                    }
                    st.vpn_error = None;
                    st.skip_next_poll = true;
                }
                Ok(VpnTrayWriteOutcome::GroupProbed(res)) => {
                    if let Some(ref mut snap) = st.last_confirmed {
                        snap.apply_probe_delays(&res.delays);
                    }
                    st.vpn_error = None;
                    st.skip_next_poll = true;
                }
                Ok(VpnTrayWriteOutcome::Subscriptions(view)) => {
                    if let Some(ref mut snap) = st.last_confirmed {
                        snap.profiles = VpnProfilesSnapshot::from_view(&view);
                    }
                    if let Some(ref sync_err) = view.last_sync_error {
                        st.vpn_error = Some((sync_err.clone(), std::time::Instant::now()));
                    } else {
                        st.vpn_error = None;
                    }
                    // Keep `skip_next_poll = false` so the watcher immediately fetches
                    // fresh groups & active target after profile switch / refresh.
                }
                Err(err) => {
                    tracing::warn!(%err, "tray: VPN quick-control write failed");
                    if is_apply_op && is_vpn_runtime_unavailable_error(&err) {
                        st.runtime_unavailable_epoch = Some(epoch_now);
                        st.runtime_unavailable_conn_gen = conn_gen;
                        st.runtime_unavailable_at = Some(std::time::Instant::now());
                    }
                    // Keep error isolated in VPN tray state; NEVER touch LOGIN_UI.error
                    // and NEVER auto-open `"main"` on VPN errors.
                    st.vpn_error = Some((err, std::time::Instant::now()));
                }
            }
        }
        VPN_WATCH_WAKE.notify_one();
    });
}

fn handle_vpn_mode<R: Runtime>(app: &AppHandle<R>, target_mode: &'static str) {
    dispatch_vpn_tray_write(app, VpnClickTarget::RouteMode, |st, _| {
        prepare_vpn_mode_op(st, target_mode)
    });
}

fn handle_vpn_sysproxy<R: Runtime>(app: &AppHandle<R>) {
    dispatch_vpn_tray_write(app, VpnClickTarget::Sysproxy, |st, _| {
        let cur = st.last_confirmed.as_ref()?;
        let desired = !cur.system_proxy_enabled;
        Some(VpnTrayWriteOp::Apply(Box::new(build_vpn_sysproxy_req(
            desired,
        ))))
    });
}

fn handle_vpn_tun<R: Runtime>(app: &AppHandle<R>) {
    dispatch_vpn_tray_write(app, VpnClickTarget::Tun, |st, _| {
        let cur = st.last_confirmed.as_ref()?;
        let desired = !cur.tun_enabled();
        Some(VpnTrayWriteOp::Apply(Box::new(build_vpn_tun_req(desired))))
    });
}

fn handle_vpn_stop<R: Runtime>(app: &AppHandle<R>) {
    dispatch_vpn_tray_write(app, VpnClickTarget::NonCheckAction, |st, _| {
        prepare_vpn_stop_op(st)
    });
}

fn handle_vpn_probe_active_group<R: Runtime>(app: &AppHandle<R>) {
    dispatch_vpn_tray_write(app, VpnClickTarget::NonCheckAction, |st, _| {
        prepare_vpn_probe_active_op(st)
    });
}

fn handle_vpn_group_member<R: Runtime>(app: &AppHandle<R>, menu_id: &str) {
    let menu_id = menu_id.to_string();
    dispatch_vpn_tray_write(
        app,
        VpnClickTarget::GroupMember(menu_id.clone()),
        move |st, auth_epoch| prepare_vpn_group_member_op(st, auth_epoch, &menu_id),
    );
}

fn handle_vpn_profile_select<R: Runtime>(app: &AppHandle<R>, menu_id: &str) {
    let menu_id = menu_id.to_string();
    dispatch_vpn_tray_write(
        app,
        VpnClickTarget::Profile(menu_id.clone()),
        move |st, auth_epoch| prepare_vpn_profile_select_op(st, auth_epoch, &menu_id),
    );
}

fn handle_vpn_profile_refresh<R: Runtime>(app: &AppHandle<R>) {
    dispatch_vpn_tray_write(app, VpnClickTarget::NonCheckAction, |st, _| {
        prepare_vpn_profile_refresh_op(st)
    });
}

/// Fetch live `LocalVpnStatus` and optional `LocalVpnSubscriptionsView` in a
/// single pooled LocalAPI exchange, preserving personal-access containment.
async fn poll_vpn_tray_snapshot() -> Result<
    (
        meshharbor_localapi::LocalVpnStatus,
        Option<meshharbor_localapi::LocalVpnSubscriptionsView>,
    ),
    String,
> {
    if crate::commands::is_sign_out_in_progress() {
        return Err("Sign-out in progress".to_string());
    }
    crate::localapi_pool::with_client(|c| {
        Box::pin(async move {
            let status = c.status().await?;
            if !crate::commands::is_personal_access_allowed(&status) {
                return Ok(Err("Personal access not allowed".to_string()));
            }
            let vpn = c.vpn_status().await?;
            let subs = crate::localapi_pool::opt_non_transport(c.vpn_subscriptions_list().await)?;
            Ok(Ok((vpn, subs)))
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// WebView-free Smart Mesh VPN tray watcher: polls daemon VPN status and
/// subscription profiles directly over the pooled LocalAPI, updates `muda`
/// items strictly in-place, parks completely when signed out or
/// runtime-unsupported, and uses adaptive cadence.
fn spawn_vpn_watch<R: Runtime>(app: AppHandle<R>, items: VpnMenuItems<R>) {
    tauri::async_runtime::spawn(async move {
        let mut rendered: Option<VpnMenuModel> = None;
        let mut group_cache = VpnGroupSubmenuCache::<R>::default();
        let mut profiles_cache = VpnProfilesSubmenuCache::<R>::default();
        let mut last_epoch = crate::commands::current_auth_epoch();
        let mut transient_err_attempt: u32 = 0;
        loop {
            let epoch = crate::commands::current_auth_epoch();
            if epoch != last_epoch {
                {
                    let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                    st.op_gen = st.op_gen.saturating_add(1);
                    st.write_in_flight = false;
                    st.group_gen = st.group_gen.saturating_add(1);
                    st.group_slots.clear();
                    st.profile_gen = st.profile_gen.saturating_add(1);
                    st.profile_slots.clear();
                    st.last_confirmed = None;
                    st.runtime_unavailable_epoch = None;
                    st.runtime_unavailable_conn_gen = 0;
                    st.runtime_unavailable_at = None;
                    st.vpn_error = None;
                    st.force_static_reconcile = true;
                    st.force_member_reconcile = true;
                    st.skip_next_poll = false;
                }
                rendered = None;
                transient_err_attempt = 0;
                last_epoch = epoch;
            }

            let account_state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
            let signing_out = crate::commands::is_sign_out_in_progress();
            let allowed = vpn_poll_allowed(account_state, signing_out);
            let conn_gen = crate::event_stream::connection_generation();

            let (skip_poll_busy, skip_poll_unavailable, skip_fast_render, poll_op_gen) = {
                let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                // P1-17: invalidate cached runtime_unavailable on daemon reconnect/generation
                // change or bounded re-probe interval.
                if st.runtime_unavailable_epoch == Some(epoch)
                    && (st.runtime_unavailable_conn_gen != conn_gen
                        || st
                            .runtime_unavailable_at
                            .is_some_and(|at| at.elapsed() >= VPN_UNAVAILABLE_REPROBE_INTERVAL))
                {
                    st.runtime_unavailable_epoch = None;
                    st.runtime_unavailable_conn_gen = 0;
                    st.runtime_unavailable_at = None;
                    if st.last_confirmed.as_ref().is_some_and(|c| c.unsupported) {
                        st.last_confirmed = None;
                    }
                }
                let skip_fast = st.skip_next_poll;
                st.skip_next_poll = false;
                (
                    st.write_in_flight,
                    st.runtime_unavailable_epoch == Some(epoch),
                    skip_fast,
                    st.op_gen,
                )
            };

            let mut retry_deadline: Option<std::time::Duration> = None;
            if allowed && !skip_poll_busy && !skip_poll_unavailable && !skip_fast_render {
                match poll_vpn_tray_snapshot().await {
                    Ok((status, subs_opt)) => {
                        transient_err_attempt = 0;
                        let epoch_after = crate::commands::current_auth_epoch();
                        let allowed_after = vpn_poll_allowed(
                            TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                            crate::commands::is_sign_out_in_progress(),
                        );
                        if epoch_after == epoch && allowed_after {
                            let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                            // N-P1-10: reject polls captured before a newer write incremented `op_gen`!
                            if can_commit_vpn_poll_result(st.write_in_flight, st.op_gen, poll_op_gen)
                            {
                                let prev_profiles =
                                    st.last_confirmed.as_ref().map(|c| c.profiles.clone());
                                let snap = VpnConfirmedSnapshot::from_status_with_profiles(
                                    &status,
                                    subs_opt.as_ref(),
                                    prev_profiles.as_ref(),
                                    epoch_after,
                                );
                                if snap.unsupported {
                                    st.runtime_unavailable_epoch = Some(epoch_after);
                                    st.runtime_unavailable_conn_gen = conn_gen;
                                    st.runtime_unavailable_at = Some(std::time::Instant::now());
                                }
                                st.last_confirmed = Some(snap);
                            }
                        }
                    }
                    Err(err) => {
                        let epoch_after = crate::commands::current_auth_epoch();
                        if epoch_after == epoch && is_vpn_runtime_unavailable_error(&err) {
                            let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                            if can_commit_vpn_poll_result(st.write_in_flight, st.op_gen, poll_op_gen)
                            {
                                transient_err_attempt = 0;
                                st.runtime_unavailable_epoch = Some(epoch_after);
                                st.runtime_unavailable_conn_gen = conn_gen;
                                st.runtime_unavailable_at = Some(std::time::Instant::now());
                                st.last_confirmed = None;
                            }
                        } else if epoch_after == epoch {
                            let stale_poll = {
                                let st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                                !can_commit_vpn_poll_result(
                                    st.write_in_flight,
                                    st.op_gen,
                                    poll_op_gen,
                                )
                            };
                            if !stale_poll {
                                // P1-19: preserve last_confirmed across transient IPC errors and retry
                                // with bounded backoff instead of parking indefinitely!
                                retry_deadline = Some(tray_retry_backoff(transient_err_attempt));
                                transient_err_attempt = transient_err_attempt.saturating_add(1);
                            }
                        }
                    }
                }
            }

            let epoch_now = crate::commands::current_auth_epoch();
            if epoch_now != epoch {
                continue;
            }
            let signed_in_now = vpn_poll_allowed(
                TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                crate::commands::is_sign_out_in_progress(),
            );
            let lang = tray_i18n::current_lang();
            let lang_gen = tray_i18n::language_generation();

            let (
                model,
                force_static,
                force_members,
                park_signed_out,
                park_unavailable,
                vpn_active,
                vpn_err_ttl_rem,
            ) = {
                let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
                let force_static = st.force_static_reconcile;
                let force_members = st.force_member_reconcile;
                st.force_static_reconcile = false;
                st.force_member_reconcile = false;
                if st
                    .vpn_error
                    .as_ref()
                    .is_some_and(|(_, at)| at.elapsed() >= VPN_ERROR_TTL)
                {
                    st.vpn_error = None;
                }
                let vpn_err_ttl_rem = st.vpn_error.as_ref().and_then(|(_, at)| {
                    let elapsed = at.elapsed();
                    (elapsed < VPN_ERROR_TTL).then(|| {
                        VPN_ERROR_TTL
                            .saturating_sub(elapsed)
                            .max(std::time::Duration::from_secs(1))
                    })
                });
                let runtime_unavailable = st.runtime_unavailable_epoch == Some(epoch_now);
                let err_ref = st.vpn_error.as_ref().map(|(e, _)| e.as_str());
                let model = build_vpn_menu_model(
                    signed_in_now,
                    runtime_unavailable,
                    st.write_in_flight,
                    st.last_confirmed.as_ref(),
                    err_ref,
                    lang,
                    lang_gen,
                );
                let vpn_active = st.last_confirmed.as_ref().is_some_and(|c| c.enabled);
                (
                    model,
                    force_static,
                    force_members,
                    !signed_in_now,
                    runtime_unavailable,
                    vpn_active,
                    vpn_err_ttl_rem,
                )
            };

            apply_vpn_menu_model(
                &app,
                &items,
                &mut rendered,
                &mut group_cache,
                &mut profiles_cache,
                model,
                epoch_now,
                force_static,
                force_members,
            );

            if park_signed_out {
                // Park completely when signed out (no retry loop).
                VPN_WATCH_WAKE.notified().await;
                continue;
            }
            if park_unavailable {
                // P1-17: bounded capability re-probe while signed in, immediately
                // interruptible by stream reconnect / auth epoch / language wake.
                crate::event_stream::wait_for_next_tick(
                    Some(VPN_UNAVAILABLE_REPROBE_INTERVAL),
                    &VPN_WATCH_WAKE,
                )
                .await;
                continue;
            }

            let stream_state = crate::event_stream::state();
            // When connected to `SubscribeEvents`, `vpn_rev` pushes every VPN
            // enable/mode/exit/group/rule/template transition immediately, so
            // hidden trays park at 0 RPCs/min even while VPN is ON.
            let fallback_hidden = if vpn_active {
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL
            } else {
                crate::event_stream::FALLBACK_HIDDEN_INTERVAL
            };
            let max_deadline = match (vpn_err_ttl_rem, retry_deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let delay = crate::event_stream::next_poll_delay(
                stream_state,
                crate::is_main_window_hidden(),
                false,
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL,
                crate::event_stream::FALLBACK_VISIBLE_INTERVAL,
                fallback_hidden,
                crate::event_stream::CONNECTED_VISIBLE_SAFETY,
                max_deadline,
            );
            crate::event_stream::wait_for_next_tick(delay, &VPN_WATCH_WAKE).await;
        }
    });
}

#[cfg(test)]
mod vpn_tray_tests {
    use super::*;

    #[test]
    fn sanitize_tray_label_strips_controls_bidi_escapes_ampersand_and_truncates() {
        assert_eq!(
            sanitize_tray_label("HK & SG\u{202E}\x07\nNode", VPN_TRAY_LABEL_MAX_CHARS),
            "HK && SG Node"
        );
        let long = "超长节点名称".repeat(20);
        let clean = sanitize_tray_label(&long, 48);
        assert_eq!(clean.chars().count(), 48);
        assert!(clean.ends_with('…'));
    }

    #[test]
    fn extract_selectable_vpn_groups_exposes_all_manual_groups_removes_12_cap_and_captures_rtt() {
        let members: Vec<serde_json::Value> = (1..=36)
            .map(|i| serde_json::json!({ "name": format!("Node-{i:02}"), "rtt_ms": i * 10 }))
            .collect();
        let groups_val = serde_json::json!({
            "groups": [
                {
                    "name": "♻️ 自动选择",
                    "type": "url-test",
                    "selected": "Node-01",
                    "members": members
                },
                {
                    "name": "🚀 节点选择",
                    "type": "select",
                    "selected": "Node-29",
                    "members": members
                },
                {
                    "name": "Anthropic · Claude",
                    "type": "Selector",
                    "selected": "JP-01",
                    "members": [
                        { "name": "HK-01", "rtt_ms": 35 },
                        { "name": "JP-01", "rtt_ms": 62 },
                        { "name": "DIRECT", "rtt_ms": 0 }
                    ]
                }
            ]
        });
        let groups = extract_selectable_vpn_groups(&groups_val);
        assert_eq!(groups.len(), 2, "must expose ALL selectable groups, excluding url-test");
        assert_eq!(groups[0].raw_name, "🚀 节点选择");
        assert_eq!(groups[0].selected.as_deref(), Some("Node-29"));
        assert_eq!(groups[0].members.len(), 36, "must remove old 12-member cap");
        assert_eq!(groups[0].members[0].raw_name, "Node-01");
        assert_eq!(groups[0].members[0].rtt_ms, Some(10));
        assert_eq!(groups[0].members[35].raw_name, "Node-36");
        assert_eq!(groups[0].members[35].rtt_ms, Some(360));

        assert_eq!(groups[1].raw_name, "Anthropic · Claude");
        assert_eq!(groups[1].members[0].rtt_ms, Some(35));
        assert_eq!(groups[1].members[2].rtt_ms, None, "0 ms must normalize to None");
    }

    #[test]
    fn large_groups_over_30_members_bucket_gracefully_with_active_bucket_marker() {
        // <= 30 members stays flat (including > 12!).
        let flat_members: Vec<VpnGroupMemberModel> = (1..=30)
            .map(|i| VpnGroupMemberModel {
                raw_name: format!("Node-{i:02}"),
                display_label: format!("Node-{i:02} · {} ms", i * 5),
                is_selected: i == 15,
            })
            .collect();
        match bucket_vpn_group_members(flat_members) {
            VpnGroupMembersLayout::Flat(list) => assert_eq!(list.len(), 30),
            VpnGroupMembersLayout::Bucketed(_) => panic!("<= 30 members must remain flat"),
        }

        // 55 members (> 30) buckets into 25 + 25 + 5, marking the active bucket.
        let large_members: Vec<VpnGroupMemberModel> = (1..=55)
            .map(|i| VpnGroupMemberModel {
                raw_name: format!("HK-{i:02}"),
                display_label: format!("HK-{i:02} · {} ms", 20 + i),
                is_selected: i == 32,
            })
            .collect();
        match bucket_vpn_group_members(large_members) {
            VpnGroupMembersLayout::Flat(_) => panic!("> 30 members must bucket"),
            VpnGroupMembersLayout::Bucketed(buckets) => {
                assert_eq!(buckets.len(), 3);
                assert_eq!(buckets[0].label, "1–25");
                assert_eq!(buckets[0].members.len(), 25);
                assert_eq!(buckets[1].label, "✓ 26–50 (HK-32)");
                assert_eq!(buckets[1].members.len(), 25);
                assert_eq!(buckets[2].label, "51–55");
                assert_eq!(buckets[2].members.len(), 5);
            }
        }
    }

    #[test]
    fn volatile_byte_and_flow_counters_produce_identical_vpn_menu_model_while_rtt_updates_in_place()
    {
        let mut st1 = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: true,
            bytes_tx: 100,
            bytes_rx: 200,
            tx_bps: 1024,
            rx_bps: 4096,
            active_flows_tcp: 2,
            active_flows_udp: 1,
            groups: serde_json::json!({
                "groups": [{
                    "name": "🚀 节点选择",
                    "type": "select",
                    "selected": "HK-01",
                    "members": [
                        { "name": "HK-01", "rtt_ms": 35 },
                        { "name": "JP-01", "rtt_ms": 80 }
                    ]
                }]
            }),
            ..Default::default()
        };
        let mut st2 = st1.clone();
        st2.bytes_tx = 999_999_999;
        st2.bytes_rx = 888_888_888;
        st2.tx_bps = 12_000_000;
        st2.rx_bps = 50_000_000;
        st2.active_flows_tcp = 500;
        st2.active_flows_udp = 200;

        let c1 = VpnConfirmedSnapshot::from_status(&st1, 1);
        let c2 = VpnConfirmedSnapshot::from_status(&st2, 1);
        assert_eq!(c1, c2);

        let m1 = build_vpn_menu_model(true, false, false, Some(&c1), None, Lang::En, 1);
        let m2 = build_vpn_menu_model(true, false, false, Some(&c2), None, Lang::En, 1);
        assert_eq!(m1, m2, "volatile byte/flow counters must never diff menu");
        assert_eq!(m1.status_text, "VPN: System Proxy · Rule · HK-01");
        assert!(m1.sysproxy_checked);
        assert!(!m1.tun_checked);
        assert!(m1.stop_enabled);
        assert!(m1.probe_active_enabled);
        assert!(m1.open_enabled);
        match &m1.groups[0].layout {
            VpnGroupMembersLayout::Flat(ms) => {
                assert_eq!(ms[0].display_label, "HK-01 · 35 ms");
                assert_eq!(ms[1].display_label, "JP-01 · 80 ms");
            }
            _ => panic!("expected flat layout"),
        }

        // Probe delay update mutates member RTT labels cleanly while keeping identical structure.
        let mut c_probed = c1.clone();
        let mut delays = std::collections::BTreeMap::new();
        delays.insert("HK-01".to_string(), Some(22));
        delays.insert("JP-01".to_string(), Some(54));
        c_probed.apply_probe_delays(&delays);
        let m_probed =
            build_vpn_menu_model(true, false, false, Some(&c_probed), None, Lang::En, 1);
        assert_eq!(
            m1.groups[0].layout.raw_member_names(),
            m_probed.groups[0].layout.raw_member_names(),
            "probe delay update must preserve group structure for in-place text mutation"
        );
        match &m_probed.groups[0].layout {
            VpnGroupMembersLayout::Flat(ms) => {
                assert_eq!(ms[0].display_label, "HK-01 · 22 ms");
                assert_eq!(ms[1].display_label, "JP-01 · 54 ms");
            }
            _ => panic!("expected flat layout"),
        }

        // Language generation change must diff cleanly.
        let m_zh = build_vpn_menu_model(true, false, false, Some(&c1), None, Lang::ZhCn, 2);
        assert_ne!(m1, m_zh);
        assert_eq!(m_zh.status_text, "VPN：系统代理 · 规则模式 · HK-01");
        assert_eq!(m_zh.group_sub_text, "策略组");

        // Unsupported status disables controls and shows Unavailable.
        st1.apply_state = "unsupported".into();
        let c_unsup = VpnConfirmedSnapshot::from_status(&st1, 1);
        let m_unsup = build_vpn_menu_model(true, false, false, Some(&c_unsup), None, Lang::En, 1);
        assert!(!m_unsup.controls_enabled);
        assert_eq!(m_unsup.status_text, "VPN: Unavailable");
    }

    #[test]
    fn profiles_submenu_lists_auto_and_enabled_custom_profiles_with_active_checkmark() {
        let status = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: true,
            ..Default::default()
        };
        let subs = meshharbor_localapi::LocalVpnSubscriptionsView {
            active_subscription_id: "ext-hk".into(),
            auto_profile: Some(meshharbor_localapi::LocalVpnAutoProfileSummary {
                subscription_id: "auto".into(),
                label: "".into(),
                allowed: true,
                node_count: 8,
                ..Default::default()
            }),
            custom_subscriptions: vec![
                meshharbor_localapi::LocalVpnCustomSubscriptionSummary {
                    id: "ext-hk".into(),
                    name: "HK & SG Airport".into(),
                    url: "https://example.com/sub".into(),
                    enabled: true,
                    node_count: 42,
                    ..Default::default()
                },
                meshharbor_localapi::LocalVpnCustomSubscriptionSummary {
                    id: "ext-disabled".into(),
                    name: "Disabled Profile".into(),
                    url: "https://example.com/disabled".into(),
                    enabled: false,
                    node_count: 5,
                    ..Default::default()
                },
                meshharbor_localapi::LocalVpnCustomSubscriptionSummary {
                    id: "local-corp".into(),
                    name: "Corp Local".into(),
                    url: String::new(),
                    enabled: true,
                    node_count: 3,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let snap = VpnConfirmedSnapshot::from_status_with_profiles(&status, Some(&subs), None, 3);
        let model_en = build_vpn_menu_model(true, false, false, Some(&snap), None, Lang::En, 1);
        assert!(model_en.profiles_sub_enabled);
        assert!(model_en.profile_refresh_enabled);
        assert_eq!(model_en.profiles.len(), 3, "disabled custom profile must be excluded");
        assert_eq!(model_en.profiles[0].profile_id, "auto");
        assert_eq!(model_en.profiles[0].display_label, "MeshHarbor Auto");
        assert!(!model_en.profiles[0].is_active);
        assert_eq!(model_en.profiles[1].profile_id, "ext-hk");
        assert_eq!(model_en.profiles[1].display_label, "HK && SG Airport");
        assert!(model_en.profiles[1].is_active);
        assert_eq!(model_en.profiles[2].profile_id, "local-corp");
        assert!(!model_en.profiles[2].is_active);

        let model_zh = build_vpn_menu_model(true, false, false, Some(&snap), None, Lang::ZhCn, 2);
        assert_eq!(model_zh.profiles[0].display_label, "MeshHarbor 自动订阅");
    }

    #[test]
    fn decoupled_takeover_keeps_core_running_and_fast_ops_dispatch_cleanly() {
        let id = format_vpn_group_member_id(0x2a, 11);
        assert_eq!(id, "tray_vpn_grp:0000002a:0b");
        assert_eq!(parse_vpn_group_member_id(&id), Some((0x2a, 11)));
        assert_eq!(parse_vpn_group_member_id("tray_vpn_grp:empty"), None);

        let big_id = format_vpn_group_member_id(0x2a, 300);
        assert_eq!(parse_vpn_group_member_id(&big_id), Some((0x2a, 300)));

        let prof_id = format_vpn_profile_id(0x7, 2);
        assert_eq!(prof_id, "tray_vpn_prof:00000007:02");
        assert_eq!(parse_vpn_profile_id(&prof_id), Some((0x7, 2)));

        // System Proxy ON enables VPN in proxy mode + system_proxy=true + keep_core_running=true.
        let sp_on = build_vpn_sysproxy_req(true);
        assert_eq!(sp_on.enabled, Some(true));
        assert_eq!(sp_on.gateway_mode.as_deref(), Some("proxy"));
        assert_eq!(sp_on.system_proxy, Some(true));
        assert_eq!(sp_on.keep_core_running, Some(true));

        // System Proxy OFF disables system_proxy while keeping mixed-port core alive!
        let sp_off = build_vpn_sysproxy_req(false);
        assert_eq!(sp_off.enabled, Some(true));
        assert_eq!(sp_off.gateway_mode.as_deref(), Some("proxy"));
        assert_eq!(sp_off.system_proxy, Some(false));
        assert_eq!(sp_off.keep_core_running, Some(true));

        // TUN Mode ON activates tun mode + clears system_proxy + keep_core_running=true.
        let tun_on = build_vpn_tun_req(true);
        assert_eq!(tun_on.enabled, Some(true));
        assert_eq!(tun_on.gateway_mode.as_deref(), Some("tun"));
        assert_eq!(tun_on.system_proxy, Some(false));
        assert_eq!(tun_on.keep_core_running, Some(true));

        // TUN Mode OFF drops back to local mixed-port core (`keep_core_running: true`).
        let tun_off = build_vpn_tun_req(false);
        assert_eq!(tun_off.enabled, Some(true));
        assert_eq!(tun_off.gateway_mode.as_deref(), Some("proxy"));
        assert_eq!(tun_off.system_proxy, Some(false));
        assert_eq!(tun_off.keep_core_running, Some(true));

        // Explicit Stop VPN shuts down the core (`keep_core_running: false`).
        let stop_req = build_vpn_stop_req();
        assert_eq!(stop_req.enabled, Some(false));
        assert_eq!(stop_req.gateway_mode.as_deref(), Some("off"));
        assert_eq!(stop_req.system_proxy, Some(false));
        assert_eq!(stop_req.keep_core_running, Some(false));

        // Fast-path mode, member, probe, and profile dispatch checks.
        let status = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: true,
            groups: serde_json::json!({
                "groups": [
                    {
                        "name": "🚀 节点选择",
                        "type": "select",
                        "selected": "HK-01",
                        "members": [{ "name": "HK-01" }, { "name": "JP-01" }]
                    },
                    {
                        "name": "OpenAI",
                        "type": "select",
                        "selected": "US-01",
                        "members": [{ "name": "US-01" }, { "name": "SG-01" }]
                    }
                ]
            }),
            ..Default::default()
        };
        let subs = meshharbor_localapi::LocalVpnSubscriptionsView {
            active_subscription_id: "auto".into(),
            custom_subscriptions: vec![meshharbor_localapi::LocalVpnCustomSubscriptionSummary {
                id: "ext-1".into(),
                name: "Backup".into(),
                url: "https://example.com/sub".into(),
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        };

        let mut st = VpnTrayState {
            group_gen: 5,
            profile_gen: 9,
            last_confirmed: Some(VpnConfirmedSnapshot::from_status_with_profiles(
                &status,
                Some(&subs),
                None,
                1,
            )),
            ..Default::default()
        };
        let slot_sg = format_vpn_group_member_id(5, 3);
        st.group_slots.insert(
            slot_sg.clone(),
            VpnGroupSlotEntry {
                auth_epoch: 1,
                group_gen: 5,
                raw_group: "OpenAI".into(),
                raw_member: "SG-01".into(),
            },
        );
        let slot_ext = format_vpn_profile_id(9, 1);
        st.profile_slots.insert(
            slot_ext.clone(),
            VpnProfileSlotEntry {
                auth_epoch: 1,
                profile_gen: 9,
                profile_id: "ext-1".into(),
            },
        );

        // Mode switch uses fast-path VpnTrayWriteOp::SetMode (no-op on same mode).
        assert_eq!(prepare_vpn_mode_op(&st, "rule"), None);
        assert_eq!(
            prepare_vpn_mode_op(&st, "global"),
            Some(VpnTrayWriteOp::SetMode("global".into()))
        );

        // Secondary group member switch uses fast-path VpnTrayWriteOp::SelectMember.
        assert_eq!(
            prepare_vpn_group_member_op(&st, 1, &slot_sg),
            Some(VpnTrayWriteOp::SelectMember {
                group: "OpenAI".into(),
                member: "SG-01".into(),
            })
        );
        // Stale epoch is rejected fail-closed.
        assert_eq!(prepare_vpn_group_member_op(&st, 2, &slot_sg), None);

        // Profile switch & refresh dispatch cleanly.
        assert_eq!(
            prepare_vpn_profile_select_op(&st, 1, &slot_ext),
            Some(VpnTrayWriteOp::SelectProfile("ext-1".into()))
        );
        assert_eq!(
            prepare_vpn_profile_refresh_op(&st),
            Some(VpnTrayWriteOp::SyncProfile(Some("auto".into())))
        );

        // Test Active Group targets primary group (`🚀 节点选择`).
        assert_eq!(
            prepare_vpn_probe_active_op(&st),
            Some(VpnTrayWriteOp::ProbeGroup {
                group: "🚀 节点选择".into(),
            })
        );

        // Stop VPN dispatches explicit shutdown request.
        assert_eq!(
            prepare_vpn_stop_op(&st),
            Some(VpnTrayWriteOp::Apply(Box::new(build_vpn_stop_req())))
        );

        assert_eq!(normalize_vpn_gateway_mode("router_mix"), "router_mix");
        assert_eq!(normalize_vpn_gateway_mode("ROUTER-MIX"), "router_mix");
    }

    #[test]
    fn vpn_failed_start_stays_unchecked_and_sysproxy_and_tun_are_always_directly_switchable() {
        // P1-13: configured proxy mode that failed to start (`running = false`)
        // must NOT report checked, and keeps failure visible persistently.
        let failed = meshharbor_localapi::LocalVpnStatus {
            running: false,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: true,
            apply_state: "failed".into(),
            apply_error: Some("address already in use".into()),
            ..Default::default()
        };
        let snap_failed = VpnConfirmedSnapshot::from_status(&failed, 1);
        assert!(!snap_failed.enabled, "failed start must not report enabled");
        assert!(!snap_failed.system_proxy_enabled);
        assert!(!snap_failed.tun_enabled());
        assert!(snap_failed.configured_failed_error.is_some());
        let model_failed =
            build_vpn_menu_model(true, false, false, Some(&snap_failed), None, Lang::En, 1);
        assert!(!model_failed.sysproxy_checked);
        assert!(!model_failed.tun_checked);
        assert!(model_failed.controls_enabled);
        assert!(!model_failed.stop_enabled);
        assert!(model_failed.status_text.starts_with("VPN: Error"));

        // Off state: both System Proxy and TUN Mode are unchecked yet directly clickable.
        let off = meshharbor_localapi::LocalVpnStatus {
            running: false,
            gateway_mode: "off".into(),
            route_mode: "rule".into(),
            ..Default::default()
        };
        let snap_off = VpnConfirmedSnapshot::from_status(&off, 1);
        let model_off =
            build_vpn_menu_model(true, false, false, Some(&snap_off), None, Lang::En, 1);
        assert!(model_off.controls_enabled);
        assert!(!model_off.sysproxy_checked);
        assert!(!model_off.tun_checked);
        assert!(!model_off.stop_enabled);
        assert_eq!(model_off.status_text, "VPN: OFF");

        // TUN running: TUN checked, System Proxy unchecked, controls remain enabled for 1-click switch.
        let tun_running = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "tun".into(),
            route_mode: "rule".into(),
            ..Default::default()
        };
        let snap_tun = VpnConfirmedSnapshot::from_status(&tun_running, 1);
        assert!(snap_tun.enabled);
        assert!(snap_tun.tun_enabled());
        assert!(!snap_tun.system_proxy_enabled);
        let model_tun =
            build_vpn_menu_model(true, false, false, Some(&snap_tun), None, Lang::En, 1);
        assert!(model_tun.controls_enabled);
        assert!(model_tun.tun_checked);
        assert!(!model_tun.sysproxy_checked);
        assert!(model_tun.stop_enabled);
        assert_eq!(model_tun.status_text, "VPN: TUN · Rule");

        // Local proxy running without OS system proxy: neither switch checked, Stop VPN enabled, status clarifies Local Proxy.
        let local_proxy = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: false,
            ..Default::default()
        };
        let snap_local = VpnConfirmedSnapshot::from_status(&local_proxy, 1);
        let model_local =
            build_vpn_menu_model(true, false, false, Some(&snap_local), None, Lang::En, 1);
        assert!(model_local.controls_enabled);
        assert!(!model_local.sysproxy_checked);
        assert!(!model_local.tun_checked);
        assert!(model_local.stop_enabled);
        assert_eq!(model_local.status_text, "VPN: Local Proxy · Rule");
    }

    #[test]
    fn vpn_busy_guard_releases_flag_on_drop_and_retry_backoff_is_bounded_p1_19_p1_20() {
        {
            let mut st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.op_gen = st.op_gen.saturating_add(1);
            st.write_in_flight = true;
            let op_gen = st.op_gen;
            drop(st);
            let guard = VpnWriteBusyGuard::new(op_gen);
            drop(guard);
        }
        let st = VPN_TRAY_STATE.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!st.write_in_flight, "RAII Drop guard must release busy flag");
        drop(st);

        assert_eq!(tray_retry_backoff(0), std::time::Duration::from_secs(2));
        assert_eq!(tray_retry_backoff(1), std::time::Duration::from_secs(4));
        assert_eq!(tray_retry_backoff(99), std::time::Duration::from_secs(30));
    }

    #[test]
    fn route_mode_prioritizes_global_in_global_mode_hides_in_rule_and_displays_direct_in_direct() {
        let base_groups = serde_json::json!({
            "groups": [
                {
                    "name": "OpenAI",
                    "type": "select",
                    "selected": "US-01",
                    "members": [{ "name": "US-01" }]
                },
                {
                    "name": "🚀 节点选择",
                    "type": "select",
                    "selected": "HK-01",
                    "members": [{ "name": "HK-01" }, { "name": "JP-01" }]
                },
                {
                    "name": "GLOBAL",
                    "type": "select",
                    "selected": "JP-01",
                    "members": [{ "name": "HK-01" }, { "name": "JP-01" }, { "name": "DIRECT" }]
                }
            ]
        });

        // Rule mode: hide GLOBAL, prioritize 🚀 节点选择
        let rule_status = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: true,
            groups: base_groups.clone(),
            ..Default::default()
        };
        let snap_rule = VpnConfirmedSnapshot::from_status(&rule_status, 1);
        assert_eq!(snap_rule.active_group_name(), Some("🚀 节点选择"));
        let model_rule =
            build_vpn_menu_model(true, false, false, Some(&snap_rule), None, Lang::En, 1);
        assert_eq!(model_rule.status_text, "VPN: System Proxy · Rule · HK-01");
        assert!(
            model_rule.groups.iter().all(|g| g.raw_name != "GLOBAL"),
            "Rule mode must hide GLOBAL group"
        );
        assert_eq!(model_rule.groups[0].raw_name, "🚀 节点选择");

        // Global mode: pin GLOBAL first and use GLOBAL's selected target
        let mut global_status = rule_status.clone();
        global_status.route_mode = "global".into();
        let snap_global = VpnConfirmedSnapshot::from_status(&global_status, 1);
        assert_eq!(snap_global.active_group_name(), Some("GLOBAL"));
        let model_global =
            build_vpn_menu_model(true, false, false, Some(&snap_global), None, Lang::En, 1);
        assert_eq!(model_global.status_text, "VPN: System Proxy · Global · JP-01");
        assert_eq!(model_global.groups[0].raw_name, "GLOBAL");

        // Direct mode: display Direct without stale proxy target and hide GLOBAL
        let mut direct_status = rule_status;
        direct_status.route_mode = "direct".into();
        let snap_direct = VpnConfirmedSnapshot::from_status(&direct_status, 1);
        assert_eq!(snap_direct.active_group_name(), None);
        assert_eq!(snap_direct.active_target.as_deref(), Some("Direct"));
        let model_direct =
            build_vpn_menu_model(true, false, false, Some(&snap_direct), None, Lang::En, 1);
        assert_eq!(model_direct.status_text, "VPN: System Proxy · Direct");
        assert!(!model_direct.probe_active_enabled);
        assert!(model_direct.groups.iter().all(|g| g.raw_name != "GLOBAL"));
    }

    #[test]
    fn global_mode_without_global_group_returns_unavailable_without_rule_fallback() {
        let rule_only_groups = serde_json::json!({
            "groups": [
                {
                    "name": "🚀 节点选择",
                    "type": "select",
                    "selected": "HK-01",
                    "members": [{ "name": "HK-01" }, { "name": "JP-01" }]
                },
                {
                    "name": "OpenAI",
                    "type": "select",
                    "selected": "US-01",
                    "members": [{ "name": "US-01" }]
                }
            ]
        });

        let status = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "global".into(),
            system_proxy_enabled: true,
            active_paths: vec![meshharbor_localapi::LocalVpnActivePath {
                target: "HK-01".into(),
                ..Default::default()
            }],
            groups: rule_only_groups,
            ..Default::default()
        };

        let snap = VpnConfirmedSnapshot::from_status(&status, 1);
        assert_eq!(
            snap.active_group(),
            None,
            "Global mode must NEVER substitute 🚀 节点选择 when GLOBAL is unavailable"
        );
        assert_eq!(snap.active_group_name(), None);
        assert_eq!(snap.active_target, None);

        let model_en = build_vpn_menu_model(true, false, false, Some(&snap), None, Lang::En, 1);
        assert!(
            model_en.groups.is_empty(),
            "Global mode without GLOBAL must not expose Rule-mode groups"
        );
        assert_eq!(model_en.empty_groups_text, "Global group unavailable");
        assert!(!model_en.probe_active_enabled);
        assert_eq!(model_en.status_text, "VPN: System Proxy · Global");

        let model_zh = build_vpn_menu_model(true, false, false, Some(&snap), None, Lang::ZhCn, 2);
        assert_eq!(model_zh.empty_groups_text, "全局策略组不可用");

        // Defense-in-depth: clicking a stale Rule group slot or probing while in global mode is rejected.
        let mut st = VpnTrayState {
            group_gen: 7,
            last_confirmed: Some(snap),
            ..Default::default()
        };
        let rule_slot = format_vpn_group_member_id(7, 0);
        st.group_slots.insert(
            rule_slot.clone(),
            VpnGroupSlotEntry {
                auth_epoch: 1,
                group_gen: 7,
                raw_group: "🚀 节点选择".into(),
                raw_member: "JP-01".into(),
            },
        );
        assert_eq!(prepare_vpn_probe_active_op(&st), None);
        assert_eq!(prepare_vpn_group_member_op(&st, 1, &rule_slot), None);
    }

    #[test]
    fn groups_stale_disables_proxy_member_selection_and_indicates_stale_status() {
        let status = meshharbor_localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_enabled: true,
            groups_stale: true,
            groups: serde_json::json!({
                "groups": [
                    {
                        "name": "🚀 节点选择",
                        "type": "select",
                        "selected": "HK-01",
                        "members": [{ "name": "HK-01" }, { "name": "JP-01" }]
                    }
                ]
            }),
            ..Default::default()
        };

        let snap = VpnConfirmedSnapshot::from_status(&status, 1);
        assert!(snap.groups_stale);

        let model_en = build_vpn_menu_model(true, false, false, Some(&snap), None, Lang::En, 1);
        assert!(model_en.groups_stale);
        assert!(model_en.controls_enabled);
        assert!(
            !model_en.group_selection_enabled,
            "groups_stale=true must disable proxy member selection items"
        );
        assert!(
            !model_en.probe_active_enabled,
            "groups_stale=true must disable active-group probe action"
        );
        assert!(
            model_en.group_sub_text.contains("Stale"),
            "Proxy Groups submenu must indicate stale status: {}",
            model_en.group_sub_text
        );
        assert!(
            model_en.status_text.contains("Stale"),
            "Status row must indicate stale status: {}",
            model_en.status_text
        );

        let model_zh = build_vpn_menu_model(true, false, false, Some(&snap), None, Lang::ZhCn, 2);
        assert!(model_zh.group_sub_text.contains("已过期"));
        assert!(model_zh.status_text.contains("过期"));

        // Even if a click event races menu disabling, prepare_* rejects mutations on stale groups.
        let mut st = VpnTrayState {
            group_gen: 11,
            last_confirmed: Some(snap),
            ..Default::default()
        };
        let slot_jp = format_vpn_group_member_id(11, 1);
        st.group_slots.insert(
            slot_jp.clone(),
            VpnGroupSlotEntry {
                auth_epoch: 1,
                group_gen: 11,
                raw_group: "🚀 节点选择".into(),
                raw_member: "JP-01".into(),
            },
        );
        assert_eq!(prepare_vpn_group_member_op(&st, 1, &slot_jp), None);
        assert_eq!(prepare_vpn_probe_active_op(&st), None);
    }

    #[test]
    fn diff_member_fields_updates_only_changed_fields() {
        // Identical member -> zero setters issued.
        let same = diff_member_fields(
            false,
            "HK-01 · 32 ms",
            true,
            true,
            "HK-01 · 32 ms",
            true,
            true,
        );
        assert_eq!(
            same,
            MemberFieldDiff {
                update_label: false,
                update_enabled: false,
                update_checked: false,
            }
        );

        // Single latency change -> ONLY label updates; enabled & checked untouched.
        let latency = diff_member_fields(
            false,
            "HK-01 · 32 ms",
            true,
            false,
            "HK-01 · 48 ms",
            true,
            false,
        );
        assert_eq!(
            latency,
            MemberFieldDiff {
                update_label: true,
                update_enabled: false,
                update_checked: false,
            }
        );

        // Selection change -> ONLY checked updates.
        let sel = diff_member_fields(
            false,
            "HK-01 · 48 ms",
            true,
            false,
            "HK-01 · 48 ms",
            true,
            true,
        );
        assert_eq!(
            sel,
            MemberFieldDiff {
                update_label: false,
                update_enabled: false,
                update_checked: true,
            }
        );

        // Forced sync -> all fields update.
        let forced = diff_member_fields(true, "HK-01", true, true, "HK-01", true, true);
        assert_eq!(
            forced,
            MemberFieldDiff {
                update_label: true,
                update_enabled: true,
                update_checked: true,
            }
        );
    }

    #[test]
    fn poll_commit_rejects_stale_op_gen_after_confirmed_write_n_p1_10() {
        // Poll started at op_gen 5; no write ran -> allowed.
        assert!(can_commit_vpn_poll_result(false, 5, 5));
        // Write currently in flight -> rejected.
        assert!(!can_commit_vpn_poll_result(true, 6, 5));
        // Write completed and cleared write_in_flight, leaving op_gen at 6 -> stale poll from 5 rejected!
        assert!(!can_commit_vpn_poll_result(false, 6, 5));
    }
}
