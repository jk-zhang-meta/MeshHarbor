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

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, Runtime};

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
    crate::commands::wake_consent_watch();
}

/// Wake idle-backed-off tray watchers immediately when the operator reveals the
/// main window so menu state and UI stay tightly synced.
pub(crate) fn wake_on_main_window_show() {
    ACCOUNT_WATCH_WAKE.notify_one();
    RECORD_WATCH_WAKE.notify_one();
    KEEP_BUSY_WATCH_WAKE.notify_one();
    crate::commands::wake_consent_watch();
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
/// `REAUTH_REQUIRED`, and uses an adaptive 15 s cadence while OFF and hidden
/// in the tray (3 s when active or window visible).
fn spawn_keep_busy_watch<R: Runtime>(item: MenuItem<R>) {
    tauri::async_runtime::spawn(async move {
        let mut shown: Option<(String, bool)> = None;
        loop {
            let account_state = TRAY_ACCOUNT_STATE.load(Ordering::Acquire);
            let signing_out = crate::commands::is_sign_out_in_progress();
            let allowed = keep_busy_poll_allowed(account_state, signing_out);
            let answer = if allowed {
                crate::localapi_pool::with_client(|c| Box::pin(c.keep_busy_status()))
                    .await
                    .ok()
            } else {
                None
            };
            let allowed_after = keep_busy_poll_allowed(
                TRAY_ACCOUNT_STATE.load(Ordering::Acquire),
                crate::commands::is_sign_out_in_progress(),
            );
            let effective = if allowed_after { answer } else { None };
            let labels = keep_busy_labels_in(effective.as_ref(), tray_i18n::current_lang());
            if shown.as_ref() != Some(&labels) {
                let _ = item.set_text(&labels.0);
                let _ = item.set_enabled(labels.1);
                if let Some(s) = effective.as_ref()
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
            let active_now = effective.as_ref().is_some_and(|s| s.on);
            let sleep_secs = if active_now || !crate::is_main_window_hidden() {
                3
            } else {
                15
            };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {}
                _ = KEEP_BUSY_WATCH_WAKE.notified() => {}
            }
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

/// Is the Windows taskbar dark? Read each time the tray refreshes, so a
/// theme switch shows within a poll. `SystemUsesLightTheme` = 0 is dark; an
/// absent value is a Windows 10 before 1903, whose taskbar is always dark.
#[cfg(target_os = "windows")]
fn taskbar_dark() -> bool {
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

fn tray_look(recording: bool) -> (tauri::image::Image<'static>, bool) {
    tray_look_for(recording, taskbar_dark())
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
            applied |= set_tray_look(app, &tray, id == CONFIG_TRAY_ID, want);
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
            let sleep_secs = if now_recording || !crate::is_main_window_hidden() {
                3
            } else {
                10
            };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {}
                _ = RECORD_WATCH_WAKE.notified() => {}
            }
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
) -> bool {
    let (icon, template) = if configured || recording {
        tray_look(recording)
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
            show_window(&app, "/recordings");
            if let Some(window) = app.get_webview_window("main") {
                let text = serde_json::to_string(&wire_error).unwrap_or_else(|_| "\"\"".into());
                let _ = window.eval(format!(
                    "window.MeshHarborRecordings && window.MeshHarborRecordings.showError({text})"
                ));
            }
        }
        RECORD_WATCH_WAKE.notify_one();
    });
}

/// Show + focus the main window and route the SPA to `path` (a hash-router
/// path like `/overview`). The router treats an unknown hash as `/overview`,
/// so a stale path can't strand the window on a blank page.
fn show_window<R: Runtime>(app: &AppHandle<R>, path: &str) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        crate::show_webview_window(&window);
        // Navigate (no-op when already on the same path).
        let _ = window.eval(format!("window.location.hash = '#{path}'"));
        let _ = window.set_focus();
    }
}

/// Raise and focus the main desktop window without altering its current route
/// (used when browser launch fails during a tray-initiated account switch so
/// the sidebar's verification code + copyable manual URL is immediately visible).
fn raise_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        crate::show_webview_window(&window);
        let _ = window.set_focus();
    }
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

/// S7 — resolve the server origin OFF the menu thread (config load +
/// service-flavour probe spawn), then open the web window ON the main
/// thread (window creation is main-thread-only on Windows).
fn open_meshharbor_web<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = async {
            let active_device_id = crate::commands::ensure_personal_web_access_live().await?;
            let server = crate::commands::server_origin().await?;
            crate::commands::open_authenticated_web(
                &app,
                &server,
                active_device_id.as_deref(),
                meshharbor_node_core::user_session::WebTarget::Dashboard,
            )
            .await
            .map(|_| ())
        }
        .await;
        if let Err(error) = result {
            report_ui_error_for("open_admin_console", error);
        }
    });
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

/// Poll `LocalAPI::UpdateStatus` every 30 s over the pooled LocalAPI (zero
/// network I/O) so when the daemon silently pre-downloads a verified update in
/// the background, the tray item gently advertises `"Update Ready (x.y.z) — Install"`.
fn spawn_update_watch<R: Runtime>(item: MenuItem<R>) {
    tauri::async_runtime::spawn(async move {
        let mut shown: Option<String> = None;
        loop {
            let answer = crate::localapi_pool::with_client(|c| Box::pin(c.update_status()))
                .await
                .ok();
            let label = update_menu_label(answer.as_ref(), tray_i18n::current_lang());
            if shown.as_deref() != Some(label.as_str()) {
                let _ = item.set_text(&label);
                shown = Some(label);
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                _ = UPDATE_WATCH_WAKE.notified() => {}
            }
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
        if let Some(window) = handle.get_webview_window("main") {
            let json = payload.to_string();
            let _ = window.unminimize();
            crate::show_webview_window(&window);
            let _ = window.eval(format!(
                "window.__meshharbor_check_update_result = {json}; window.dispatchEvent(new Event('meshharbor-update-check'))"
            ));
            let _ = window.set_focus();
        }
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
                if epoch_now != epoch {
                    continue;
                }
                // Park completely when gated off (signed out / guest / reauth).
                GPU_WATCH_WAKE.notified().await;
                continue;
            }
            let sleep_secs = if let Some(page) = fetched {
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
                    30
                } else {
                    GPU_HOSTS_CONFIRMED_EMPTY.store(true, Ordering::Release);
                    if inserted {
                        let _ = menu.remove(&item);
                        inserted = false;
                        last_label = None;
                    }
                    300
                }
            } else {
                // Transient fetch failure: keep existing tray state and retry in 30 s.
                30
            };
            if epoch_now != epoch {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {}
                _ = GPU_WATCH_WAKE.notified() => {}
            }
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
            let sleep_secs = if GPU_HOSTS_CONFIRMED_EMPTY.load(Ordering::Acquire) {
                60
            } else {
                15
            };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {}
                _ = GPU_ALERT_WATCH_WAKE.notified() => {}
            }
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
    raise_main_window(app);
    let _ = app.emit("meshharbor:open-manage-profiles", ());
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.eval(
            "window.MeshHarbor && window.MeshHarbor.openManageProfiles ? window.MeshHarbor.openManageProfiles() : (window.location.hash = '#/settings')",
        );
    }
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
                    let daemon_invites =
                        crate::localapi_pool::opt_non_transport(c.invitations_list().await)?
                            .map(crate::commands::invitations_from_localapi);
                    let daemon_profiles = crate::localapi_pool::opt_non_transport(
                        crate::commands::load_profiles_state_from_client(c).await,
                    )?
                    .map(|(_, _, items)| items);
                    Ok((node, peers, daemon_invites, daemon_profiles))
                })
            })
            .await
            .ok();

            let (node, peers, daemon_invites, saved_profiles) = match live_bundle {
                Some((node, peers, daemon_invites, daemon_profiles)) => {
                    crate::commands::record_live_service_state(&node);
                    let saved = match daemon_profiles {
                        Some(items) => items,
                        None => crate::commands::cmd_profiles_list()
                            .await
                            .unwrap_or_default(),
                    };
                    (Some(node), peers, daemon_invites, saved)
                }
                None => {
                    crate::commands::invalidate_live_service_on_disconnect();
                    let saved = crate::commands::cmd_profiles_list()
                        .await
                        .unwrap_or_default();
                    (None, Vec::new(), None, saved)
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
            }

            // Detect external identity or mode changes (CLI login/logout/join/leave,
            // token revocation, or replacement daemon confirmation) and broadcast
            // `meshharbor:auth-changed` to the main window.
            let reload_cleared =
                crate::commands::reconcile_reload_pending_with_daemon(node.as_ref());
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
                    if let Ok(existing) = accounts.items() {
                        for item in existing {
                            let _ = accounts.remove(&item);
                        }
                    }
                    if view.profiles.is_empty() {
                        if let Ok(empty_row) = MenuItem::with_id(
                            &app,
                            "prof:none",
                            tray_i18n::no_saved_accounts(lang),
                            false,
                            None::<&str>,
                        ) {
                            let _ = accounts.append(&empty_row);
                        }
                    } else {
                        for row in &view.profiles {
                            if let Ok(item) = MenuItem::with_id(
                                &app,
                                format!("{PROFILE_ITEM_PREFIX}{}", row.profile_id),
                                &row.label,
                                row.enabled,
                                None::<&str>,
                            ) {
                                let _ = accounts.append(&item);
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
                    ) {
                        let _ = accounts.append(&add_item);
                    }
                    if let Ok(manage_item) = MenuItem::with_id(
                        &app,
                        MANAGE_PROFILES_ITEM_ID,
                        tray_i18n::manage_profiles_ellipsis(lang),
                        view.manage_profiles_enabled,
                        None::<&str>,
                    ) {
                        let _ = accounts.append(&manage_item);
                    }
                }

                if shown.as_ref().map(|s| &s.invitations) != Some(&view.invitations) || lang_changed
                {
                    if let Ok(items) = invites.items() {
                        for item in items {
                            let _ = invites.remove(&item);
                        }
                    }
                    for (id, label) in &view.invitations {
                        if let Ok(item) = MenuItem::with_id(
                            &app,
                            format!("{INVITE_ITEM_PREFIX}{id}"),
                            label,
                            true,
                            None::<&str>,
                        ) {
                            let _ = invites.append(&item);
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
                    {
                        let _ = invites.append(&item);
                    }
                }
                if shown.as_ref().map(|s| &s.devices) != Some(&view.devices) || lang_changed {
                    if let Ok(items) = devices.items() {
                        for item in items {
                            let _ = devices.remove(&item);
                        }
                    }
                    if view.devices.is_empty()
                        && let Ok(none) = MenuItem::with_id(
                            &app,
                            "dev:none",
                            tray_i18n::no_devices_yet(lang),
                            false,
                            None::<&str>,
                        )
                    {
                        let _ = devices.append(&none);
                    }
                    for (i, label) in view.devices.iter().enumerate() {
                        if let Ok(item) = MenuItem::with_id(
                            &app,
                            format!("{DEVICE_ITEM_PREFIX}{i}"),
                            label,
                            true,
                            None::<&str>,
                        ) {
                            let _ = devices.append(&item);
                        }
                    }
                }
                shown = Some(view);
                shown_lang = Some(lang);
            }
            let busy = LOGIN_UI.lock().unwrap_or_else(|e| e.into_inner()).busy
                || crate::commands::active_auth_operation().is_some();
            let sleep_secs = if busy {
                1
            } else if !crate::is_main_window_hidden() || crate::commands::is_reload_pending() {
                4
            } else {
                10
            };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(sleep_secs)) => {}
                _ = ACCOUNT_WATCH_WAKE.notified() => {}
            }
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
