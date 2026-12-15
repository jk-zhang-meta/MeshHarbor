// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
// Clippy's `doc_lazy_continuation` / `doc_list_item_indent` lints flag
// rustdoc indentation we wrote for prose continuation lines (slash-
// separated menu items, signatures). The intent is plain English
// rather than nested markdown lists; silencing avoids reformatting
// every module-level doc-comment in the crate.
#![allow(clippy::doc_lazy_continuation, clippy::doc_overindented_list_items)]

//! MeshHarbor desktop (`meshharbor-desktop`) — the node stack's control
//! surface. Tauri 2, lives in the system tray, one window with a
//! sidebar SPA (`src/front/`): Overview / Devices / Tunnels /
//! Settings / Onboarding + the remote-control consent modal.
//!
//! Architecture:
//! - The desktop app is a **thin client**: live node/peer/flow/route
//!   state comes from the running daemon over the LocalAPI
//!   (`meshharbor_localapi::Client`); consent decisions go the same
//!   way (P2b — the daemon owns the profile-correct sentinel dir).
//! - Enrollment goes through `meshharbor_node_core::enrollment::enroll` as a
//!   direct lib call (no subprocess).
//! - Service control / self-update shell out to the daemon CLI
//!   (`meshharbord service install`, `meshharbord self-update`).
//! - Closing the window HIDES it (close-to-hide below) — the tray icon
//!   and the consent watcher must outlive the window, since surfacing
//!   consent prompts is this app's safety-relevant job.
//!
//! See `agents/meshharbor-desktop/Cargo.toml` for the dep wiring (the
//! package keeps its historical name; the output binary is
//! `meshharbor-desktop` since P3d).

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod account_window;
mod commands;
mod companion_hello;
mod desktop_log;
mod editor;
mod error_map;
mod first_run;
mod globe_url;
mod localapi_pool;
mod panels;
#[cfg(target_os = "linux")]
mod pin;
mod pmtiles_proxy;
mod singleton;
mod tray;
mod tray_i18n;
mod user_account;
mod web_proxy;

use tauri::Manager;

fn main() {
    // #2286 — FIRST, before GTK starts and before any thread exists: on GNOME
    // the companion runs under Xwayland, the only way its banner can sit at
    // the top of the screen there.
    #[cfg(target_os = "linux")]
    pin::prefer_x11();
    // Self-heal per-user Windows config dir ACL if locked by 0.7.0 before any
    // config or desktop-state read happens.
    #[cfg(windows)]
    if let Ok(default_cfg) = meshharbor_node_core::config::default_config_path() {
        let _ = meshharbor_node_core::config::heal_windows_per_user_config_acl_if_needed(
            &default_cfg,
        );
    }
    // FR-135 — the device's proxy opt-in, where this user can read the device config; then the
    // web views follow the same choice as the HTTP clients. Before any thread exists.
    meshharbor_node_core::http_client::read_device_opt_in();
    #[cfg(target_os = "windows")]
    web_proxy::before_any_webview();

    // Lightweight logging (the agent has its own persistent rolling log;
    // this one is for companion-side issues — a failed enrollment HTTP call,
    // a refresh the daemon refused). FR-84 D1: stderr PLUS a small
    // size-capped file under the per-user data dir, because a tray app's
    // stderr is read by nobody and the errors it swallowed were invisible.
    let log_path = desktop_log::init();
    match &log_path {
        Some(p) => tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            log = %p.display(),
            "meshharbor-desktop starting"
        ),
        None => tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            "meshharbor-desktop starting (no data dir — stderr only)"
        ),
    }

    // FR-84 D6 — the FIRST process reads its own argv too (before D6 only
    // the single-instance callback below did), and the per-user state says
    // whether this person has been through the Welcome tour. A login start
    // for someone who switched it off ends here, before any window or tray.
    let argv: Vec<String> = std::env::args().collect();
    let launch = first_run::parse_launch_args(&argv);
    let state = meshharbor_node_core::desktop_state::load();
    let action = first_run::decide_startup(&launch, state.first_run_done, state.autostart_opt_out);
    tracing::info!(
        ?launch,
        ?action,
        first_run_done = state.first_run_done,
        "startup"
    );
    if action == first_run::StartupAction::Exit {
        return;
    }
    let show_view = match &action {
        first_run::StartupAction::Show(view) => Some(view.clone()),
        _ => None,
    };
    first_run::set_launch_view(show_view.clone());

    // T11 — replace an older running companion (or stale per-user tray when
    // launching from Program Files) before single-instance lock acquisition.
    singleton::prepare_takeover(env!("CARGO_PKG_VERSION"));

    tauri::Builder::default()
        .manage(account_window::CenterPolicy::default())
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // T11 — graceful version handover: if a strictly newer companion
            // forwarded `--handover-version=<ver>`, release our instance record,
            // send CompanionBye, and exit immediately so it can take over.
            if meshharbor_node_core::companion_handover::should_yield_to_handover_arg(
                env!("CARGO_PKG_VERSION"),
                &args,
            ) {
                tracing::info!(
                    own_version = env!("CARGO_PKG_VERSION"),
                    ?args,
                    "yielding to newer companion version via single-instance handover"
                );
                companion_hello::notify_bye_and_exit(app);
                return;
            }
            // Second invocation: focus the existing window instead
            // of starting a new tray. Prevents "10 trays running"
            // when an operator double-clicks the launcher.
            //
            // FR-84 D6 — what the forwarded launch asked for decides: a
            // login start (`--autostart`) never pops the window of a
            // companion that is already up; `--first-run` opens the tour (or
            // the Overview once it is done); `--view=<name>` routes there.
            let launch = first_run::parse_launch_args(&args);
            let done = meshharbor_node_core::desktop_state::load().first_run_done;
            let view = match first_run::decide_second_instance(&launch, done) {
                first_run::SecondLaunch::Ignore => return,
                first_run::SecondLaunch::Show => None,
                first_run::SecondLaunch::ShowView(view) => Some(view),
            };
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                show_webview_window(&window);
                // The name is whitelisted to ascii-alphanumeric by the parser
                // before it goes near eval; the router maps anything unknown
                // to Overview.
                if let Some(view) = view {
                    let _ = window.eval(format!("window.location.hash = '#/{view}'"));
                }
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::cmd_status,
            commands::cmd_account_state,
            commands::cmd_profiles_list,
            commands::cmd_profile_switch,
            commands::cmd_profile_delete,
            commands::cmd_ui_appearance_get,
            commands::cmd_ui_appearance_set,
            commands::cmd_default_server_get,
            commands::cmd_default_server_set,
            commands::cmd_sign_out,
            commands::cmd_switch_account_start,
            commands::cmd_switch_account_wait,
            commands::cmd_device_view,
            commands::cmd_ping,
            commands::cmd_enroll,
            commands::cmd_login_start,
            commands::cmd_join_preview,
            commands::cmd_join,
            commands::cmd_invitations,
            commands::cmd_invite_features,
            commands::cmd_leave,
            commands::cmd_login_wait,
            commands::cmd_system_grant_state,
            commands::cmd_grant_system,
            commands::cmd_login_cancel,
            commands::cmd_re_enroll,
            commands::cmd_set_device_name,
            commands::cmd_default_device_name,
            commands::cmd_update_status,
            commands::cmd_check_update,
            commands::cmd_apply_update,
            commands::cmd_service_install,
            commands::cmd_service_start,
            commands::cmd_retire_stale_primary,
            commands::cmd_service_uninstall,
            commands::cmd_service_status,
            // FR-84 D3 — Apply now.
            commands::cmd_restart_daemon,
            commands::cmd_restart_wait,
            commands::cmd_permissions,
            commands::cmd_request_permission,
            commands::cmd_open_log_dir,
            commands::cmd_open_config_dir,
            commands::cmd_consent_approve,
            commands::cmd_consent_deny,
            commands::cmd_get_pending_consents,
            commands::cmd_rc_sessions,
            commands::cmd_rc_disconnect,
            commands::cmd_tunnels_view,
            commands::cmd_route_add,
            commands::cmd_route_update,
            commands::cmd_route_remove,
            commands::cmd_route_set_enabled,
            commands::cmd_config_cleanup,
            commands::cmd_config_entries,
            commands::cmd_config_set,
            commands::cmd_encoder_caps,
            commands::cmd_files_dir_view,
            commands::cmd_pick_files_dir,
            commands::cmd_files_dir_default,
            commands::cmd_open_files_dir,
            commands::cmd_tail_log,
            commands::cmd_open_remote,
            commands::cmd_open_meshharbor,
            commands::cmd_open_account,
            commands::open_network_globe,
            pmtiles_proxy::cmd_pmtiles_range,
            // FR-85 — the Recordings view.
            commands::cmd_recordings_view,
            commands::cmd_record_start,
            commands::cmd_record_stop,
            commands::cmd_recording_delete,
            commands::cmd_recording_open,
            commands::cmd_pick_record_dir,
            // FR-85 P5c — the Edit view.
            editor::cmd_media_available,
            editor::cmd_media_probe,
            editor::cmd_edit_load,
            editor::cmd_edit_save,
            editor::cmd_export_start,
            editor::cmd_export_status,
            editor::cmd_export_cancel,
            editor::cmd_pick_music,
            editor::cmd_preview_src,
            // FR-84 D5c — the Devices page's grid and mesh.
            commands::cmd_devices,
            commands::cmd_mesh,
            // FR-139 — the GPU Servers view (fleet telemetry + per-user usage).
            commands::cmd_gpu_fleet,
            commands::cmd_gpu_users,
            commands::cmd_open_gpu_web,
            // Unified Smart Mesh VPN & Proxy (LocalAPI + Remote Router Gateways + Admin RBAC).
            commands::cmd_vpn_status,
            commands::cmd_vpn_apply,
            commands::cmd_vpn_select_group,
            commands::cmd_vpn_probe,
            commands::cmd_vpn_topology,
            commands::cmd_vpn_profile_save,
            commands::cmd_vpn_gateway_get,
            commands::cmd_vpn_gateway_put,
            commands::cmd_vpn_gateway_probe,
            commands::cmd_vpn_admin_nodes,
            commands::cmd_vpn_admin_node_update,
            commands::cmd_vpn_admin_grants,
            commands::cmd_vpn_admin_grant_update,
            commands::cmd_vpn_admin_grant_reset_traffic,
            commands::cmd_vpn_admin_transit_list,
            commands::cmd_vpn_admin_transit_upsert,
            // FR-84 D6 — the Welcome tour and the login start.
            first_run::cmd_launch_intent,
            first_run::cmd_desktop_state,
            first_run::cmd_first_run_done,
            first_run::cmd_autostart_get,
            first_run::cmd_autostart_set,
            first_run::cmd_free_port,
            // T8 — shared UI language (en + zh-CN) persisted for webviews + tray.
            tray_i18n::get_ui_language,
            tray_i18n::set_ui_language,
        ])
        .on_window_event(|window, event| {
            // Close-to-hide: the MAIN window is a view over a resident tray
            // app. Letting its close destroy the last window would exit the
            // process (Tauri default) and take the consent watcher down with
            // it — remote-control prompts would silently stop surfacing.
            //
            // S7: label-gated — the embedded MeshHarbor web window must really
            // close (default destroy), else it becomes a hidden WebView2
            // zombie holding memory. The main window stays alive, so window
            // count never hits zero and the app keeps running.
            match event {
                tauri::WindowEvent::CloseRequested { api, .. } if window.label() == "main" => {
                    api.prevent_close();
                    hide_attached_webviews(window);
                    let _ = window.hide();
                }
                tauri::WindowEvent::Resized(_) | tauri::WindowEvent::Focused(true) => {
                    if window.is_minimized().unwrap_or(false) {
                        sync_window_webview_visibility(window, false);
                    } else if window.is_visible().unwrap_or(false) {
                        sync_window_webview_visibility(window, true);
                    }
                }
                tauri::WindowEvent::Destroyed => {
                    if let Ok(mut set) = HIDDEN_WEBVIEW_LABELS.lock() {
                        set.remove(window.label());
                    }
                    clear_webview_visibility_gen(window.label());
                }
                _ => {}
            }
        })
        .setup(move |app| {
            // We own the single-instance lock now: record our PID/version/exe
            // for future version handover checks and begin sending live
            // CompanionHello heartbeats to the daemon over the LocalAPI.
            singleton::record_own_instance(env!("CARGO_PKG_VERSION"));
            tauri::async_runtime::spawn(companion_hello::run_loop());

            // Install the tray icon + menu. The main window starts
            // hidden (visible:false in tauri.conf.json); operator
            // opens it from the tray menu.
            tray::install(app.handle())?;
            // FR-135 — the shared web context skips the proxy before any window loads the centre.
            #[cfg(target_os = "linux")]
            if let Some(window) = app.get_webview_window("main") {
                web_proxy::on_main_window(&window);
            }
            // FR-84 D6 — a launch that asked for a view (the Welcome on a
            // first run, `--first-run`, `--view=`) shows the window at once;
            // the page routes itself from `cmd_launch_intent` when it loads.
            // Otherwise the window starts hidden in the tray: explicitly hide
            // its embedded WebView too so WebView2 sets IsVisible=FALSE instead
            // of compositing frames to DWM while hidden.
            if let Some(window) = app.get_webview_window("main") {
                if show_view.is_some() {
                    show_webview_window(&window);
                    let _ = window.set_focus();
                } else {
                    match AsRef::<tauri::Webview>::as_ref(&window).hide() {
                        Ok(()) => {
                            record_webview_hidden(window.label(), true);
                            on_webview_hidden(window.app_handle(), window.label(), AsRef::<tauri::Webview>::as_ref(&window));
                        }
                        Err(err) => {
                            tracing::warn!(%err, "startup: failed to hide initial main webview");
                        }
                    }
                }
            }
            // Every start, not only a login start or a first run: a person
            // who double-clicks MeshHarbor while the device service is down
            // expects it to come up (field, Surface 2026-11-14: a plain
            // Start-menu open left the device off the mesh).
            tauri::async_runtime::spawn(first_run::startup_checks(
                app.handle().clone(),
                launch.autostart,
                state.first_run_done,
            ));
            // Phase 3 — watch the shared consent dir; when the agent drops a new
            // `.pending` marker (a remote session awaiting approval), surface the
            // window so the operator sees the Approve/Deny modal the SPA renders
            // from `cmd_get_pending_consents`.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(consent_watch_loop(handle));
            #[cfg(target_os = "windows")]
            {
                spawn_windows_exit_sentinel_watch(app.handle().clone());
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building meshharbor-desktop")
        .run(|_app, event| {
            if let tauri::RunEvent::Exit = event {
                singleton::clear_own_instance_record();
            }
        });
}

static HIDDEN_WEBVIEW_LABELS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

static WEBVIEW_VIS_GEN: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, u64>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(target_os = "windows")]
const WEBVIEW2_SUSPEND_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

fn bump_webview_visibility_gen(label: &str) -> u64 {
    let mut map = WEBVIEW_VIS_GEN.lock().unwrap_or_else(|e| e.into_inner());
    let next = map.get(label).copied().unwrap_or(0).wrapping_add(1);
    map.insert(label.to_string(), next);
    next
}

#[cfg(target_os = "windows")]
fn current_webview_visibility_gen(label: &str) -> u64 {
    WEBVIEW_VIS_GEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(label)
        .copied()
        .unwrap_or(0)
}

fn clear_webview_visibility_gen(label: &str) {
    if let Ok(mut map) = WEBVIEW_VIS_GEN.lock() {
        map.remove(label);
    }
}

fn record_webview_hidden(label: &str, hidden: bool) {
    if let Ok(mut set) = HIDDEN_WEBVIEW_LABELS.lock() {
        if hidden {
            set.insert(label.to_string());
        } else {
            set.remove(label);
        }
    }
}

fn is_webview_recorded_hidden(label: &str) -> bool {
    HIDDEN_WEBVIEW_LABELS
        .lock()
        .is_ok_and(|set| set.contains(label))
}

pub(crate) fn is_main_window_hidden() -> bool {
    is_webview_recorded_hidden("main")
}

#[cfg(target_os = "windows")]
fn set_windows_webview_low_memory<R: tauri::Runtime>(wv: &tauri::Webview<R>) {
    let _ = wv.with_webview(|platform| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, ICoreWebView2_19,
        };
        use windows_core::Interface;

        // SAFETY: `with_webview` runs on the WebView2 UI thread with a live controller.
        unsafe {
            let controller = platform.controller();
            let mut visible = windows_core::BOOL(1);
            if controller.IsVisible(&mut visible).is_ok() && visible.as_bool() {
                return;
            }
            if let Ok(core) = controller.CoreWebView2()
                && let Ok(wv19) = core.cast::<ICoreWebView2_19>()
            {
                let _ = wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
            }
        }
    });
}

#[cfg(target_os = "windows")]
fn suspend_windows_webview<R: tauri::Runtime>(wv: &tauri::Webview<R>) {
    let _ = wv.with_webview(|platform| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, ICoreWebView2_3, ICoreWebView2_19,
        };
        use webview2_com::TrySuspendCompletedHandler;
        use windows_core::Interface;

        // SAFETY: `with_webview` runs on the WebView2 UI thread with a live controller.
        unsafe {
            let controller = platform.controller();
            let mut visible = windows_core::BOOL(1);
            // WebView2 requires IsVisible == FALSE before TrySuspend; also guards
            // against a show() racing ahead of this queued UI-thread callback.
            if controller.IsVisible(&mut visible).is_ok() && visible.as_bool() {
                return;
            }
            let Ok(core) = controller.CoreWebView2() else {
                return;
            };
            if let Ok(wv19) = core.cast::<ICoreWebView2_19>() {
                let _ = wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
            }
            if let Ok(wv3) = core.cast::<ICoreWebView2_3>() {
                let handler = TrySuspendCompletedHandler::create(Box::new(|res, is_successful| {
                    if let Err(err) = res {
                        tracing::debug!(%err, "webview2 TrySuspend returned error");
                    } else {
                        tracing::debug!(is_successful, "webview2 TrySuspend completed");
                    }
                    Ok(())
                }));
                let _ = wv3.TrySuspend(&handler);
            }
        }
    });
}

#[cfg(target_os = "windows")]
fn resume_windows_webview<R: tauri::Runtime>(wv: &tauri::Webview<R>) {
    let _ = wv.with_webview(|platform| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL, ICoreWebView2_3, ICoreWebView2_19,
        };
        use windows_core::Interface;

        // SAFETY: `with_webview` runs on the WebView2 UI thread with a live controller.
        unsafe {
            let Ok(core) = platform.controller().CoreWebView2() else {
                return;
            };
            if let Ok(wv19) = core.cast::<ICoreWebView2_19>() {
                let _ =
                    wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL);
            }
            if let Ok(wv3) = core.cast::<ICoreWebView2_3>() {
                let _ = wv3.Resume();
            }
        }
    });
}

#[cfg(target_os = "windows")]
fn schedule_windows_webview_suspend<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    label: &str,
    vis_gen: u64,
) {
    let app = app.clone();
    let label = label.to_string();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(WEBVIEW2_SUSPEND_GRACE).await;
        if current_webview_visibility_gen(&label) != vis_gen
            || !is_webview_recorded_hidden(&label)
        {
            return;
        }
        if let Some(win) = app.get_webview_window(&label) {
            suspend_windows_webview(AsRef::<tauri::Webview<R>>::as_ref(&win));
        }
    });
}

fn on_webview_hidden<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    label: &str,
    wv: &tauri::Webview<R>,
) {
    let vis_gen = bump_webview_visibility_gen(label);
    #[cfg(target_os = "windows")]
    {
        set_windows_webview_low_memory(wv);
        schedule_windows_webview_suspend(app, label, vis_gen);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app, wv, vis_gen);
    }
}

fn on_webview_shown<R: tauri::Runtime>(label: &str, wv: &tauri::Webview<R>) {
    let _ = bump_webview_visibility_gen(label);
    #[cfg(target_os = "windows")]
    resume_windows_webview(wv);
    #[cfg(not(target_os = "windows"))]
    let _ = wv;
    if label == "main" {
        tray::wake_on_main_window_show();
    }
}

fn hide_attached_webviews<R: tauri::Runtime>(window: &tauri::Window<R>) {
    let mut all_ok = true;
    let vis_gen = bump_webview_visibility_gen(window.label());
    for wv in window.webviews() {
        if let Err(err) = wv.hide() {
            all_ok = false;
            tracing::warn!(label = %window.label(), %err, "failed to hide attached webview");
        } else {
            #[cfg(target_os = "windows")]
            set_windows_webview_low_memory(&wv);
        }
    }
    if all_ok {
        record_webview_hidden(window.label(), true);
        #[cfg(target_os = "windows")]
        schedule_windows_webview_suspend(window.app_handle(), window.label(), vis_gen);
        #[cfg(not(target_os = "windows"))]
        let _ = vis_gen;
    }
}

/// Hide both the embedded webview (`ICoreWebView2Controller::SetIsVisible(FALSE)`
/// + low-memory / delayed `TrySuspend` on Windows, `WKWebView.setHidden(true)`
/// on macOS, GTK `hide()` on Linux) and the outer OS window. Tauri 2's
/// `WebviewWindow::hide()` only hides the outer window, leaving WebView2's
/// `IsVisible = TRUE` so `document.visibilityState` stays `"visible"` and
/// Chromium keeps compositing frames to DWM in the tray.
pub(crate) fn hide_webview_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    let wv = AsRef::<tauri::Webview<R>>::as_ref(window);
    match wv.hide() {
        Ok(()) => {
            record_webview_hidden(window.label(), true);
            on_webview_hidden(window.app_handle(), window.label(), wv);
        }
        Err(err) => {
            tracing::warn!(label = %window.label(), %err, "failed to hide embedded webview");
        }
    }
    let _ = window.hide();
}

/// Show only the embedded webview (used by panel presentation paths such as
/// macOS `orderFrontRegardless` that reveal the outer window themselves).
pub(crate) fn show_embedded_webview<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    let wv = AsRef::<tauri::Webview<R>>::as_ref(window);
    on_webview_shown(window.label(), wv);
    match wv.show() {
        Ok(()) => record_webview_hidden(window.label(), false),
        Err(err) => {
            tracing::warn!(label = %window.label(), %err, "failed to show embedded webview");
        }
    }
}

/// Show both the embedded webview and the outer OS window.
pub(crate) fn show_webview_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    show_embedded_webview(window);
    let _ = window.show();
}

/// Sync any window's embedded webview visibility on OS minimize/restore
/// transitions (covers `main`, `meshharbor-web`, `meshharbor-account`, etc.).
fn sync_window_webview_visibility<R: tauri::Runtime>(window: &tauri::Window<R>, show: bool) {
    let label = window.label();
    let recorded_hidden = is_webview_recorded_hidden(label);
    if show && !recorded_hidden {
        return;
    }
    if !show && recorded_hidden {
        return;
    }
    if show {
        let mut all_ok = true;
        let _ = bump_webview_visibility_gen(label);
        for wv in window.webviews() {
            #[cfg(target_os = "windows")]
            resume_windows_webview(&wv);
            if let Err(err) = wv.show() {
                all_ok = false;
                tracing::warn!(%label, %err, "failed to restore embedded webview");
            }
        }
        if all_ok {
            record_webview_hidden(label, false);
            if label == "main" {
                tray::wake_on_main_window_show();
            }
        }
    } else {
        hide_attached_webviews(window);
    }
}

/// Ask the daemon (over the pooled LocalAPI) which sessions await consent; when
/// a NEW one appears (not shown yet), surface the small consent panel. Parks
/// completely on [`commands::consent_watch_wake`] when the device is signed out
/// / reauth-required, backs off gently when hidden & idle (1.5 s) or when the
/// daemon is down (4 s), and caches the latest `(pending, live)` snapshot so
/// visible SPA/panel surfaces reuse it without duplicating LocalAPI RPCs.
async fn consent_watch_loop(app: tauri::AppHandle) {
    use std::collections::HashSet;

    let mut seen: HashSet<String> = HashSet::new();
    let mut banner_up = false;
    let mut skipped_quiet = false;
    loop {
        if commands::should_skip_consent_poll() {
            if !seen.is_empty() {
                seen.clear();
                panels::hide(&app, panels::CONSENT);
            }
            if banner_up {
                banner_up = false;
                panels::hide(&app, panels::VIEWING);
            }
            commands::store_consent_snapshot(Vec::new(), Vec::new());
            if !skipped_quiet {
                tray::sessions_answered(&app, Some(&[]));
                skipped_quiet = true;
            }
            commands::consent_watch_wake().notified().await;
            continue;
        }
        skipped_quiet = false;

        let need_mode_probe = commands::consent_poll_needs_mode_probe();
        let poll_res = localapi_pool::with_client(|c| {
            Box::pin(async move {
                if need_mode_probe {
                    let node = c.status().await?;
                    commands::record_live_service_state(&node);
                    commands::update_app_mode_from_node_status(Some(&node));
                    if commands::should_skip_consent_poll() {
                        return Ok(None);
                    }
                }
                let pending_all = c.consent_pending().await?;
                let live_opt = localapi_pool::opt_non_transport(c.rc_sessions().await)?;
                Ok(Some((pending_all, live_opt)))
            })
        })
        .await;

        let mut daemon_down = false;
        let (pending, live) = match poll_res {
            Ok(None) => {
                // Mode probe discovered idle / reauthRequired; next iteration parks.
                if !seen.is_empty() {
                    seen.clear();
                    panels::hide(&app, panels::CONSENT);
                }
                if banner_up {
                    banner_up = false;
                    panels::hide(&app, panels::VIEWING);
                }
                commands::store_consent_snapshot(Vec::new(), Vec::new());
                tray::sessions_answered(&app, Some(&[]));
                skipped_quiet = true;
                continue;
            }
            Ok(Some((pending_all, live_opt))) => {
                // FR-85 — the tray turns red with the banner, from this same
                // answer; a failed poll leaves it as the last answer said.
                tray::sessions_answered(&app, live_opt.as_deref());
                let live = live_opt.unwrap_or_default();
                commands::store_consent_snapshot(pending_all.clone(), live.clone());
                let pending: HashSet<String> = pending_all
                    .into_iter()
                    // FR-27 — ignore anything the DAEMON is already showing
                    // natively. It still writes a marker for those (that list
                    // is also what `meshharbord consent --list` reads), so without
                    // this filter a host with a native overlay would get two
                    // Approve buttons for one decision.
                    .filter(|p| p.surface != "native")
                    .map(|p| p.session_id)
                    .collect();
                (pending, live)
            }
            // Daemon down / pipe absent ⇒ nothing pending, nothing live.
            Err(e) => {
                daemon_down = true;
                commands::invalidate_live_service_on_disconnect();
                commands::store_consent_snapshot(Vec::new(), Vec::new());
                // FR-85 — for the tray, no service at all is an answer:
                // nothing records without it (a busy pipe is not).
                if tray::no_service(&e) {
                    tray::sessions_answered(&app, Some(&[]));
                }
                (HashSet::new(), Vec::new())
            }
        };

        // FR-27 — a newly-appeared prompt opens the small always-on-top CONSENT
        // window, not the whole 1100×740 app. The old behaviour showed the
        // entire SPA over whatever the person was doing, to ask one yes/no.
        if pending.difference(&seen).next().is_some() {
            panels::show_consent(&app);
        } else if !seen.is_empty() && pending.is_empty() {
            panels::hide(&app, panels::CONSENT);
        }
        seen = pending;

        // FR-27 — the "Being viewed by …" banner. Windows has a native,
        // capture-excluded overlay for this and keeps it; everywhere else this
        // is the only such indicator there has ever been.
        let want_banner = wants_banner(&live) && panels::banner_enabled();
        if want_banner != banner_up {
            if want_banner {
                panels::show_banner(&app);
            } else {
                panels::hide(&app, panels::VIEWING);
            }
            banner_up = want_banner;
        }

        let delay = if daemon_down {
            std::time::Duration::from_secs(4)
        } else if !seen.is_empty() || !live.is_empty() || !is_main_window_hidden() {
            std::time::Duration::from_millis(750)
        } else {
            std::time::Duration::from_millis(1500)
        };
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = commands::consent_watch_wake().notified() => {}
        }
    }
}

/// FR-93 P6h — the banner is for a session that sees the screen. One whose
/// capture still waits on the desktop's own dialog (`asking`) shares nothing
/// yet: saying "Being viewed" then is untrue, and on a desktop that centres
/// new windows the banner lands on the dialog the person has to answer.
fn wants_banner(live: &[meshharbor_localapi::RcSessionInfo]) -> bool {
    live.iter().any(|s| !s.asking)
}

#[cfg(any(target_os = "windows", test))]
fn quit_sentinel_path_for(current_exe: &std::path::Path) -> std::path::PathBuf {
    let raw = current_exe.to_string_lossy();
    let base = raw.strip_suffix(".old").unwrap_or(&raw);
    std::path::PathBuf::from(format!("{base}.quit"))
}

#[cfg(any(target_os = "windows", test))]
fn sentinel_requests_pid(contents: &str, pid: u32) -> bool {
    contents
        .split_whitespace()
        .filter_map(|tok| tok.parse::<u32>().ok())
        .any(|target| target == pid)
}

/// Event-driven Windows watcher for BOTH the installer quit sentinel
/// (`<exe>.quit`) and the singleton handover file (`companion-handover.pid`).
///
/// Replaces the two 250 ms blocking `std::fs::read_to_string` loops that used
/// to run directly on Tokio async worker threads (480 blocking disk reads/min).
/// Runs off Tokio on a single parked OS thread blocked inside
/// `WaitForMultipleObjects` on `FindFirstChangeNotificationW` handles — 0 idle
/// disk reads/min and < 5 ms wake latency when either file is written.
#[cfg(target_os = "windows")]
fn spawn_windows_exit_sentinel_watch(app: tauri::AppHandle) {
    let quit_sentinel = std::env::current_exe()
        .ok()
        .map(|exe| quit_sentinel_path_for(&exe));
    let handover_path = singleton::handover_pid_path();
    if quit_sentinel.is_none() && handover_path.is_none() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("exit-sentinel-watch".into())
        .spawn(move || windows_exit_sentinel_thread(app, quit_sentinel, handover_path));
}

#[cfg(target_os = "windows")]
fn windows_exit_sentinel_thread(
    app: tauri::AppHandle,
    quit_sentinel: Option<std::path::PathBuf>,
    handover_path: Option<std::path::PathBuf>,
) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        FALSE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FindCloseChangeNotification, FindFirstChangeNotificationW, FindNextChangeNotification,
    };
    use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

    struct ChangeHandles(Vec<HANDLE>);
    impl Drop for ChangeHandles {
        fn drop(&mut self) {
            for &h in &self.0 {
                // SAFETY: each handle came from a successful FindFirstChangeNotificationW.
                unsafe {
                    FindCloseChangeNotification(h);
                }
            }
        }
    }

    let own_pid = std::process::id();
    let check_exit = || -> bool {
        if let Some(ref sentinel) = quit_sentinel
            && let Ok(contents) = std::fs::read_to_string(sentinel)
            && sentinel_requests_pid(&contents, own_pid)
        {
            tracing::info!(
                pid = own_pid,
                path = %sentinel.display(),
                "meshharbor-desktop observed quit sentinel; exiting"
            );
            companion_hello::notify_bye_and_exit(&app);
            return true;
        }
        if let Some(ref path) = handover_path
            && let Ok(contents) = std::fs::read_to_string(path)
            && meshharbor_node_core::companion_handover::pid_file_requests_pid(&contents, own_pid)
        {
            tracing::info!(
                pid = own_pid,
                path = %path.display(),
                "meshharbor-desktop observed cooperative handover request; exiting"
            );
            companion_hello::notify_bye_and_exit(&app);
            return true;
        }
        false
    };

    // Ensure the per-user handover directory exists so FindFirstChangeNotificationW
    // can arm immediately instead of falling back to slow polling.
    if let Some(parent) = handover_path.as_deref().and_then(std::path::Path::parent) {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut watch_dirs: Vec<std::path::PathBuf> = Vec::new();
    for p in [&quit_sentinel, &handover_path].into_iter().flatten() {
        if let Some(parent) = p.parent()
            && !watch_dirs.iter().any(|d| d == parent)
        {
            watch_dirs.push(parent.to_path_buf());
        }
    }

    let open_watch = |dir: &std::path::Path| -> Option<HANDLE> {
        let wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; return value is checked against INVALID_HANDLE_VALUE.
        let h = unsafe {
            FindFirstChangeNotificationW(
                wide.as_ptr(),
                FALSE,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_SIZE,
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            None
        } else {
            Some(h)
        }
    };

    let mut handles = ChangeHandles(Vec::new());
    for dir in &watch_dirs {
        if let Some(h) = open_watch(dir) {
            handles.0.push(h);
        }
    }

    // Initial check AFTER arming directory notifications so nothing written
    // during startup can slip between check and watch registration.
    if check_exit() {
        return;
    }

    loop {
        if handles.0.is_empty() {
            // Rare fallback if neither directory could be watched (e.g. non-standard FS):
            // 1 s off-Tokio blocking wait rather than 250 ms on Tokio workers.
            std::thread::sleep(std::time::Duration::from_secs(1));
            if check_exit() {
                return;
            }
            for dir in &watch_dirs {
                if let Some(h) = open_watch(dir) {
                    handles.0.push(h);
                }
            }
            continue;
        }

        // Wait up to 60 s when every parent directory is watched (or 2 s if a
        // directory is still missing its handle), waking immediately (< 5 ms)
        // on any file create/write in the watched directories.
        let timeout_ms: u32 = if handles.0.len() == watch_dirs.len() {
            60_000
        } else {
            2_000
        };
        // SAFETY: `handles.0` holds valid waitable change-notification handles.
        let waited = unsafe {
            WaitForMultipleObjects(
                handles.0.len() as u32,
                handles.0.as_ptr(),
                FALSE,
                timeout_ms,
            )
        };
        if waited >= WAIT_OBJECT_0 && (waited - WAIT_OBJECT_0) < handles.0.len() as u32 {
            let idx = (waited - WAIT_OBJECT_0) as usize;
            // Re-arm BEFORE reading files so a concurrent write is never missed.
            // SAFETY: `handles.0[idx]` is a live change-notification handle.
            if unsafe { FindNextChangeNotification(handles.0[idx]) } == 0 {
                let bad = handles.0.remove(idx);
                // SAFETY: closing invalid/errored handle removed from `handles.0`.
                unsafe {
                    FindCloseChangeNotification(bad);
                }
            }
            if check_exit() {
                return;
            }
        } else if waited == WAIT_TIMEOUT {
            if check_exit() {
                return;
            }
            if handles.0.len() < watch_dirs.len() {
                handles.0.clear();
                for dir in &watch_dirs {
                    if let Some(h) = open_watch(dir) {
                        handles.0.push(h);
                    }
                }
            }
        } else {
            // Unexpected WaitForMultipleObjects failure: tear down handles and retry slowly.
            handles.0.clear();
            std::thread::sleep(std::time::Duration::from_secs(2));
            if check_exit() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quit_sentinel_matches_own_pid_and_strips_old_suffix() {
        assert_eq!(
            quit_sentinel_path_for(std::path::Path::new(
                r"C:\MeshHarbor\meshharbor-desktop.exe.old"
            )),
            std::path::PathBuf::from(r"C:\MeshHarbor\meshharbor-desktop.exe.quit")
        );
        assert!(sentinel_requests_pid("100\n32528\n", 32528));
        assert!(!sentinel_requests_pid("100\n99999\n", 32528));
    }

    /// FR-93 P6h — the banner waits while the desktop's own dialog is still
    /// asking about every session, and comes up as soon as one of them sees
    /// the screen.
    #[test]
    fn the_banner_waits_while_the_desktop_asks() {
        let session = |asking| meshharbor_localapi::RcSessionInfo {
            session_id: "0".repeat(24),
            asking,
            ..Default::default()
        };
        assert!(!wants_banner(&[]), "no session, no banner");
        assert!(
            !wants_banner(&[session(true)]),
            "the dialog still asks: nothing is shared yet"
        );
        assert!(wants_banner(&[session(false)]));
        assert!(
            wants_banner(&[session(true), session(false)]),
            "one session that sees the screen is enough"
        );
    }
}
