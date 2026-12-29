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
mod event_stream;
mod first_run;
mod game_library;
mod globe_url;
mod localapi_pool;
mod native_handoff;
mod native_viewer;
mod panels;
#[cfg(target_os = "linux")]
mod pin;
mod pmtiles_proxy;
mod route_b_bridge;
mod safe_browser;
mod singleton;
mod terminal_bridge;
mod terminal_stream;
mod tray;
mod tray_i18n;
mod user_account;
mod web_proxy;
mod window_mgr;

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
        // P1-1: register pending-activation queue BEFORE single-instance plugin
        // so early second-instance activations before `.setup()` are never lost.
        .manage(window_mgr::PendingActivations::default())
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
            window_mgr::request_show(app, window_mgr::OpenIntent::show_or_route(view));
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
            commands::management::cmd_management_status,
            commands::management::cmd_set_management,
            commands::management::cmd_management_offer,
            commands::management::cmd_request_management,
            commands::management::cmd_poll_management,
            commands::management::cmd_cancel_management,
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
            commands::cmd_open_shared_remote,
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
            // FR-84 D5c — the Devices page's grid, mesh, and native Sharing & Invitations.
            commands::cmd_devices,
            commands::cmd_received_device_shares,
            commands::cmd_sent_device_shares,
            commands::cmd_owned_account_devices,
            commands::cmd_create_device_share,
            commands::cmd_revoke_device_share,
            commands::cmd_mesh,
            // FR-139 — the GPU Servers view (fleet telemetry + per-user usage).
            commands::cmd_gpu_fleet,
            commands::cmd_gpu_users,
            commands::cmd_open_gpu_web,
            commands::cmd_open_vpn_web,
            commands::cmd_open_meshharbor,
            // Unified Smart Mesh VPN & Proxy (LocalAPI + Rule Evaluator + Admin RBAC).
            commands::cmd_vpn_status,
            commands::cmd_vpn_apply,
            commands::cmd_vpn_select_group,
            commands::cmd_vpn_probe,
            commands::cmd_vpn_close_connections,
            commands::cmd_vpn_sync_core,
            commands::cmd_vpn_refresh_rule_provider,
            commands::cmd_vpn_subscriptions_list,
            commands::cmd_vpn_subscription_sync,
            commands::cmd_vpn_subscription_select,
            commands::cmd_vpn_subscription_upsert,
            commands::cmd_vpn_subscription_remove,
            commands::cmd_vpn_profile_doc_get,
            commands::cmd_vpn_profile_doc_save,
            commands::cmd_vpn_set_mode,
            commands::cmd_vpn_select_member,
            commands::cmd_vpn_probe_group,
            commands::cmd_vpn_connections_fast,
            commands::cmd_vpn_logs,
            commands::cmd_vpn_logs_clear,
            commands::cmd_vpn_flush_fakeip,
            commands::cmd_vpn_update_geodata,
            commands::cmd_vpn_restart_core,
            commands::cmd_vpn_eval_rule,
            commands::cmd_vpn_site_test,
            commands::cmd_vpn_ip_info,
            commands::cmd_vpn_topology,
            commands::cmd_vpn_templates,
            commands::cmd_vpn_template_get,
            commands::cmd_vpn_profile_save,
            commands::cmd_vpn_device_exit_scope_save,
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
            // Pillar 1 — Two-tier tray window lifecycle coordinator IPC.
            window_mgr::cmd_window_ready,
            window_mgr::cmd_report_main_route,
            window_mgr::cmd_allocate_doc_gen,
            window_mgr::cmd_set_lifecycle_lease,
            // MeshHarbor 8.0 Route-B EventHub, Native Viewer & Domain-Typed Bridge IPC.
            event_stream::cmd_event_hub_subscribe,
            native_viewer::cmd_launch_native_viewer,
            native_viewer::cmd_stop_native_viewer,
            route_b_bridge::cmd_vpn_app_rules_get,
            route_b_bridge::cmd_vpn_app_rules_set,
            route_b_bridge::cmd_vpn_game_boost_get,
            route_b_bridge::cmd_vpn_game_boost_set,
            route_b_bridge::cmd_vpn_game_boost_probe,
            route_b_bridge::cmd_game_library_scan,
            route_b_bridge::cmd_game_pick_executable,
            route_b_bridge::cmd_quick_drop_config_get,
            route_b_bridge::cmd_quick_drop_config_set,
            route_b_bridge::cmd_quick_drop_resolve_recipient,
            route_b_bridge::cmd_quick_drop_settings_get,
            route_b_bridge::cmd_quick_drop_settings_set,
            route_b_bridge::cmd_quick_drop_send,
            route_b_bridge::cmd_quick_drop_status,
            route_b_bridge::cmd_quick_drop_respond,
            route_b_bridge::cmd_quick_drop_cancel,
            route_b_bridge::cmd_quick_drop_pick_file,
            route_b_bridge::cmd_clipboard_config_get,
            route_b_bridge::cmd_clipboard_config_set,
            route_b_bridge::cmd_clipboard_history,
            route_b_bridge::cmd_clipboard_pick_files,
            route_b_bridge::cmd_clipboard_push,
            route_b_bridge::cmd_clipboard_apply,
            route_b_bridge::cmd_forwards_list,
            route_b_bridge::cmd_forwards_create,
            route_b_bridge::cmd_forwards_delete,
            route_b_bridge::cmd_forwards_open_url,
            route_b_bridge::cmd_device_tags_set,
            route_b_bridge::cmd_agents_batch_upgrade,
            route_b_bridge::cmd_snippets_list,
            route_b_bridge::cmd_snippets_save,
            route_b_bridge::cmd_snippets_delete,
            route_b_bridge::cmd_alerts_rules_list,
            route_b_bridge::cmd_alerts_rules_create,
            route_b_bridge::cmd_alerts_rules_patch,
            route_b_bridge::cmd_alerts_rules_delete,
            route_b_bridge::cmd_alerts_events_list,
            route_b_bridge::cmd_remote_device_vpn_snapshot,
            route_b_bridge::cmd_remote_device_vpn_command,
            route_b_bridge::cmd_router_lan_policy_get,
            route_b_bridge::cmd_router_lan_policy_set,
            route_b_bridge::cmd_router_shellcrash_preview,
            route_b_bridge::cmd_agent_wol,
            route_b_bridge::cmd_agent_power,
            // MeshHarbor 8.6.0 — Desktop-only Safe Isolated Browser (Windows & macOS ONLY).
            route_b_bridge::cmd_safe_browser_capabilities,
            route_b_bridge::cmd_safe_browser_exits,
            route_b_bridge::cmd_safe_browser_profiles,
            route_b_bridge::cmd_safe_browser_save_profile,
            route_b_bridge::cmd_safe_browser_delete_profile,
            route_b_bridge::cmd_safe_browser_start,
            route_b_bridge::cmd_safe_browser_stop,
            route_b_bridge::cmd_safe_browser_status,
            route_b_bridge::cmd_safe_browser_probe_exit,
            // Next-Gen SSH Session Stream, Zero-Credential Native Handoff & Fleet Exec Studio.
            terminal_stream::cmd_terminal_wire_auth_context,
            terminal_stream::cmd_terminal_stream_open,
            terminal_stream::cmd_terminal_stream_send_input,
            terminal_stream::cmd_terminal_stream_ack_bytes,
            terminal_stream::cmd_terminal_stream_ack_barrier,
            terminal_stream::cmd_terminal_stream_control,
            terminal_stream::cmd_terminal_stream_close,
            terminal_stream::cmd_terminal_stream_dispose_epoch,
            native_handoff::cmd_terminal_native_apps,
            native_handoff::cmd_terminal_handoff_create,
            native_handoff::cmd_terminal_handoff_launch,
            native_handoff::cmd_terminal_handoff_status,
            native_handoff::cmd_terminal_handoff_abort,
            terminal_bridge::cmd_ssh_sessions_list,
            terminal_bridge::cmd_ssh_session_inspect,
            terminal_bridge::cmd_ssh_session_open,
            terminal_bridge::cmd_ssh_session_control,
            terminal_bridge::cmd_ssh_session_rename,
            terminal_bridge::cmd_ssh_session_tag,
            terminal_bridge::cmd_ssh_session_pin,
            terminal_bridge::cmd_ssh_session_delete,
            terminal_bridge::cmd_ssh_session_prune,
            terminal_bridge::cmd_ssh_recording_manifest,
            terminal_bridge::cmd_ssh_recording_events,
            terminal_bridge::cmd_ssh_recording_export,
            terminal_bridge::cmd_ssh_sessions_search,
            terminal_bridge::cmd_ssh_directory_usage,
            terminal_bridge::cmd_ssh_completion_alerts,
            terminal_bridge::cmd_exec_jobs_list,
            terminal_bridge::cmd_exec_job_create,
            terminal_bridge::cmd_exec_job_get,
            terminal_bridge::cmd_exec_job_output,
            terminal_bridge::cmd_exec_job_cancel,
            terminal_bridge::cmd_exec_job_rerun,
            terminal_bridge::cmd_exec_snippets_list,
            terminal_bridge::cmd_exec_snippet_create,
            terminal_bridge::cmd_exec_snippet_update,
            terminal_bridge::cmd_exec_snippet_delete,
            terminal_bridge::cmd_terminal_notify_completion,
        ])
        .on_window_event(|window, event| {
            // Close-to-hide (Tier 1 warm hide -> Tier 2 90 s safe eviction):
            // the MAIN window is a view over a resident tray app. Closing hides
            // the embedded webview + outer window and notifies the lifecycle
            // coordinator; destroying the window during Tier 2 eviction never
            // exits the process (guarded by `EXPLICIT_QUIT` in `RunEvent::ExitRequested`).
            //
            // S7: label-gated — the embedded MeshHarbor web window closes
            // immediately so it never lingers as a hidden WebView2 zombie.
            match event {
                tauri::WindowEvent::CloseRequested { api, .. }
                    if window.label() == window_mgr::MAIN_LABEL =>
                {
                    api.prevent_close();
                    window_mgr::handle_main_close_requested(window);
                }
                tauri::WindowEvent::Resized(_) | tauri::WindowEvent::Focused(true) => {
                    if window.is_minimized().unwrap_or(false) {
                        sync_window_webview_visibility(window, false);
                        if window.label() == window_mgr::MAIN_LABEL {
                            window_mgr::notify_minimized(window.app_handle());
                        }
                    } else if window.is_visible().unwrap_or(false) {
                        sync_window_webview_visibility(window, true);
                        if window.label() == window_mgr::MAIN_LABEL {
                            window_mgr::notify_restored(window.app_handle());
                        }
                    }
                }
                tauri::WindowEvent::Destroyed => {
                    if let Ok(mut set) = HIDDEN_WEBVIEW_LABELS.lock() {
                        set.remove(window.label());
                    }
                    if window.label() == window_mgr::MAIN_LABEL {
                        window_mgr::notify_destroyed(window.app_handle());
                    } else if matches!(window.label(), panels::CONSENT | panels::VIEWING) {
                        panels::notify_panel_destroyed(window.label());
                    }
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

            // Pillar 1: start the message-passing `"main"` lifecycle coordinator
            // BEFORE installing the tray or opening any window, then drain any
            // early single-instance activations queued before `.setup()`.
            app.manage(window_mgr::WindowMgr::start(app.handle()));
            window_mgr::drain_pending_activations(app.handle());

            // Install the tray icon + menu. `tauri.conf.json` defines `"windows": []`,
            // so silent autostart (`StartupAction::Tray`) spawns 0 WebView processes!
            tray::install(app.handle())?;

            // Spawn the single resilient LocalAPI `SubscribeEvents` push stream
            // so all background watchers park at 0 RPCs/min while hidden & idle.
            event_stream::spawn(app.handle().clone());

            // Build `"main"` lazily ONLY when startup explicitly requested a view
            // (first-run Welcome, `--first-run`, or `--view=<name>`).
            if let Some(view) = show_view {
                window_mgr::request_show(
                    app.handle(),
                    window_mgr::OpenIntent::route(format!("/{view}")),
                );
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
            // consent panel (or cold-main fallback if panel creation fails).
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(consent_watch_loop(handle));
            #[cfg(target_os = "windows")]
            {
                spawn_windows_exit_sentinel_watch(app.handle().clone());
            }
            #[cfg(target_os = "macos")]
            {
                route_b_bridge::spawn_macos_aqua_clipboard_bridge();
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building meshharbor-desktop")
        .run(|app, event| match event {
            tauri::RunEvent::ExitRequested { code, api, .. } => {
                if code.is_none() && !companion_hello::is_explicit_quit() {
                    api.prevent_exit();
                }
            }
            // P2-9: clicking the macOS Dock icon after Tier 0 silent boot or
            // Tier 2 eviction must reopen the lazy `"main"` window — and if a
            // fullscreen close-to-hide is currently mid-exit, synchronously
            // cancel it BEFORE checking window visibility!
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } => {
                let cancelled_close = window_mgr::invalidate_pending_fullscreen_close();
                if cancelled_close || !has_visible_windows || window_mgr::is_main_window_hidden() {
                    window_mgr::request_show(app, window_mgr::OpenIntent::raise());
                }
            }
            tauri::RunEvent::Exit => {
                window_mgr::on_app_exit_cleanup();
                native_viewer::stop_all_viewers();
                safe_browser::stop_all_safe_browsers();
                terminal_stream::dispose_all_streams("app_exit");
                route_b_bridge::clear_sensitive_session_caches();
                singleton::clear_own_instance_record();
            }
            _ => {
                let _ = app;
            }
        });
}

static HIDDEN_WEBVIEW_LABELS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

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

/// Derived atomically from `window_mgr`'s coordinator phase (`Visible => false`,
/// ALL other phases including `Absent` and `Minimized` => `true`).
pub(crate) fn is_main_window_hidden() -> bool {
    window_mgr::is_main_window_hidden()
}

/// Best-effort WebView2 memory target level (`LOW` while hidden/minimized,
/// `NORMAL` when visible). Deliberately omits `ICoreWebView2_3::TrySuspend` /
/// `Resume` (eliminates COM/WebView2 suspend races while relying on Tier 1 JS
/// pause + MapLibre destroy and Tier 2 90 s safe eviction).
#[cfg(target_os = "windows")]
fn set_windows_webview_memory_level<R: tauri::Runtime>(wv: &tauri::Webview<R>, low: bool) {
    let _ = wv.with_webview(move |platform| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL, ICoreWebView2_19,
        };
        use windows_core::Interface;

        // SAFETY: `with_webview` runs on the WebView2 UI thread with a live controller.
        unsafe {
            let controller = platform.controller();
            if low {
                let mut visible = windows_core::BOOL(1);
                if controller.IsVisible(&mut visible).is_ok() && visible.as_bool() {
                    return;
                }
            }
            if let Ok(core) = controller.CoreWebView2()
                && let Ok(wv19) = core.cast::<ICoreWebView2_19>()
            {
                let level = if low {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
                } else {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
                };
                let _ = wv19.SetMemoryUsageTargetLevel(level);
            }
        }
    });
}

fn on_webview_hidden<R: tauri::Runtime>(wv: &tauri::Webview<R>) {
    #[cfg(target_os = "windows")]
    set_windows_webview_memory_level(wv, true);
    #[cfg(not(target_os = "windows"))]
    let _ = wv;
}

fn on_webview_shown<R: tauri::Runtime>(label: &str, wv: &tauri::Webview<R>) {
    #[cfg(target_os = "windows")]
    set_windows_webview_memory_level(wv, false);
    if label == window_mgr::MAIN_LABEL {
        tray::wake_on_main_window_show();
        event_stream::flush_pending_to_main(wv.app_handle());
    }
}

pub(crate) fn hide_attached_webviews<R: tauri::Runtime>(window: &tauri::Window<R>) {
    let mut all_ok = true;
    for wv in window.webviews() {
        if let Err(err) = wv.hide() {
            all_ok = false;
            tracing::warn!(label = %window.label(), %err, "failed to hide attached webview");
        } else {
            on_webview_hidden(&wv);
        }
    }
    if all_ok {
        record_webview_hidden(window.label(), true);
    }
}

/// Raw webview + OS window hide (used directly for panels and by `window_mgr`
/// once the macOS native-fullscreen gate has confirmed the window is windowed).
pub(crate) fn hide_webview_window_raw<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
) -> bool {
    let wv = AsRef::<tauri::Webview<R>>::as_ref(window);
    match wv.hide() {
        Ok(()) => {
            record_webview_hidden(window.label(), true);
            on_webview_hidden(wv);
        }
        Err(err) => {
            tracing::warn!(label = %window.label(), %err, "failed to hide embedded webview");
        }
    }
    window.hide().is_ok()
}

/// Hide both the embedded webview (`ICoreWebView2Controller::SetIsVisible(FALSE)`
/// + `SetMemoryUsageTargetLevel(LOW)` on Windows, `WKWebView.setHidden(true)` on
/// macOS, GTK `hide()` on Linux) and the outer OS window. For `"main"`, routes
/// through `window_mgr`'s fullscreen-safe gate so `orderOut:` is never called
/// while in a macOS native Fullscreen Space.
pub(crate) fn hide_webview_window<R: tauri::Runtime>(window: &tauri::WebviewWindow<R>) {
    if window.label() == window_mgr::MAIN_LABEL {
        window_mgr::handle_main_webview_hide_requested(window);
        return;
    }
    let _ = hide_webview_window_raw(window);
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
    if window.label() == window_mgr::MAIN_LABEL {
        window_mgr::invalidate_pending_fullscreen_close();
    }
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
        for wv in window.webviews() {
            #[cfg(target_os = "windows")]
            set_windows_webview_memory_level(&wv, false);
            if let Err(err) = wv.show() {
                all_ok = false;
                tracing::warn!(%label, %err, "failed to restore embedded webview");
            }
        }
        if all_ok {
            record_webview_hidden(label, false);
            if label == window_mgr::MAIN_LABEL {
                tray::wake_on_main_window_show();
                event_stream::flush_pending_to_main(window.app_handle());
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

    // Consents whose prompt is confirmed presented (panel shown, or cold/warm
    // main window actually visible in fallback mode). Never updated on failed
    // presentation so retries are never silently suppressed!
    let mut confirmed_presented: HashSet<String> = HashSet::new();
    // Consents for which a cold-main fallback open is currently in flight.
    let mut fallback_in_flight: HashSet<String> = HashSet::new();
    let mut fallback_lease: Option<window_mgr::LeaseGuard> = None;
    let mut banner_up = false;
    let mut skipped_quiet = false;
    loop {
        if commands::should_skip_consent_poll() {
            if !confirmed_presented.is_empty() || !fallback_in_flight.is_empty() {
                confirmed_presented.clear();
                fallback_in_flight.clear();
                panels::hide(&app, panels::CONSENT);
            }
            fallback_lease = None;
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
                if !confirmed_presented.is_empty() || !fallback_in_flight.is_empty() {
                    confirmed_presented.clear();
                    fallback_in_flight.clear();
                    panels::hide(&app, panels::CONSENT);
                }
                fallback_lease = None;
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

        // Reconcile pending vs confirmed-presented consents cleanly.
        if pending.is_empty() {
            if !confirmed_presented.is_empty() || !fallback_in_flight.is_empty() {
                confirmed_presented.clear();
                fallback_in_flight.clear();
                panels::hide(&app, panels::CONSENT);
            }
            fallback_lease = None;
        } else {
            confirmed_presented.retain(|id| pending.contains(id));
            fallback_in_flight.retain(|id| pending.contains(id));
            // Promote in-flight cold-main fallbacks once `"main"` is genuinely visible;
            // if `"main"` returned to `Absent` (build failure), clear `fallback_in_flight`
            // so the prompt is immediately retried!
            if !fallback_in_flight.is_empty() {
                match window_mgr::current_phase() {
                    window_mgr::MainPhase::Visible => {
                        confirmed_presented.extend(fallback_in_flight.drain());
                    }
                    window_mgr::MainPhase::Absent => {
                        fallback_in_flight.clear();
                    }
                    _ => {}
                }
            }
            let needs_present = pending
                .iter()
                .any(|id| !confirmed_presented.contains(id) && !fallback_in_flight.contains(id));
            if needs_present {
                match panels::show_consent(&app).await {
                    panels::ConsentPresentation::PanelShown => {
                        confirmed_presented = pending.clone();
                        fallback_in_flight.clear();
                    }
                    panels::ConsentPresentation::MainFallbackRequested => {
                        if fallback_lease.is_none() {
                            fallback_lease = Some(window_mgr::acquire_lease(
                                window_mgr::LeaseKind::ConsentFallback,
                            ));
                        }
                        if window_mgr::current_phase() == window_mgr::MainPhase::Visible {
                            confirmed_presented = pending.clone();
                            fallback_in_flight.clear();
                        } else {
                            fallback_in_flight = pending.clone();
                        }
                    }
                    panels::ConsentPresentation::Failed => {
                        // Leave unconfirmed so the next poll retries presentation!
                    }
                }
            }
        }

        // FR-27 — the "Being viewed by …" banner. Windows has a native,
        // capture-excluded overlay for this and keeps it; everywhere else this
        // is the only such indicator there has ever been.
        let want_banner = wants_banner(&live) && panels::banner_enabled();
        if want_banner != banner_up {
            if want_banner {
                panels::show_banner(&app).await;
            } else {
                panels::hide(&app, panels::VIEWING);
            }
            banner_up = want_banner;
        }

        let active_session = !pending.is_empty() || !live.is_empty();
        let delay = consent_poll_delay(
            event_stream::state(),
            is_main_window_hidden(),
            active_session,
            daemon_down,
        );
        event_stream::wait_for_next_tick(delay, commands::consent_watch_wake()).await;
    }
}

/// Bounded reconciliation delay for the safety-critical consent watcher (P0-4):
/// stays at 2 s while a prompt or live remote session is active, and ALWAYS caps
/// idle reconciliation within 5 s–8 s even when hidden, disconnected, unsupported,
/// or after a transient IPC error (never 60 s, never parked indefinitely while
/// signed in — 30 s `PromptThenEmail` opportunities must never be missed).
fn consent_poll_delay(
    stream_state: event_stream::EventStreamState,
    window_hidden: bool,
    active_session: bool,
    daemon_down: bool,
) -> Option<std::time::Duration> {
    let effective_state = if daemon_down {
        event_stream::EventStreamState::Disconnected
    } else {
        stream_state
    };
    event_stream::next_poll_delay(
        effective_state,
        window_hidden,
        active_session && !daemon_down,
        std::time::Duration::from_secs(2),
        event_stream::CONSENT_FALLBACK_VISIBLE_INTERVAL,
        event_stream::CONSENT_FALLBACK_HIDDEN_INTERVAL,
        event_stream::CONSENT_RECONCILE_MAX_DELAY,
        Some(event_stream::CONSENT_RECONCILE_MAX_DELAY),
    )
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

    #[test]
    fn consent_poll_delay_always_bounded_within_5s_to_8s_even_hidden_or_error_p0_4() {
        use event_stream::EventStreamState::*;
        use std::time::Duration;

        for state in [Connected, Disconnected, Unsupported] {
            for hidden in [false, true] {
                for daemon_down in [false, true] {
                    let d = consent_poll_delay(state, hidden, false, daemon_down)
                        .expect("consent watcher must never park indefinitely while signed in");
                    assert!(
                        d >= Duration::from_secs(5) && d <= Duration::from_secs(8),
                        "idle consent delay out of 5s-8s bound for ({state:?}, hidden={hidden}, down={daemon_down}): {d:?}"
                    );
                }
            }
        }
        // Active session stays responsive at 2s.
        assert_eq!(
            consent_poll_delay(Connected, true, true, false),
            Some(Duration::from_secs(2))
        );
    }
}
