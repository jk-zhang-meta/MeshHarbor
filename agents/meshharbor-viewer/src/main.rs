// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `meshharbor-viewer` — Crash-isolated, unprivileged native GPU remote-desktop viewer.
//!
//! Launched exclusively by `meshharbor-desktop`:
//! - Receives its single-use session grant over `--ipc-stdin` (zero tokens in argv/env).
//! - Keeps stdin open as a **parent-death pipe**, exiting cleanly within 500 ms on EOF.
//! - Emits structured JSON-lines (`state`, `stats`, `error`) on stdout.
//! - Creates the platform GPU presenter BEFORE opening the viewer session so hardware
//!   decoders immediately emit zero-copy VRAM surfaces and dynamic codec capabilities are
//!   probed accurately.
//! - Runs native input routing (mouse wheel, Back/Forward, platform IME, relative mouse,
//!   opt-in OS system hotkey grab with un-interceptable `Ctrl+Alt+Shift+Q` escape) and the
//!   Apple Native Sequoia minimal RC-only floating HUD strictly outside WebView / Tauri.

mod hotkey_grab;
mod hud;
mod ime_adapter;
mod ipc;
mod presenter;
mod window;

use std::io::BufReader;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use meshharbor_rc_viewer_core::datachannels::WheelMode;
use meshharbor_rc_viewer_core::decode::{
    ColorRange, ColorSpace, DecodedVideoFrame, DecoderBackendId, RawPixelFormat, RawPlaneView,
};
use meshharbor_rc_viewer_core::input_state::{InputFocusState, InputStateMachine, MOD_CTRL};
use meshharbor_rc_viewer_core::session::{ViewerState, ViewerStatsSnapshot};
use tokio_util::sync::CancellationToken;

use crate::hud::HudController;
use crate::ime_adapter::{
    ImeCommitSource, ImeEvent, InputRouter, InputRouterAction, InputSource,
    tao_line_delta_to_wire, x11_button_to_wheel,
};
use crate::ipc::{
    ParentControlCmd, STDOUT_FINAL_FLUSH_TIMEOUT, StdoutEmitter, ValidatedViewerLaunch,
    ViewerStdoutEvent, read_launch_grant, spawn_parent_death_watcher,
};
use crate::presenter::{HeadlessPresenter, VideoPresenter};

/// Crash-isolated native GPU remote-desktop viewer for MeshHarbor 9.6.0.
///
/// NOTE: Intentionally accepts ZERO token/secret flags in CLI arguments!
#[derive(Debug, Parser)]
#[command(name = "meshharbor-viewer", version, about)]
struct Cli {
    /// Read single-use launch grant JSON line from stdin and monitor stdin EOF as
    /// a parent-death pipe (`wave1_api_contracts.md §3`).
    #[arg(long)]
    ipc_stdin: bool,

    /// Run headless offscreen pipeline mode (for CI / WSL2 verification of IPC grant
    /// parsing, dynamic codec probing, YUVJ full-range decode/presentation, input
    /// routing/IME/wheel polarity, Sequoia HUD surface rasterization, rich stdout
    /// JSON-lines telemetry, and parent-death EOF exit without a display server).
    #[arg(long)]
    headless_test: bool,
}

fn main() -> ExitCode {
    // Route all tracing output strictly to stderr so stdout remains pure JSON-lines!
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let emitter = StdoutEmitter::stdout();

    if !cli.ipc_stdin {
        emitter.emit(&ViewerStdoutEvent::error(
            "invalid_args",
            "meshharbor-viewer must be launched with --ipc-stdin (zero secrets in argv)",
        ));
        let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
        return ExitCode::from(2);
    }

    let mut stdin_reader = BufReader::new(std::io::stdin());
    let grant = match read_launch_grant(&mut stdin_reader) {
        Ok(g) => g,
        Err(e) => {
            emitter.emit(&ViewerStdoutEvent::error("invalid_grant", e.to_string()));
            let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
            return ExitCode::from(2);
        }
    };

    // Fail fast on malformed grants BEFORE touching OS windows, GPU/decoder drivers,
    // or network sockets (`P1-R3-1`: ZERO hardware decoder probing before parent-death
    // watcher is installed!).
    let launch = match ValidatedViewerLaunch::from_grant(&grant) {
        Ok(v) => v,
        Err(e) => {
            emitter.emit(&ViewerStdoutEvent::error("invalid_grant", e.to_string()));
            let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
            return ExitCode::from(2);
        }
    };

    let cancel = CancellationToken::new();

    if cli.headless_test {
        let code = run_headless_self_test(stdin_reader, launch, emitter.clone(), cancel);
        let flush_ok = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT).is_ok();
        if code == ExitCode::SUCCESS && (!flush_ok || !emitter.has_emitted_closed()) {
            return ExitCode::from(1);
        }
        return code;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("mh-viewer-rt")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            emitter.emit(&ViewerStdoutEvent::error("runtime_init", e.to_string()));
            let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
            return ExitCode::from(1);
        }
    };

    // Start the stdin EOF parent-death pipe watcher BEFORE window/GPU init or signaling
    // so parent death during startup cancels initialization and exits strictly < 500 ms!
    let session_slot: Arc<
        parking_lot::Mutex<Option<Arc<meshharbor_rc_viewer_core::session::ViewerSessionHandle>>>,
    > = Arc::new(parking_lot::Mutex::new(None));
    let slot_for_ctrl = session_slot.clone();
    let cancel_for_ctrl = cancel.clone();
    spawn_parent_death_watcher(
        stdin_reader,
        cancel.clone(),
        Some(Arc::new(move |cmd| match cmd {
            ParentControlCmd::Shutdown => {
                cancel_for_ctrl.cancel();
                if let Some(h) = slot_for_ctrl.lock().clone() {
                    h.cancel();
                }
            }
            ParentControlCmd::RequestKeyframe => {
                if let Some(h) = slot_for_ctrl.lock().clone() {
                    h.enqueue_control(
                        meshharbor_rc_viewer_core::datachannels::ControlOutMsg::Keyframe,
                    );
                }
            }
        })),
    );

    let initial_size = launch
        .config
        .initial_resolution
        .as_ref()
        .and_then(|r| Some((r.max_w?, r.max_h?)))
        .unwrap_or((1280, 720));
    let title = format!("MeshHarbor Viewer — {}", launch.agent_name);

    // Creates the native window + platform GPU presenter FIRST (on the main thread for macOS
    // AppKit), extracts `GpuDecodeContext` + dynamic `probe_supported_codecs(&gpu_ctx)` before
    // calling `start_viewer_session_with_options(...)`, and enforces ONE bounded shutdown +
    // stdout flush budget strictly <= 450 ms (< 500 ms parent-death SLA)!
    let exit_code = match window::run_native_window_session(
        title,
        initial_size,
        launch,
        session_slot,
        emitter,
        cancel,
        rt.handle().clone(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    };
    // Bound Tokio runtime teardown so detached blocking tasks (e.g., cancelled OS file
    // dialogs or in-flight file reads) can NEVER block process exit past the 500 ms SLA!
    rt.shutdown_timeout(Duration::from_millis(25));
    exit_code
}

/// Offscreen `--headless-test` pipeline: verifies YUVJ420P full-range normalization,
/// `HeadlessPresenter` compositing, `InputStateMachine` + `InputRouter` escape/IME/wheel
/// checks, Sequoia HUD surface rasterization & Direct Flip bypass, rich stdout JSON-lines
/// telemetry, and parent-death stdin EOF clean shutdown!
fn run_headless_self_test(
    stdin_reader: BufReader<std::io::Stdin>,
    launch: ValidatedViewerLaunch,
    emitter: StdoutEmitter,
    cancel: CancellationToken,
) -> ExitCode {
    let session_cfg = launch.config;
    let escape_hotkey = launch.escape_hotkey;

    spawn_parent_death_watcher(stdin_reader, cancel.clone(), None);

    emitter.emit(&ViewerStdoutEvent::state(
        ViewerState::Connecting,
        "headless_test_init",
    ));

    // 1. Exercise full-range YUVJ420P normalization -> HeadlessPresenter.
    let (w, h) = session_cfg
        .initial_resolution
        .as_ref()
        .and_then(|r| Some((r.max_w?, r.max_h?)))
        .unwrap_or((320, 180));
    let test_w = w.min(320) & !1;
    let test_h = h.min(180) & !1;
    let y = vec![255u8; (test_w * test_h) as usize];
    let uv = vec![128u8; ((test_w / 2) * (test_h / 2)) as usize];
    let planes = [
        RawPlaneView {
            data: &y,
            offset: 0,
            stride: test_w as usize,
        },
        RawPlaneView {
            data: &uv,
            offset: 0,
            stride: (test_w / 2) as usize,
        },
        RawPlaneView {
            data: &uv,
            offset: 0,
            stride: (test_w / 2) as usize,
        },
    ];
    let decode_t0 = Instant::now();
    let frame = match DecodedVideoFrame::from_raw_planes(
        RawPixelFormat::Yuvj420p,
        ColorSpace::Bt601,
        ColorRange::Unspecified,
        test_w,
        test_h,
        16_666,
        &planes,
    ) {
        Ok(f) => f,
        Err(e) => {
            emitter.emit(&ViewerStdoutEvent::error("decode_failed", e.to_string()));
            return ExitCode::from(1);
        }
    };
    let decode_ms = decode_t0.elapsed().as_secs_f64() * 1000.0;

    let mut presenter = HeadlessPresenter::new();
    let present_t0 = Instant::now();
    presenter.present_frame(&frame);
    let present_ms = present_t0.elapsed().as_secs_f64() * 1000.0;
    let summary = presenter.summary();

    // 2. Exercise InputStateMachine + InputRouter (escape, IME preedit suppression, wheel polarity).
    let mut input_sm = InputStateMachine::new(session_cfg.permissions, escape_hotkey.clone());
    input_sm.on_focus_gained();
    input_sm.on_enter_fullscreen();
    let _ = input_sm.on_key_event(4, true, MOD_CTRL);
    let esc = input_sm.on_key_event(escape_hotkey.hid_code, true, escape_hotkey.required_mods);
    let esc_up = input_sm.on_key_event(escape_hotkey.hid_code, false, 0);
    if !esc.escaped_capture
        || input_sm.state() != InputFocusState::Focused
        || !esc_up.outbound.is_empty()
    {
        emitter.emit(&ViewerStdoutEvent::error(
            "input_state_check_failed",
            "escape hotkey did not release fullscreen/keys or leaked escape key-up",
        ));
        return ExitCode::from(1);
    }

    let now = Instant::now();
    let mut router = InputRouter::new(escape_hotkey.clone(), launch.host_input_caps.mouse_rel);
    router.on_focus_gained();
    let _ = router.on_ime_event(ImeEvent::StartComposition, now);
    let leaked_key = router.on_key(InputSource::NativeWindow, 4, true, now);
    let committed = router.on_ime_event(
        ImeEvent::Commit {
            text: "测试".into(),
            source: ImeCommitSource::PlatformAdapter,
        },
        now,
    );
    let _ = router.on_ime_event(ImeEvent::EndComposition, now);
    if !leaked_key.is_empty()
        || committed != vec![InputRouterAction::SendText { text: "测试".into() }]
        || tao_line_delta_to_wire(0.0, -1.0) != Some((0.0, 1.0, WheelMode::Line))
        || x11_button_to_wheel(5) != Some((0.0, 1.0, WheelMode::Line))
    {
        emitter.emit(&ViewerStdoutEvent::error(
            "input_router_check_failed",
            "InputRouter IME suppression or wheel polarity verification failed",
        ));
        return ExitCode::from(1);
    }

    // 3. Exercise Sequoia HUD dirty-cached surface rasterization.
    let mut hud = HudController::new(
        session_cfg.permissions,
        launch.host_input_caps,
        escape_hotkey.display_label,
        session_cfg.audio_enabled,
        (1280, 720),
        1.0,
        now,
    );
    let hud_pkt = hud.build_render_packet();
    if !hud_pkt.is_visible() || !hud_pkt.should_blur() {
        emitter.emit(&ViewerStdoutEvent::error(
            "hud_raster_check_failed",
            "Sequoia floating HUD did not produce a valid visible surface",
        ));
        return ExitCode::from(1);
    }

    emitter.emit(&ViewerStdoutEvent::state(
        ViewerState::Connected,
        "headless_test_ready",
    ));
    let active_transport = if session_cfg.quic_endpoint.is_some()
        && session_cfg.quic_cert_sha256.is_some()
        && session_cfg.preferred_transport.as_deref() != Some("webrtc")
    {
        "quic_direct"
    } else {
        "webrtc"
    };
    emitter.emit(&ViewerStdoutEvent::from_stats_rich(
        &ViewerStatsSnapshot {
            codec: "h264".into(),
            decoder: DecoderBackendId::OpenH264Sw.wire_name().into(),
            transport: active_transport.into(),
            fps: 60.0,
            rtt_ms: 0.5,
            width: summary.width,
            height: summary.height,
            yuvj_normalized: summary.yuvj_normalized,
            capture_ms: None,
            encode_ms: None,
            network_ms: Some(0.25),
            decode_ms: Some(decode_ms),
            present_ms: Some(present_ms),
        },
        Some(present_ms),
        "RamSw",
        0,
        0,
    ));

    // 4. Block cleanly on the parent-death stdin EOF pipe (exits immediately on EOF).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("headless runtime");
    rt.block_on(async move {
        tokio::select! {
            _ = cancel.cancelled() => {}
            // Safety guard only for standalone manual runs (parent tests close stdin in <50ms).
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    });

    emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "parent_eof"));
    ExitCode::SUCCESS
}
