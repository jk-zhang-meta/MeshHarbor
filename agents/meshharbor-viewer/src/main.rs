// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `meshharbor-viewer` — Crash-isolated, unprivileged native GPU remote-desktop viewer.
//!
//! Launched exclusively by `meshharbor-desktop` (Option A):
//! - Receives its single-use session grant over `--ipc-stdin` (zero tokens in argv/env).
//! - Keeps stdin open as a **parent-death pipe**, exiting cleanly within 500 ms on EOF.
//! - Emits structured JSON-lines (`state`, `stats`, `error`) on stdout.
//! - Runs all media decode (`YUVJ*` full-range normalization + display-local fallback),
//!   clipboard isolation, input state tracking (`Ctrl+Alt+Shift+Q` escape + release-all-keys),
//!   and native window presentation strictly outside WebView / Tauri!

mod ipc;
mod presenter;
mod window;

use std::io::BufReader;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use meshharbor_rc_viewer_core::decode::{
    ColorRange, ColorSpace, DecodedVideoFrame, DecoderBackendId, RawPixelFormat, RawPlaneView,
};
use meshharbor_rc_viewer_core::input_state::{InputFocusState, InputStateMachine, MOD_CTRL};
use meshharbor_rc_viewer_core::session::{
    SHUTDOWN_TOTAL_DEADLINE, ViewerState, ViewerStatsSnapshot, start_viewer_session,
};
use tokio_util::sync::CancellationToken;

use crate::ipc::{
    ParentControlCmd, STDOUT_FINAL_FLUSH_TIMEOUT, StdoutEmitter, ViewerStdoutEvent,
    read_launch_grant, spawn_parent_death_watcher,
};
use crate::presenter::{HeadlessPresenter, VideoPresenter};

/// Crash-isolated native GPU remote-desktop viewer for MeshHarbor 8.0.0.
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
    /// parsing, YUVJ full-range decode/presentation, input release-all-keys, stdout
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

    let (session_cfg, escape_hotkey) = match grant.validate_and_into_session_config() {
        Ok(v) => v,
        Err(e) => {
            emitter.emit(&ViewerStdoutEvent::error("invalid_grant", e.to_string()));
            let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
            return ExitCode::from(2);
        }
    };

    let cancel = CancellationToken::new();

    if cli.headless_test {
        let code = run_headless_self_test(
            stdin_reader,
            session_cfg,
            escape_hotkey,
            emitter.clone(),
            cancel,
        );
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

    // Start the stdin EOF parent-death pipe watcher BEFORE signaling/session init so
    // parent death during startup cancels initialization and exits strictly < 500 ms!
    let session_slot: Arc<parking_lot::Mutex<Option<Arc<meshharbor_rc_viewer_core::session::ViewerSessionHandle>>>> =
        Arc::new(parking_lot::Mutex::new(None));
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

    let (session_handle, mut event_rx) = match rt.block_on(async {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(meshharbor_rc_viewer_core::ViewerError::Cancelled),
            res = start_viewer_session(
                session_cfg.clone(),
                escape_hotkey,
                None,
                cancel.clone(),
            ) => res,
        }
    }) {
        Ok(pair) => pair,
        Err(meshharbor_rc_viewer_core::ViewerError::Cancelled) => {
            emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "parent_eof"));
            if emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT).is_err()
                || !emitter.has_emitted_closed()
            {
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            emitter.emit(&ViewerStdoutEvent::error("session_start_failed", e.to_string()));
            emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "start_failed"));
            let _ = emitter.finish_and_flush(STDOUT_FINAL_FLUSH_TIMEOUT);
            return ExitCode::from(1);
        }
    };
    let session_handle = Arc::new(session_handle);
    *session_slot.lock() = Some(session_handle.clone());

    if cancel.is_cancelled() {
        let shutdown_res = rt.block_on(session_handle.shutdown_and_wait(SHUTDOWN_TOTAL_DEADLINE));
        return match window::finalize_viewer_shutdown(
            shutdown_res,
            &mut event_rx,
            &emitter,
            None,
            None,
            "parent_eof",
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        };
    }

    let initial_size = session_cfg
        .initial_resolution
        .as_ref()
        .and_then(|r| Some((r.max_w?, r.max_h?)))
        .unwrap_or((1280, 720));
    let title = format!("MeshHarbor Viewer — {}", grant.agent_name);

    // R5-P1-12 & R5-P1-13: `run_native_window_loop` propagates `shutdown_and_wait()` errors
    // and executes ONE bounded stdout flush confirming terminal `Closed` (zero duplicated
    // second flush in `main`, strictly <= 450 ms total within the 500 ms parent-death SLA!).
    match window::run_native_window_loop(
        title,
        initial_size,
        session_handle.clone(),
        event_rx,
        emitter.clone(),
        cancel.clone(),
        rt.handle().clone(),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(1),
    }
}

/// Offscreen `--headless-test` pipeline: verifies YUVJ420P full-range normalization,
/// `HeadlessPresenter` compositing, `InputStateMachine` escape/release-all-keys,
/// exact stdout JSON-lines contract, and parent-death stdin EOF clean shutdown!
fn run_headless_self_test(
    stdin_reader: BufReader<std::io::Stdin>,
    session_cfg: meshharbor_rc_viewer_core::signaling::ViewerSessionConfig,
    escape_hotkey: meshharbor_rc_viewer_core::input_state::EscapeHotkey,
    emitter: StdoutEmitter,
    cancel: CancellationToken,
) -> ExitCode {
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

    // 2. Exercise input state machine escape + guaranteed release-all-keys + key-up suppression.
    let mut input_sm = InputStateMachine::new(session_cfg.permissions, escape_hotkey.clone());
    input_sm.on_focus_gained();
    input_sm.on_enter_fullscreen();
    let _ = input_sm.on_key_event(4, true, MOD_CTRL);
    let esc = input_sm.on_key_event(
        escape_hotkey.hid_code,
        true,
        escape_hotkey.required_mods,
    );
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
    emitter.emit(&ViewerStdoutEvent::from_stats(&ViewerStatsSnapshot {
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
    }));

    // 3. Block cleanly on the parent-death stdin EOF pipe (exits immediately on EOF).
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
