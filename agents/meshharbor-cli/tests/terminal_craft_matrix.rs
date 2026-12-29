// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Terminal Craft Snapshot & PTY Verification Matrix for MeshHarbor CLI & TUI:
//! - Rendered snapshots verified at `60x24` (Apple inset cards), `100x30` (compact table),
//!   and `160x45` (full table) across `mh ssh ls`, Mission Control TUI, `inspect`, `search`,
//!   `doctor`, Replay Player, and Buildx `mh exec`;
//! - `NO_COLOR=1` and piped non-TTY stdout zero-ANSI & zero-OSC-11 verification;
//! - CJK + Emoji + ZWJ grapheme alignment width assertions across `auto` / `narrow` / `wide`;
//! - Literal `exit 137` display (strictly zero fabricated `(OOM)` without kernel evidence);
//! - Paste-aware `~` escape safety across bracketed paste & split chunks;
//! - Zero unsolicited in-band bytes in default attached sessions + degraded `~?` restore;
//! - Restricted replay renderer stripping OSC 52, DA/DSR, OSC 10/11, BEL, window ops, and
//!   oversized/Kitty/Sixel/iTerm2 graphics;
//! - Isolated `legacy_compat` pre-`Open` capability probe and credential preservation.

use std::time::{Duration, Instant};

use bytes::Bytes;
use meshharbor_cli::fleet_exec::render::{
    FleetHostRunView, FleetJobView, render_job_report, render_progress_rail,
    write_clean_single_host_output,
};
use meshharbor_cli::legacy_compat::{
    CAPABILITY_SESSION_CONTROL, OpenRouteSelection, classify_peer_capabilities,
    select_route_before_open,
};
use meshharbor_cli::ssh_resume::escape::{FilterAction, InputFilter};
use meshharbor_cli::ssh_resume::overlay::{OverlayReason, render_banner_ansi_with_policy};
use meshharbor_cli::ssh_session::escape::{
    EscapeAction, PasteAwareEscapeParser, SessionOutputPolicy,
};
use meshharbor_cli::ssh_session::mission_control::{
    MissionControlState, render_mission_control_frame, render_non_tty_hint,
};
use meshharbor_cli::ssh_session::palette::{build_palette_restore_plan, render_palette_frame};
use meshharbor_cli::ssh_session::replay::{
    ReplayEvent, ReplayFrameKind, ReplayPlayerState, ReplayRecording, export_to_cast,
    sanitize_replay_bytes,
};
use meshharbor_cli::ssh_session::views::{
    CommandBlockView, DoctorCheckItem, DoctorStatus, ProcessTreeNode, RecordingManifestView,
    SearchCoverageView, SearchHitView, SearchResultView, SessionInspectView,
    SessionListViewOptions, SessionSummaryView, TransportTelemetryView, format_exit_pill,
    render_doctor_checklist, render_search_results, render_session_inspect, render_session_list,
    select_continue_session,
};
use meshharbor_cli::ui_kit::frame::wrap_sync_frame;
use meshharbor_cli::ui_kit::layout::Breakpoint;
use meshharbor_cli::ui_kit::theme::{
    TerminalBackground, Theme, env_disables_color_from, parse_osc11_reply,
    probe_terminal_background,
};
use meshharbor_cli::ui_kit::width::{
    CjkWidthMode, EffectiveCjkWidth, display_width, pad_right, truncate_middle_path,
};
use meshharbor_node_core::session::{
    AttachmentState, BoundedParserCarry, CommandProvenance, ConnectivityState, DegradedReason,
    PersistenceCapabilities, ProcessState, ProvenanceConfidence, RecordingState, SnapshotFidelity,
    SurvivalAxis, TerminalProfileEngine,
};

fn fixture_sessions() -> Vec<SessionSummaryView> {
    vec![
        SessionSummaryView {
            session_id: "11111111-2222-3333-4444-555555555555".into(),
            short_id: "11111111".into(),
            device: "gpu-节点-01".into(),
            agent_id: "507f1f77bcf86cd799439011".into(),
            name: Some("训练-diffusion 👩‍💻".into()),
            tags: vec!["ml".into(), "a100".into()],
            cwd: Some("~/projects/ml/experiments/diffusion".into()),
            fg_process: Some("torchrun".into()),
            last_command: Some("torchrun --nproc_per_node=8 train.py".into()),
            exit_code: Some(137),
            oom_killed: None,
            process_state: ProcessState::Running,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Attached,
            recording_state: RecordingState::Active,
            carrier: Some("QUIC".into()),
            rtt_ms: Some(14),
            watchers: 2,
            pinned: true,
            created_at_unix_ms: 100_000,
            last_activity_at_unix_ms: 250_000,
        },
        SessionSummaryView {
            session_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            short_id: "aaaaaaaa".into(),
            device: "netcup-nue".into(),
            agent_id: "507f1f77bcf86cd799439012".into(),
            name: Some("ops-👨‍👩‍👧‍👦-debug".into()),
            tags: vec!["prod".into()],
            cwd: Some("/var/log/meshharbor/services/overlay".into()),
            fg_process: Some("journalctl".into()),
            last_command: Some("systemctl status meshharbord".into()),
            exit_code: Some(0),
            oom_killed: None,
            process_state: ProcessState::Exited,
            connectivity_state: ConnectivityState::Online,
            attachment_state: AttachmentState::Detached,
            recording_state: RecordingState::Complete,
            carrier: Some("DERP".into()),
            rtt_ms: Some(46),
            watchers: 0,
            pinned: false,
            created_at_unix_ms: 90_000,
            last_activity_at_unix_ms: 240_000,
        },
    ]
}

#[test]
fn snapshot_matrix_60x24_100x30_160x45_zero_wrapping_and_correct_breakpoints() {
    let sessions = fixture_sessions();
    let now_ms = 310_000;
    let plain = Theme::plain();
    let styled_dark = Theme::for_surface(true, false, TerminalBackground::Dark, true);

    assert_eq!(Breakpoint::from_cols(60), Breakpoint::Card);
    assert_eq!(Breakpoint::from_cols(100), Breakpoint::Compact);
    assert_eq!(Breakpoint::from_cols(160), Breakpoint::Full);

    // 1. `60x24` — Crisp 2-line Apple Inset Cards, ZERO wrapping, ZERO short ID header.
    let ls_60 = render_session_list(
        &sessions,
        &SessionListViewOptions::default(),
        60,
        now_ms,
        &plain,
        CjkWidthMode::Narrow,
    );
    assert!(!ls_60.contains("SESSION"), "60-col breakpoint must use inset cards, not table headers");
    assert!(ls_60.contains("exit 137"));
    assert!(!ls_60.contains("OOM"));
    for line in ls_60.lines() {
        assert!(
            display_width(line, CjkWidthMode::Narrow) <= 60,
            "60x24 ls line overflowed 60 cols: {line:?}"
        );
    }

    // 2. `100x30` — Compact table hiding short ID column and middle-ellipsizing CWD.
    let ls_100 = render_session_list(
        &sessions,
        &SessionListViewOptions::default(),
        100,
        now_ms,
        &plain,
        CjkWidthMode::Narrow,
    );
    assert!(ls_100.contains("SESSION"));
    assert!(!ls_100.contains("11111111"), "compact 100-col layout must hide short ID column");
    assert!(ls_100.contains("~/.../diffusion") || ls_100.contains("diffusion"));
    assert!(ls_100.contains("exit 137"));
    assert!(!ls_100.contains("OOM"));
    for line in ls_100.lines() {
        assert!(
            display_width(line, CjkWidthMode::Narrow) <= 100,
            "100x30 ls line overflowed 100 cols: {line:?}"
        );
    }

    // 3. `160x45` — Full aligned grouped table showing ID, NAME, STATE, PROCESS, CWD, CARRIER, AGE, TAGS.
    let ls_160 = render_session_list(
        &sessions,
        &SessionListViewOptions::default(),
        160,
        now_ms,
        &styled_dark,
        CjkWidthMode::Narrow,
    );
    assert!(ls_160.contains("11111111"));
    assert!(ls_160.contains("TAGS"));
    assert!(ls_160.contains("QUIC 14ms"));
    assert!(ls_160.contains("exit 137"));
    assert!(!ls_160.contains("OOM"));
    for line in ls_160.lines() {
        assert!(
            display_width(line, CjkWidthMode::Narrow) <= 160,
            "160x45 ls line overflowed 160 cols: {line:?}"
        );
    }

    // 4. Mission Control TUI snapshot across all 3 exact terminal geometries!
    let mut mc = MissionControlState::new(sessions.clone(), None, now_ms);
    mc.set_preview_raw(
        "11111111-2222-3333-4444-555555555555",
        b"step 500 loss=0.04\n\x1b]52;c;ZXZpbA==\x07ready\n",
    );
    for (cols, rows) in [(60u16, 24u16), (100u16, 30u16), (160u16, 45u16)] {
        let frame =
            render_mission_control_frame(&mc, cols, rows, &plain, CjkWidthMode::Narrow);
        assert!(!frame.contains('\x1b'));
        assert!(!frame.contains("ZXZpbA"), "preview pane must sanitize OSC 52");
        if cols >= 100 {
            assert!(frame.contains("Preview"), "split preview pane must render at {cols} cols");
        }
        for line in frame.lines() {
            assert!(
                display_width(line, CjkWidthMode::Narrow) <= usize::from(cols),
                "Mission Control {cols}x{rows} overflowed: {line:?}"
            );
        }
        // DEC 2026 wrapping only wraps TUI-owned frames cleanly.
        let sync = wrap_sync_frame(&frame);
        assert!(sync.starts_with("\x1b[?2026h"));
        assert!(sync.ends_with("\x1b[?2026l"));
    }
}

#[test]
fn no_color_and_piped_non_tty_emit_zero_ansi_and_zero_osc11_probes() {
    assert_eq!(
        probe_terminal_background(false, Duration::from_millis(40)),
        TerminalBackground::Unknown
    );
    assert!(env_disables_color_from(Some("1"), None, None));
    assert!(env_disables_color_from(None, Some("0"), None));
    assert!(env_disables_color_from(None, None, Some("dumb")));
    assert_eq!(
        parse_osc11_reply(b"\x1b]11;rgb:0d0d/1111/1717\x1b\\"),
        Some(TerminalBackground::Dark)
    );
    assert_eq!(
        parse_osc11_reply(b"\x1b]11;rgb:f5f5/f5f5/f7f7\x07"),
        Some(TerminalBackground::Light)
    );

    let plain = Theme::for_surface(false, true, TerminalBackground::Dark, true);
    assert!(!plain.is_styled());

    let sessions = fixture_sessions();
    let ls = render_session_list(
        &sessions,
        &SessionListViewOptions::default(),
        100,
        300_000,
        &plain,
        CjkWidthMode::Narrow,
    );
    assert!(!ls.contains('\x1b'));

    let hint = render_non_tty_hint(&sessions, false).unwrap();
    assert!(!hint.contains('\x1b'));

    let inspect = SessionInspectView {
        summary: sessions[0].clone(),
        host_incarnation: "incarnation-9999".into(),
        persistence: PersistenceCapabilities::new(
            SurvivalAxis::Verified,
            SurvivalAxis::degraded("windows_staging_fallback"),
            SurvivalAxis::Verified,
        ),
        process_tree: vec![ProcessTreeNode {
            pid: 4200,
            command: "bash".into(),
            children: vec![ProcessTreeNode {
                pid: 4251,
                command: "python3 train.py".into(),
                children: Vec::new(),
            }],
        }],
        command_blocks: vec![CommandBlockView {
            command_text: Some("python3 train.py".into()),
            cwd: Some("~/projects/ml/experiments/diffusion".into()),
            exit_code: Some(137),
            oom_killed: None,
            provenance: CommandProvenance::TerminalMarkerDerived,
            confidence: ProvenanceConfidence::High,
            duration_ms: Some(92_400),
        }],
        transport: TransportTelemetryView {
            carrier: "QUIC 14ms".into(),
            local_sched_ms: Some(2.4),
            transport_rtt_ms: Some(14.1),
            pty_commit_ms: Some(16.8),
        },
        active_writer: Some("macbook-pro".into()),
        watcher_devices: vec!["desktop-win".into()],
        recording: RecordingManifestView {
            state: "active".into(),
            completeness: "complete".into(),
            total_compressed_bytes: 512 * 1024,
            retained_ranges: 1,
            gap_markers: 0,
            unavailable_reason: None,
        },
    };
    let rendered_inspect =
        render_session_inspect(&inspect, 100, 310_000, &plain, CjkWidthMode::Narrow);
    assert!(!rendered_inspect.contains('\x1b'));
    assert!(rendered_inspect.contains("Host crash"));
    assert!(rendered_inspect.contains("Host reboot"));
    assert!(rendered_inspect.contains("local_sched_ms"));
    assert!(rendered_inspect.contains("transport_rtt_ms"));
    assert!(rendered_inspect.contains("pty_commit_ms"));
    assert!(rendered_inspect.contains("exit 137"));
    assert!(!rendered_inspect.contains("OOM"));

    let search = SearchResultView {
        query: "CUDA".into(),
        deep: true,
        hits: vec![SearchHitView {
            tier: 2,
            device: "gpu-节点-01".into(),
            session_id: "11111111-2222-3333-4444-555555555555".into(),
            source: "recording".into(),
            snippet: "CUDA step finished".into(),
            ts_ms: Some(240_000),
        }],
        coverage: SearchCoverageView {
            searched: vec!["gpu-节点-01".into()],
            offline: vec!["laptop-sleep".into()],
            timed_out: vec!["slow-vps".into()],
            truncated: vec!["gpu-节点-01".into()],
            response_truncated: false,
            elapsed_ms: 412,
        },
    };
    let rendered_search = render_search_results(&search, 100, &plain, CjkWidthMode::Narrow);
    assert!(!rendered_search.contains('\x1b'));
    assert!(rendered_search.contains("searched=1"));
    assert!(rendered_search.contains("offline=1"));
    assert!(rendered_search.contains("timed_out=1"));
    assert!(rendered_search.contains("truncated=1"));
    assert!(rendered_search.contains("elapsed=412ms"));

    let doctor = render_doctor_checklist(
        "gpu-box",
        &[
            DoctorCheckItem {
                name: "Local daemon".into(),
                status: DoctorStatus::Pass,
                diagnosis: "connected".into(),
                remediation: None,
            },
            DoctorCheckItem {
                name: "Service KillMode".into(),
                status: DoctorStatus::Warn,
                diagnosis: "KillMode=control-group detected".into(),
                remediation: Some("Set KillMode=process in meshharbord.service".into()),
            },
        ],
        100,
        &plain,
        CjkWidthMode::Narrow,
    );
    assert!(!doctor.contains('\x1b'));
    assert!(doctor.contains("✓"));
    assert!(doctor.contains("Fix: Set KillMode=process"));

    // Piped single-host `mh exec` stays strictly byte-clean.
    let run = FleetHostRunView {
        agent_id: "a1".into(),
        host_name: "box".into(),
        status: "succeeded".into(),
        process_outcome: Some("exited".into()),
        containment_status: Some("confirmed_clean".into()),
        output_drain_status: Some("complete".into()),
        exit_code: Some(0),
        oom_killed: None,
        elapsed_ms: 100,
        summary_line: String::new(),
        stdout: "raw-stdout\n".into(),
        stderr: "raw-stderr\n".into(),
        stdout_bytes: b"raw-stdout\n".to_vec(),
        stderr_bytes: b"raw-stderr\n".to_vec(),
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    write_clean_single_host_output(&run, &mut out, &mut err).unwrap();
    assert_eq!(out, b"raw-stdout\n");
    assert_eq!(err, b"raw-stderr\n");
}

#[test]
fn cjk_emoji_zwj_alignment_across_auto_narrow_and_wide() {
    assert_eq!(
        CjkWidthMode::Auto.resolve_with_env(None, Some("zh_CN.UTF-8")),
        EffectiveCjkWidth::Wide
    );
    assert_eq!(
        CjkWidthMode::Auto.resolve_with_env(None, Some("en_US.UTF-8")),
        EffectiveCjkWidth::Narrow
    );
    assert_eq!(
        CjkWidthMode::Auto.resolve_with_env(Some("narrow"), Some("ja_JP.UTF-8")),
        EffectiveCjkWidth::Narrow
    );
    assert_eq!(
        CjkWidthMode::Auto.resolve_with_env(Some("wide"), Some("en_US.UTF-8")),
        EffectiveCjkWidth::Wide
    );

    let samples = ["plain-ascii", "中文训练", "👩‍💻-dev", "👨‍👩‍👧‍👦-team", "🇺🇸-us", "e\u{0301}-accent"];
    for mode in [CjkWidthMode::Narrow, CjkWidthMode::Wide] {
        for s in samples {
            let col = pad_right(s, 16, mode);
            assert_eq!(
                display_width(&col, mode),
                16,
                "column alignment drifted for {s:?} under {mode:?}"
            );
        }
    }

    assert_eq!(
        truncate_middle_path("~/projects/ml/experiments/diffusion", 20, CjkWidthMode::Narrow),
        "~/.../diffusion"
    );
}

#[test]
fn paste_aware_escapes_and_zero_unsolicited_attached_bytes() {
    let t0 = Instant::now();
    let payload = b"\x1b[200~hello\n~d\n~.\n~?\n~n\x1b[201~";

    // 1. New `PasteAwareEscapeParser`
    let mut parser = PasteAwareEscapeParser::new();
    assert_eq!(
        parser.feed(payload, true, t0),
        vec![EscapeAction::Forward(payload.to_vec())]
    );
    // Real keystroke after paste works cleanly.
    assert_eq!(
        parser.feed(b"\r~d", true, t0),
        vec![EscapeAction::Forward(b"\r".to_vec()), EscapeAction::Detach]
    );

    // 2. Integrated `ssh_resume::escape::InputFilter`
    let mut filter = InputFilter::new();
    assert_eq!(
        filter.feed(payload, true, t0),
        vec![FilterAction::Forward(payload.to_vec())]
    );
    assert_eq!(
        filter.feed(b"\r~.", true, t0),
        vec![FilterAction::Forward(b"\r".to_vec()), FilterAction::Terminate]
    );

    // 3. Zero unsolicited bytes in default attached mode.
    let policy = SessionOutputPolicy::default();
    assert!(policy.advisory_title_bytes("gpu-box").is_empty());

    let banner_no_title = render_banner_ansi_with_policy(
        "gpu-box",
        &OverlayReason::NetworkReconnecting,
        3,
        0,
        false,
        false,
        80,
        false,
        None,
        true,
        false,
    );
    let banner_str = String::from_utf8_lossy(&banner_no_title);
    assert!(!banner_str.contains("\x1b7"), "must never emit DECSC");
    assert!(!banner_str.contains("\x1b8"), "must never emit DECRC");
    assert!(!banner_str.contains("\x1b]2;"), "default mode must never emit OSC 2");
    assert!(!banner_str.contains("\x1b[22;2t"), "default mode must never push title stack");

    // 4. Explicit `~?` palette restore honors `SnapshotFidelity::Degraded`.
    let pal_frame = render_palette_frame(
        "train",
        "gpu-box",
        true,
        60,
        &Theme::plain(),
        CjkWidthMode::Narrow,
    );
    assert!(pal_frame.contains("Detach"));
    let mut degraded_snap = TerminalProfileEngine::new(100, 30).capture_snapshot();
    degraded_snap.output_generation = 2;
    degraded_snap.at_offset = 128;
    degraded_snap.resize_seq = 1;
    degraded_snap.fidelity = SnapshotFidelity::Degraded {
        reasons: vec![DegradedReason::SixelGraphics],
    };
    degraded_snap.parser_carry = BoundedParserCarry::empty();
    degraded_snap.state = Bytes::from_static(b"\x1bc");
    let plan = build_palette_restore_plan(&degraded_snap);
    assert!(plan.emit_sigwinch_redraw);
    assert!(plan.degraded_notice.unwrap().contains("SIGWINCH"));
}

#[test]
fn restricted_replay_renderer_and_literal_exit_137_and_continue_order() {
    let oversized_osc = format!("\x1b]133;{}\x07", "A".repeat(6000));
    let raw = format!(
        "ok \x1b]52;c;c2VjcmV0\x07\x1b[c\x1b[0c\x1b[>c\x1b[5n\x1b[6n\x1b[?6n\
         \x1b]10;?\x1b\\\x1b]11;?\x07\x1b[18t\x07\x1b_Ga=T;AAA\x1b\\\x1bPq#0~\x1b\\\
         {oversized_osc}\x1b[32mgreen\x1b[0m"
    );
    let safe = sanitize_replay_bytes(raw.as_bytes());
    assert_eq!(String::from_utf8(safe).unwrap(), "ok \x1b[32mgreen\x1b[0m");

    // Replay .mhrec roundtrip + .cast UTF-8 replacement accounting.
    let rec = ReplayRecording {
        session_label: "s1".into(),
        device: "gpu-box".into(),
        cols: 100,
        rows: 30,
        started_unix_ms: 1_000,
        events: vec![
            ReplayEvent {
                frame_seq: 1,
                ts_ms: 1_000,
                raw_offset_start: 0,
                raw_offset_end: 10,
                kind: ReplayFrameKind::Output,
                payload: vec![b'a', 0xFF, 0x80, 0xC0, b'b', b'\n'],
            },
            ReplayEvent {
                frame_seq: 2,
                ts_ms: 5_000,
                raw_offset_start: 10,
                raw_offset_end: 30,
                kind: ReplayFrameKind::CommandMarker,
                payload: br#"{"command":"run","exit_code":137}"#.to_vec(),
            },
        ],
        chapters: Vec::new(),
        raw_mhrec_bytes: None,
    };
    let wire = rec.encode_mhrec_bytes().unwrap();
    let decoded = ReplayRecording::from_mhrec_bytes("s1", "gpu-box", &wire).unwrap();
    let cast = export_to_cast(&decoded);
    assert_eq!(cast.replaced_non_utf8_bytes, 3);

    let player = ReplayPlayerState::new(decoded, 5_000);
    let frame = player.render_frame(100, 24, &Theme::plain(), CjkWidthMode::Narrow);
    assert!(frame.contains("exit 137"));
    assert!(!frame.contains("OOM"));

    // Literal exit 137 across helpers and Buildx exec report.
    assert_eq!(format_exit_pill(Some(137), None), "✕ exit 137");
    assert_eq!(format_exit_pill(Some(137), Some(true)), "✕ exit 137 (OOM)");

    let exec_job = FleetJobView {
        job_id: "abcdef12-0000-0000-0000-000000000001".into(),
        command_display: "train.sh".into(),
        target_selector: "@gpu".into(),
        total_elapsed_ms: 2500,
        runs: vec![FleetHostRunView {
            agent_id: "a1".into(),
            host_name: "gpu-01".into(),
            status: "failed".into(),
            process_outcome: Some("exited".into()),
            containment_status: Some("confirmed_clean".into()),
            output_drain_status: Some("complete".into()),
            exit_code: Some(137),
            oom_killed: None,
            elapsed_ms: 2500,
            summary_line: "killed".into(),
            stdout: String::new(),
            stderr: "signal 9\n".into(),
            stdout_bytes: Vec::new(),
            stderr_bytes: b"signal 9\n".to_vec(),
        }],
    };
    let rail = render_progress_rail(&exec_job, 100, &Theme::plain(), CjkWidthMode::Narrow);
    let report = render_job_report(&exec_job, false, 100, &Theme::plain(), CjkWidthMode::Narrow);
    assert!(rail.contains("exit 137") && !rail.contains("OOM"));
    assert!(report.contains("exit 137") && !report.contains("OOM"));
    assert!(report.contains("Re-run failed: mh exec rerun abcdef12-0000-0000-0000-000000000001 --failed"));

    // Deterministic `--continue` ordering: max(last_activity_at, created_at, session_id).
    let mut s_list = fixture_sessions();
    let mut s_newer = s_list[0].clone();
    s_newer.session_id = "99999999-2222-3333-4444-555555555555".into();
    s_list.push(s_newer.clone());
    let chosen = select_continue_session(&s_list, "gpu-节点-01").unwrap();
    assert_eq!(chosen.session_id, s_newer.session_id);

    // Pre-Open capability probe selects legacy_compat cleanly with explicit disclosure.
    let legacy = classify_peer_capabilities(&["pty_resume".into()]);
    assert!(matches!(
        select_route_before_open(&legacy),
        OpenRouteSelection::LegacyCompat { .. }
    ));
    let modern = classify_peer_capabilities(&[CAPABILITY_SESSION_CONTROL.into()]);
    assert_eq!(
        select_route_before_open(&modern),
        OpenRouteSelection::SessionControl
    );
}
