// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! End-to-end integration tests for the `meshharbor-viewer` child-process IPC contract
//! (`wave1_api_contracts.md §3`):
//! - `--ipc-stdin` grant parsing (zero secrets in argv/stdout/stderr)
//! - Structured stdout JSON-lines (`state`, `stats` with `yuvj_normalized`, `error`)
//! - Parent-death stdin EOF exit strictly within 500 ms!

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn viewer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_meshharbor-viewer")
}

#[test]
fn ipc_stdin_emits_state_and_stats_and_exits_within_500ms_on_parent_stdin_eof() {
    let mut child = Command::new(viewer_bin())
        .args(["--ipc-stdin", "--headless-test"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn meshharbor-viewer");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);

    let secret_token = "never-leak-this-scoped-rc-token-xyz";
    let grant = serde_json::json!({
        "schema_version": 1,
        "server_url": "https://www.itachi.fans/meshharbor",
        "ws_token": secret_token,
        "tenant_id": "65f100000000000000000001",
        "agent_id": "65f100000000000000000002",
        "agent_name": "Algorithm",
        "share_grant_id": null,
        "permissions": "VIEW | INPUT | CLIPBOARD | FILES",
        "audio_enabled": false,
        "initial_resolution": { "mode": "fit", "max_w": 1920, "max_h": 1080 },
        "escape_hotkey": "Ctrl+Alt+Shift+Q"
    });
    writeln!(stdin, "{grant}").expect("write grant");
    stdin.flush().expect("flush grant");

    // Expect 3 JSON-lines before closing stdin: state(connecting), state(connected), stats.
    let mut events = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "unexpected stdout EOF before stats event");
        assert!(
            !line.contains(secret_token),
            "ws_token leaked to stdout: {line}"
        );
        let val: serde_json::Value = serde_json::from_str(line.trim()).expect("valid JSON line");
        events.push(val);
    }

    assert_eq!(events[0]["event"], "state");
    assert_eq!(events[0]["state"], "connecting");

    assert_eq!(events[1]["event"], "state");
    assert_eq!(events[1]["state"], "connected");

    assert_eq!(events[2]["event"], "stats");
    assert_eq!(events[2]["codec"], "h264");
    assert_eq!(events[2]["transport"], "webrtc");
    assert_eq!(events[2]["yuvj_normalized"], true);
    assert_eq!(events[2]["width"], 320);
    assert_eq!(events[2]["height"], 180);
    assert!(events[2]["network_ms"].as_f64().is_some());
    assert!(events[2]["decode_ms"].as_f64().is_some());
    assert!(events[2]["present_ms"].as_f64().is_some());

    // Simulate parent crash/exit by closing stdin pipe -> child MUST exit within 500 ms!
    let eof_started = Instant::now();
    drop(stdin);

    let mut final_line = String::new();
    let _ = reader.read_line(&mut final_line);
    let closed_val: serde_json::Value =
        serde_json::from_str(final_line.trim()).expect("closed JSON line");
    assert_eq!(closed_val["event"], "state");
    assert_eq!(closed_val["state"], "closed");
    assert_eq!(closed_val["detail"], "parent_eof");

    let status = child.wait().expect("wait child");
    let elapsed = eof_started.elapsed();
    assert!(status.success(), "expected exit 0, got {status:?}");
    assert!(
        elapsed < Duration::from_millis(500),
        "parent-death EOF shutdown took {elapsed:?} (>= 500 ms SLA)"
    );
}

#[test]
fn rejects_missing_ipc_stdin_and_invalid_schema_with_structured_error_json() {
    let out = Command::new(viewer_bin())
        .output()
        .expect("run without flags");
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let val: serde_json::Value = serde_json::from_str(stdout.trim()).expect("error JSON");
    assert_eq!(val["event"], "error");
    assert_eq!(val["code"], "invalid_args");

    let mut child = Command::new(viewer_bin())
        .args(["--ipc-stdin", "--headless-test"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bad schema");
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"schema_version":99,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}}"#
        )
        .unwrap();
    }
    let out2 = child.wait_with_output().expect("wait bad schema");
    assert!(!out2.status.success());
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let val2: serde_json::Value = serde_json::from_str(stdout2.trim()).expect("error JSON");
    assert_eq!(val2["event"], "error");
    assert_eq!(val2["code"], "invalid_grant");
}

#[test]
fn share_grant_id_and_explicit_shutdown_cmd_over_stdin_exit_cleanly() {
    let mut child = Command::new(viewer_bin())
        .args(["--ipc-stdin", "--headless-test"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn viewer with share_grant_id");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let grant = serde_json::json!({
        "schema_version": 1,
        "server_url": "https://www.itachi.fans/meshharbor",
        "ws_token": "scoped-share-token",
        "tenant_id": "65f100000000000000000001",
        "agent_id": "65f100000000000000000002",
        "agent_name": "Shared-PC",
        "share_grant_id": "65f100000000000000000099",
        "permissions": "VIEW",
        "audio_enabled": false
    });
    writeln!(stdin, "{grant}").unwrap();
    stdin.flush().unwrap();

    // Drain initial 3 events (connecting, connected, stats).
    for _ in 0..3 {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
    }

    // Send explicit shutdown control message while keeping stdin pipe open.
    let started = Instant::now();
    writeln!(stdin, r#"{{"cmd":"shutdown"}}"#).unwrap();
    stdin.flush().unwrap();

    let status = child.wait().expect("wait child");
    assert!(status.success());
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn quic_direct_grant_fields_validate_and_emit_quic_direct_transport_in_stats() {
    let mut child = Command::new(viewer_bin())
        .args(["--ipc-stdin", "--headless-test"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn viewer with quic_direct grant");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let grant = serde_json::json!({
        "schema_version": 1,
        "server_url": "https://www.itachi.fans/meshharbor",
        "ws_token": "scoped-quic-token",
        "tenant_id": "65f100000000000000000001",
        "agent_id": "65f100000000000000000002",
        "agent_name": "Gaming-PC",
        "permissions": "VIEW | INPUT",
        "quic_endpoint": "127.0.0.1:4433",
        "quic_cert_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "preferred_transport": "auto"
    });
    writeln!(stdin, "{grant}").unwrap();
    stdin.flush().unwrap();

    let mut events = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        events.push(serde_json::from_str::<serde_json::Value>(line.trim()).unwrap());
    }
    assert_eq!(events[2]["event"], "stats");
    assert_eq!(events[2]["transport"], "quic_direct");

    drop(stdin);
    let status = child.wait().expect("wait child");
    assert!(status.success());
}
