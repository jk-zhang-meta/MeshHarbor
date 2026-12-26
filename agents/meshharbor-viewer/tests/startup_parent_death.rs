// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Integration test verifying that `meshharbor-viewer --ipc-stdin` exits strictly
//! within 500 ms when its parent closes stdin (parent-death pipe) DURING startup
//! signaling against a stalled server!

use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn parent_death_during_stalled_startup_signaling_exits_under_500ms() {
    // Bind a local TCP listener that accepts the connection and stalls indefinitely
    // (never completes WebSocket handshake), reproducing the 15s startup hang.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stall listener");
    let addr = listener.local_addr().unwrap();
    let accept_thread = std::thread::spawn(move || {
        if let Ok((_sock, _)) = listener.accept() {
            std::thread::sleep(Duration::from_secs(10));
        }
    });

    let bin = env!("CARGO_BIN_EXE_meshharbor-viewer");
    let mut child = Command::new(bin)
        .arg("--ipc-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn meshharbor-viewer");

    let mut stdin = child.stdin.take().expect("child stdin");
    let grant = format!(
        "{{\"schema_version\":1,\"server_url\":\"http://{addr}\",\"ws_token\":\"test-tok\",\"tenant_id\":\"65f100000000000000000001\",\"agent_id\":\"65f100000000000000000002\",\"agent_name\":\"StallTest\",\"permissions\":\"VIEW\"}}\n"
    );
    stdin.write_all(grant.as_bytes()).expect("write grant");
    stdin.flush().expect("flush grant");

    // Let viewer enter `SignalingConnection::connect` against the hanging TCP socket.
    std::thread::sleep(Duration::from_millis(80));

    // Simulate parent death by closing stdin pipe; measure time to clean exit!
    let t0 = Instant::now();
    drop(stdin);

    let output = child.wait_with_output().expect("wait for viewer exit");
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_millis(500),
        "viewer took {:?} to exit after parent stdin EOF during startup (SLA < 500ms)",
        elapsed
    );
    assert!(
        output.status.success(),
        "expected clean exit on parent EOF, got {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"state\":\"closed\"") && stdout.contains("parent_eof"),
        "expected closed/parent_eof stdout JSON line, got: {stdout}"
    );
    drop(accept_thread);
}
