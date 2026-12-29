// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-credential-on-argv transactional Native Terminal Handoff client
//! (`mh ssh _handoff --id <uuid>`).
//!
//! Security & transactional recovery contract:
//! 1. `--id <uuid>` is strictly a non-authorizing rendezvous UUID, NEVER a
//!    bearer credential on process argv.
//! 2. Authenticates independently over OS-ACL-protected LocalAPI, verifying
//!    matching `(principal_id, account_epoch)`.
//! 3. Calls `POST /api/local/session/handoff/{id}/claim` (`ClaimHandoffRecipient`,
//!    strictly single-consumption -> `409 already_claimed` / `410 expired`).
//! 4. Connects to `/api/local/session/stream` using the fenced binary stream
//!    protocol and commits that exact `recipient_binding_id` via
//!    `POST /api/local/session/handoff/{id}/commit`.
//! 5. On an ambiguous/lost commit reply, deterministically queries
//!    `GET /api/local/session/handoff/{id}` (`QueryHandoffStatus`, retained 300s)
//!    to settle whether the handoff committed without blind writer reclaim!

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures::{SinkExt, StreamExt};
use meshharbor_node_core::session::{HandoffState, HandoffTransaction};
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::Message;
use tunnel_core::localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
    SessionStreamRole,
};
use uuid::Uuid;

use crate::local_http::LocalHttpClient;

#[derive(Debug, Deserialize)]
struct HandoffEnvelopeResponse {
    #[allow(dead_code)]
    ok: Option<bool>,
    transaction: HandoffTransaction,
}

#[derive(Debug, Serialize)]
struct ClaimRequestBody {
    recipient_pid: u32,
}

#[derive(Debug, Serialize)]
struct CommitRequestBody {
    recipient_binding_id: Uuid,
}

/// Verified outcome of the transactional handoff handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffCompletion {
    pub handoff_id: Uuid,
    pub session_id: Uuid,
    pub agent_id: String,
    pub host_incarnation: Uuid,
    pub account_epoch: u64,
    pub principal_id: String,
    pub recipient_binding_id: Uuid,
    pub new_writer_gen: u64,
    pub recovered_via_status_query: bool,
    pub stream_connected: bool,
}

/// Execute the complete transactional handoff handshake against a discovered
/// LocalAPI endpoint (`mh ssh _handoff --id <uuid>`).
pub async fn run_handoff_command(handoff_id: Uuid, json: bool) -> Result<i32> {
    let client = LocalHttpClient::discover()
        .await
        .context("discovering local daemon LocalAPI for native terminal handoff")?;
    let pid = std::process::id();
    let result = execute_handoff_transaction(&client, handoff_id, pid, true).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "Handoff committed for session {} (writer_gen {}, binding {}).",
            result.session_id, result.new_writer_gen, result.recipient_binding_id
        );
    }
    Ok(0)
}

/// Execute Claim -> Stream Bind -> Commit (with `QueryHandoffStatus` recovery on
/// ambiguous commit failure) against any loopback LocalAPI client.
pub async fn execute_handoff_transaction(
    client: &LocalHttpClient,
    handoff_id: Uuid,
    recipient_pid: u32,
    connect_stream: bool,
) -> Result<HandoffCompletion> {
    // Step 1: Independently authenticated single-consumption ClaimHandoffRecipient.
    let claim_path = format!("/api/local/session/handoff/{handoff_id}/claim");
    let claimed: HandoffEnvelopeResponse = client
        .post_json(&claim_path, &ClaimRequestBody { recipient_pid })
        .await
        .with_context(|| format!("ClaimHandoffRecipient failed for {handoff_id}"))?;
    let tx = claimed.transaction;

    if tx.handoff_id != handoff_id {
        bail!(
            "LocalAPI handoff ID mismatch: expected {handoff_id}, got {}",
            tx.handoff_id
        );
    }

    let recipient_binding_id = match tx.state {
        HandoffState::Prepared {
            recipient_binding_id,
            ..
        } => recipient_binding_id,
        other => bail!("expected Prepared handoff state after claim, got {other:?}"),
    };

    // Step 2: Connect over dedicated binary `/api/local/session/stream` fenced by
    // `(account_epoch, stream_id, output_generation)` when available.
    let stream_connected = if connect_stream {
        try_verify_local_session_stream(client.base_url(), &tx)
            .await
            .unwrap_or(false)
    } else {
        false
    };

    // Step 3: Commit exact `recipient_binding_id`. On ambiguous/lost commit reply,
    // deterministically settle via `QueryHandoffStatus` (`300s` retention window)!
    let commit_path = format!("/api/local/session/handoff/{handoff_id}/commit");
    let commit_res: Result<HandoffEnvelopeResponse> = client
        .post_json(
            &commit_path,
            &CommitRequestBody {
                recipient_binding_id,
            },
        )
        .await;

    let (committed_tx, recovered_via_status_query) = match commit_res {
        Ok(resp) => (resp.transaction, false),
        Err(commit_err) => {
            // Lost or ambiguous reply: MUST query `QueryHandoffStatus` rather than
            // blindly assuming rollback or reclaiming writer authority.
            let status_path = format!("/api/local/session/handoff/{handoff_id}");
            let status: HandoffEnvelopeResponse = client
                .get_json(&status_path)
                .await
                .map_err(|q_err| {
                    anyhow!(
                        "handoff commit failed ({commit_err}) and QueryHandoffStatus recovery failed ({q_err})"
                    )
                })?;
            match &status.transaction.state {
                HandoffState::Committed { .. } => (status.transaction, true),
                HandoffState::Expired => {
                    bail!("handoff {handoff_id} expired before commit settled")
                }
                HandoffState::Aborted { reason } => {
                    bail!("handoff {handoff_id} aborted ({reason})")
                }
                other => {
                    bail!(
                        "handoff {handoff_id} commit failed ({commit_err}); current state is {other:?}"
                    )
                }
            }
        }
    };

    let new_writer_gen = match committed_tx.state {
        HandoffState::Committed { new_writer_gen } => new_writer_gen,
        other => bail!("expected Committed handoff state, got {other:?}"),
    };

    Ok(HandoffCompletion {
        handoff_id,
        session_id: committed_tx.session_key.session_id,
        agent_id: committed_tx.session_key.agent_id.to_hex(),
        host_incarnation: committed_tx.session_key.host_incarnation,
        account_epoch: committed_tx.account_epoch,
        principal_id: committed_tx.principal_id,
        recipient_binding_id,
        new_writer_gen,
        recovered_via_status_query,
        stream_connected,
    })
}

async fn try_verify_local_session_stream(
    base_http_url: &str,
    tx: &HandoffTransaction,
) -> Result<bool> {
    let ws_base = if let Some(rest) = base_http_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = base_http_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else {
        return Ok(false);
    };
    let ws_url = format!("{ws_base}/api/local/session/stream");
    let connect_fut = tokio_tungstenite::connect_async(&ws_url);
    let Ok(Ok((mut ws, _))) = tokio::time::timeout(Duration::from_secs(3), connect_fut).await
    else {
        return Ok(false);
    };

    let stream_id = Uuid::new_v4();
    let hello = SessionStreamHello {
        agent_id: tx.session_key.agent_id.to_hex(),
        session_id: tx.session_key.session_id,
        host_incarnation: tx.session_key.host_incarnation,
        role: SessionStreamRole::Writer,
        initial_credit_bytes: DEFAULT_INITIAL_CREDIT_BYTES,
    };
    let hello_frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Hello,
        tx.account_epoch,
        stream_id,
        1,
        serde_json::to_vec(&hello)?,
    );
    ws.send(Message::Binary(hello_frame.encode()?.into()))
        .await?;

    let ready = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
    let ok = match ready {
        Ok(Some(Ok(Message::Binary(raw)))) => SessionStreamFrame::decode(&raw)
            .is_ok_and(|f| {
                f.kind == SessionStreamFrameKind::Ready
                    && f.account_epoch == tx.account_epoch
                    && f.stream_id == stream_id
            }),
        _ => false,
    };
    let _ = ws.close(None).await;
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;
    use meshharbor_node_core::session::SessionKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_handoff_server(
        tx_id: Uuid,
        session_key: SessionKey,
        drop_commit_reply: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bound_id = Uuid::new_v4();
        let handle = tokio::spawn(async move {
            let mut claimed = false;
            let mut committed = false;
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let (status, body) = if method == "POST" && path.ends_with("/claim") {
                    if claimed {
                        (
                            "409 Conflict",
                            serde_json::json!({ "error": "already claimed", "code": "already_claimed" }).to_string(),
                        )
                    } else {
                        claimed = true;
                        let tx = HandoffTransaction {
                            handoff_id: tx_id,
                            account_epoch: 7,
                            principal_id: "alice".into(),
                            session_key,
                            expected_writer_gen: 2,
                            state: HandoffState::Prepared {
                                recipient_binding_id: bound_id,
                                recipient_pid: 1234,
                            },
                            created_at_unix_ms: 1000,
                            prepare_expires_at_unix_ms: 31_000,
                            status_retention_until_unix_ms: 301_000,
                        };
                        (
                            "200 OK",
                            serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                        )
                    }
                } else if method == "POST" && path.ends_with("/commit") {
                    committed = true;
                    if drop_commit_reply {
                        // Simulate dropped connection after server-side commit!
                        drop(stream);
                        continue;
                    }
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key,
                        expected_writer_gen: 2,
                        state: HandoffState::Committed { new_writer_gen: 3 },
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else if method == "GET" && path.contains(&tx_id.to_string()) {
                    let state = if committed {
                        HandoffState::Committed { new_writer_gen: 3 }
                    } else {
                        HandoffState::Pending
                    };
                    let tx = HandoffTransaction {
                        handoff_id: tx_id,
                        account_epoch: 7,
                        principal_id: "alice".into(),
                        session_key,
                        expected_writer_gen: 2,
                        state,
                        created_at_unix_ms: 1000,
                        prepare_expires_at_unix_ms: 31_000,
                        status_retention_until_unix_ms: 301_000,
                    };
                    (
                        "200 OK",
                        serde_json::json!({ "ok": true, "transaction": tx }).to_string(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#.to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[tokio::test]
    async fn handoff_recovers_ambiguous_commit_via_query_handoff_status() {
        let tx_id = Uuid::new_v4();
        let skey = SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        };
        let (base_url, srv) = spawn_mock_handoff_server(tx_id, skey, true).await;
        let client = LocalHttpClient::with_base_url(base_url, None).unwrap();

        let done = execute_handoff_transaction(&client, tx_id, 4321, false)
            .await
            .unwrap();
        assert_eq!(done.handoff_id, tx_id);
        assert_eq!(done.new_writer_gen, 3);
        assert!(done.recovered_via_status_query);
        srv.abort();
    }
}
