// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — SSH subsystem `meshharbor-pty@v1` handler and bidirectional
//! channel ⇄ `ssh-pty-host` IPC relay.

use std::time::Duration;

use meshharbor_node_core::pty_resume::{
    DEFAULT_ORPHAN_TTL_SECS, DEFAULT_RING_BYTES, ExitStatusInfo, PROTO_VERSION, RefuseReason,
    RunAsDescriptor, SessionDescriptor, SessionId, SessionMode,
    frame::{AttachFrame, FrameDecoder, HelloFrame, OpenedFrame, WireFrame},
    ipc::{AttachStartFrame, IpcFrame, SpawnSpec},
    now_unix_ms,
    proof::compute_server_proof,
};
use meshharbor_remote_control::models::{SshActivityKind, ssh_limits};
use rand::RngCore;
use russh::ChannelId;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::{
    HostIpcStream, IdempotentSpawnOutcome, ResumeLookup, attach_started_session,
    compute_live_policy_digest, mark_detached, mark_ended, resume_enabled_globally,
    snapshot_enabled_globally, spawn_session_idempotent, verify_and_attach_with_pixels,
};

/// Everything the `meshharbor-pty@v1` subsystem task needs from `ssh::Handler`.
pub struct SubsystemContext {
    pub handle: russh::server::Handle,
    pub channel: ChannelId,
    pub org_id: String,
    pub agent_id: String,
    pub host_key_fp: String,
    pub client_key_fp: String,
    pub client_key_in_authorized_list: bool,
    pub classic_counted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub via_service: bool,
    pub peer: std::net::SocketAddr,
    /// `Some` if the connection authenticated as a fresh grant or key-list session;
    /// `None` if authenticated as `ConnClass::ResumeOnly`.
    pub open_auth: Option<OpenAuthContext>,
    /// `Some` if authenticated as `ConnClass::ResumeOnly` (may ONLY send `Attach`).
    pub resume_only: Option<ResumeLookup>,
    pub activity: Option<(crate::ssh::ActivitySink, Option<String>, String)>,
    pub cancel: tokio_util::sync::CancellationToken,
}

/// Entitlement resolved at auth for `WireFrame::Open`.
pub struct OpenAuthContext {
    pub principal: String,
    pub caller_label: String,
    pub grant_id: Option<String>,
    pub run_as: Result<crate::exec::RunAs, String>,
    pub consent_sentinel: Option<String>,
    pub asker: crate::ssh::Asker,
    pub session_secs: u64,
    pub deadline: Option<tokio::time::Instant>,
    pub resume_allowed: Option<bool>,
    pub key_list_auth: bool,
}

/// Serve one `meshharbor-pty@v1` SSH subsystem channel.
pub async fn run_subsystem(mut ctx: SubsystemContext, mut in_rx: mpsc::Receiver<Vec<u8>>) {
    let mut server_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut server_nonce);

    let mut caps = vec!["bytes".to_string(), "resize_px".to_string()];
    if snapshot_enabled_globally() {
        caps.push("snapshot".to_string());
    }
    let hello = WireFrame::Hello(HelloFrame {
        proto_max: PROTO_VERSION,
        server_nonce,
        caps,
    });
    if send_wire(&ctx.handle, ctx.channel, &hello).await.is_err() {
        return;
    }

    let mut decoder = FrameDecoder::new();
    // Wait up to 10 s for the opening `Open` or `Attach` frame.
    let first = match tokio::time::timeout(
        Duration::from_secs(10),
        read_next_wire(&mut in_rx, &mut decoder),
    )
    .await
    {
        Ok(Ok(Some(frame))) => frame,
        _ => {
            let _ = ctx.handle.close(ctx.channel).await;
            return;
        }
    };

    match first {
        WireFrame::Open(open) => {
            if ctx.resume_only.is_some() {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: "resume-only connection may only Attach to an existing session"
                            .into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }
            let Some(auth) = ctx.open_auth.take() else {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: "no open session entitlement".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            };
            if ctx.via_service
                || !resume_enabled_globally()
                || !(auth.key_list_auth || auth.resume_allowed == Some(true))
            {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: "resumable SSH is disabled by policy on this device".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }
            if open.mode != SessionMode::Pty {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: "only interactive PTY mode is currently enabled".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }

            let run_as = match auth.run_as {
                Ok(r) => r,
                Err(why) => {
                    let _ = send_wire(
                        &ctx.handle,
                        ctx.channel,
                        &WireFrame::Refused(RefuseReason::Policy { detail: why }),
                    )
                    .await;
                    let _ = ctx.handle.close(ctx.channel).await;
                    return;
                }
            };

            // Enforce the exact same operator consent gate as classic shells!
            if let Some(sentinel) = &auth.consent_sentinel
                && let Err(why) = await_subsystem_consent(
                    &auth.asker,
                    &auth.caller_label,
                    sentinel,
                    "open a resumable interactive shell",
                )
                .await
            {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy { detail: why }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }

            let sid = SessionId::generate();
            let now = now_unix_ms();
            // Compute remaining lifetime from the resolved grant deadline so
            // delayed subsystem opens never reset or extend the session clock!
            let ttl_secs = match auth.deadline {
                Some(dl) => {
                    let now_inst = tokio::time::Instant::now();
                    if dl <= now_inst {
                        let _ = send_wire(
                            &ctx.handle,
                            ctx.channel,
                            &WireFrame::Refused(RefuseReason::Expired),
                        )
                        .await;
                        let _ = ctx.handle.close(ctx.channel).await;
                        return;
                    }
                    dl.saturating_duration_since(now_inst)
                        .as_secs()
                        .clamp(1, ssh_limits::MAX_SESSION_SECS)
                }
                None => ssh_limits::clamp_session_secs(auth.session_secs),
            };
            let deadline_ms = now.saturating_add(ttl_secs * 1000);
            let detach_ttl_ms = ttl_secs * 1000;
            let orphan_ttl_ms = DEFAULT_ORPHAN_TTL_SECS * 1000;

            let cmd_digest = open
                .command
                .as_ref()
                .map(|c| hex::encode(Sha256::digest(c.as_bytes())));
            let run_as_desc = match &run_as {
                crate::exec::RunAs::Daemon => RunAsDescriptor::Daemon,
                crate::exec::RunAs::ConsoleUser => RunAsDescriptor::ConsoleUser,
                crate::exec::RunAs::Named(u) => RunAsDescriptor::Named {
                    username: u.clone(),
                    uid: None,
                    gid: None,
                },
            };

            let two_factor_at_ms = if meshharbor_node_core::two_factor::active() {
                Some(now)
            } else {
                None
            };
            let policy_digest = compute_live_policy_digest(auth.key_list_auth);

            let descriptor = SessionDescriptor {
                sid,
                org_id: ctx.org_id.clone(),
                agent_id: ctx.agent_id.clone(),
                principal: auth.principal.clone(),
                grant_id: auth.grant_id.clone(),
                client_key_fp: ctx.client_key_fp.clone(),
                host_key_fp: ctx.host_key_fp.clone(),
                run_as: run_as_desc.clone(),
                mode: open.mode,
                cmd_digest,
                created_ms: now,
                deadline_ms,
                detach_ttl_ms,
                orphan_ttl_ms,
                two_factor_at_ms,
                offline_iat_ms: None,
                offline_exp_ms: None,
                via_service: ctx.via_service,
                key_list_auth: auth.key_list_auth,
                policy_digest,
                epoch: 1,
            };

            let open_req_id = open.open_request_id;
            let open_cols = open.cols;
            let open_rows = open.rows;
            let open_xpixel = open.xpixel;
            let open_ypixel = open.ypixel;

            let spec = SpawnSpec {
                mode: open.mode,
                term: if open.term.is_empty() {
                    "xterm-256color".into()
                } else {
                    open.term
                },
                cols: open_cols,
                rows: open_rows,
                command: open.command,
                env: meshharbor_node_core::pty_resume::filter_open_env(&open.env),
                run_as: run_as_desc,
                ring_bytes: DEFAULT_RING_BYTES as u32,
            };

            // 0.5.0 — Re-check revocation AFTER consent wait and right before
            // spawning the persistent PTY so an admin disconnect during consent
            // or auth can never create a surviving resumable shell.
            if crate::ssh::is_grant_or_principal_revoked(
                &ctx.org_id,
                auth.grant_id.as_deref(),
                &auth.principal,
                &auth.caller_label,
            ) {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Revoked {
                        detail: "session revoked by administrator".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }

            let spawn_outcome = match spawn_session_idempotent(descriptor, spec, open_req_id).await
            {
                Ok(s) => s,
                Err(reason) => {
                    let _ = send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason)).await;
                    let _ = ctx.handle.close(ctx.channel).await;
                    return;
                }
            };

            match spawn_outcome {
                IdempotentSpawnOutcome::Fresh(spawned) => {
                    // Post-spawn tombstone re-check closes the async spawn window.
                    if crate::ssh::is_grant_or_principal_revoked(
                        &ctx.org_id,
                        auth.grant_id.as_deref(),
                        &auth.principal,
                        &auth.caller_label,
                    ) {
                        let _ = super::terminate_session_in_org(
                            &ctx.org_id,
                            &sid.to_hex(),
                            meshharbor_node_core::pty_resume::TerminateReason::Revoked,
                        )
                        .await;
                        let _ = send_wire(
                            &ctx.handle,
                            ctx.channel,
                            &WireFrame::Refused(RefuseReason::Revoked {
                                detail: "session revoked by administrator".into(),
                            }),
                        )
                        .await;
                        let _ = ctx.handle.close(ctx.channel).await;
                        return;
                    }

                    let attach_gen = spawned.attach_gen;
                    let opened = WireFrame::Opened(OpenedFrame {
                        session_id: sid,
                        resume_secret: *spawned.resume_secret,
                        persist: spawned.entry.persist.clone(),
                        deadline_ms,
                        detach_ttl_ms,
                        ring_bytes: DEFAULT_RING_BYTES as u32,
                    });
                    if send_wire(&ctx.handle, ctx.channel, &opened).await.is_err() {
                        mark_detached(&sid, attach_gen);
                        return;
                    }
                    if spawned.entry.persist.survives_restart {
                        crate::ssh::release_classic_connection_slot(&ctx.classic_counted);
                    }

                    if let Some((sink, grant_id, caller)) = &ctx.activity {
                        sink.report(
                            grant_id.clone(),
                            caller,
                            SshActivityKind::Shell,
                            Some(format!("persistent sid={}", sid.short_hex())),
                            None,
                            true,
                        );
                    }

                    let mut client_nonce = [0u8; 32];
                    rand::rng().fill_bytes(&mut client_nonce);
                    let server_proof = compute_server_proof(
                        &spawned.resume_secret,
                        &sid,
                        &client_nonce,
                        &server_nonce,
                    );

                    let mut stream = spawned.stream;
                    let ipc_ok = IpcFrame::Wire(WireFrame::Hello(HelloFrame {
                        proto_max: PROTO_VERSION,
                        server_nonce,
                        caps: Vec::new(),
                    }))
                    .write_to(&mut stream)
                    .await
                    .is_ok()
                        && IpcFrame::Wire(WireFrame::Attach(AttachFrame {
                            session_id: sid,
                            client_nonce,
                            proof: [0u8; 32],
                            last_rx: 0,
                            last_rx_stderr: 0,
                            c2s_next: 0,
                            cols: open_cols,
                            rows: open_rows,
                            xpixel: open_xpixel,
                            ypixel: open_ypixel,
                        }))
                        .write_to(&mut stream)
                        .await
                        .is_ok()
                        && IpcFrame::AttachStart(AttachStartFrame {
                            last_rx: 0,
                            c2s_next_client: 0,
                            cols: open_cols,
                            rows: open_rows,
                            snapshot_allowed: snapshot_enabled_globally(),
                            server_proof,
                        })
                        .write_to(&mut stream)
                        .await
                        .is_ok();
                    if !ipc_ok {
                        mark_detached(&sid, attach_gen);
                        let _ = ctx.handle.close(ctx.channel).await;
                        return;
                    }

                    // Swallow the initial synthetic `Attached` frame from the host on Open,
                    // since the client already received `Opened` and expects live `Data` next.
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        IpcFrame::read_from(&mut stream),
                    )
                    .await
                    {
                        Ok(Ok(Some(IpcFrame::Wire(WireFrame::Attached(_))))) => {}
                        _ => {
                            mark_detached(&sid, attach_gen);
                            let _ = ctx.handle.close(ctx.channel).await;
                            return;
                        }
                    }

                    relay_loop(
                        sid,
                        attach_gen,
                        spawned.entry.host_supports_resize_px,
                        stream,
                        in_rx,
                        decoder,
                        ctx,
                    )
                    .await;
                }
                IdempotentSpawnOutcome::AlreadyStarted(existing_sid) => {
                    warn!(
                        peer = %ctx.peer,
                        sid = %existing_sid.short_hex(),
                        "ssh-persist: idempotent Open retry reusing already-started session without duplicate spawn"
                    );
                    if crate::ssh::is_grant_or_principal_revoked(
                        &ctx.org_id,
                        auth.grant_id.as_deref(),
                        &auth.principal,
                        &auth.caller_label,
                    ) {
                        let _ = super::terminate_session_in_org(
                            &ctx.org_id,
                            &existing_sid.to_hex(),
                            meshharbor_node_core::pty_resume::TerminateReason::Revoked,
                        )
                        .await;
                        let _ = send_wire(
                            &ctx.handle,
                            ctx.channel,
                            &WireFrame::Refused(RefuseReason::Revoked {
                                detail: "session revoked by administrator".into(),
                            }),
                        )
                        .await;
                        let _ = ctx.handle.close(ctx.channel).await;
                        return;
                    }

                    let mut client_nonce = [0u8; 32];
                    rand::rng().fill_bytes(&mut client_nonce);
                    let (attached, resume_secret) = match attach_started_session(
                        &ctx.org_id,
                        &existing_sid,
                        &server_nonce,
                        &client_nonce,
                        &ctx.client_key_fp,
                        ctx.client_key_in_authorized_list,
                        open_cols,
                        open_rows,
                        open_xpixel,
                        open_ypixel,
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(reason) => {
                            let _ = send_wire(
                                &ctx.handle,
                                ctx.channel,
                                &WireFrame::Refused(reason),
                            )
                            .await;
                            let _ = ctx.handle.close(ctx.channel).await;
                            return;
                        }
                    };

                    let attach_gen = attached.attach_gen;
                    let opened = WireFrame::Opened(OpenedFrame {
                        session_id: existing_sid,
                        resume_secret: *resume_secret,
                        persist: attached.entry.persist.clone(),
                        deadline_ms: attached.entry.descriptor.deadline_ms,
                        detach_ttl_ms: attached.entry.descriptor.detach_ttl_ms,
                        ring_bytes: DEFAULT_RING_BYTES as u32,
                    });
                    if send_wire(&ctx.handle, ctx.channel, &opened).await.is_err() {
                        mark_detached(&existing_sid, attach_gen);
                        return;
                    }
                    if attached.entry.persist.survives_restart {
                        crate::ssh::release_classic_connection_slot(&ctx.classic_counted);
                    }
                    relay_loop(
                        existing_sid,
                        attach_gen,
                        attached.entry.host_supports_resize_px,
                        attached.stream,
                        in_rx,
                        decoder,
                        ctx,
                    )
                    .await;
                }
            }
        }

        WireFrame::Attach(attach) => {
            if ctx.via_service || !resume_enabled_globally() {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: "resumable SSH is disabled by policy on this device".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }
            // If auth matched a tombstone, deliver exact terminal reason now.
            if let Some(ResumeLookup::Tombstone { reason, .. }) = ctx.resume_only {
                let _ = send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason)).await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }
            // Enforce that a ResumeOnly connection can ONLY attach to its bound sid.
            if let Some(ResumeLookup::Live(bound_sid)) = ctx.resume_only
                && bound_sid != attach.session_id
            {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::BadProof),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }

            let attached = match verify_and_attach_with_pixels(
                &ctx.org_id,
                &attach.session_id,
                &server_nonce,
                &attach.client_nonce,
                &attach.proof,
                &ctx.host_key_fp,
                &ctx.client_key_fp,
                ctx.client_key_in_authorized_list,
                attach.last_rx,
                attach.c2s_next,
                attach.cols,
                attach.rows,
                attach.xpixel,
                attach.ypixel,
            )
            .await
            {
                Ok(a) => a,
                Err(reason) => {
                    warn!(
                        peer = %ctx.peer,
                        sid = %attach.session_id.short_hex(),
                        ?reason,
                        "ssh-persist: attach refused"
                    );
                    let _ = send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason)).await;
                    let _ = ctx.handle.close(ctx.channel).await;
                    return;
                }
            };

            if attached.entry.persist.survives_restart {
                crate::ssh::release_classic_connection_slot(&ctx.classic_counted);
            }

            info!(
                peer = %ctx.peer,
                sid = %attach.session_id.short_hex(),
                principal = %attached.entry.descriptor.principal,
                "ssh-persist: client reattached to surviving PTY session"
            );

            // Best-effort person-at-the-device awareness log/activity.
            if let Some((sink, grant_id, caller)) = &ctx.activity {
                sink.report(
                    grant_id.clone(),
                    caller,
                    SshActivityKind::Shell,
                    Some(format!("resumed sid={}", attach.session_id.short_hex())),
                    None,
                    true,
                );
            }

            relay_loop(
                attach.session_id,
                attached.attach_gen,
                attached.entry.host_supports_resize_px,
                attached.stream,
                in_rx,
                decoder,
                ctx,
            )
            .await;
        }

        _ => {
            let _ = send_wire(
                &ctx.handle,
                ctx.channel,
                &WireFrame::Refused(RefuseReason::Policy {
                    detail: "expected Open or Attach as first frame".into(),
                }),
            )
            .await;
            let _ = ctx.handle.close(ctx.channel).await;
        }
    }
}

/// Translate client wire frames when relaying to an adopted older v1 PTY host
/// that does not understand `0x16 ResizePx` (preventing `FrameError::UnknownType`).
pub(crate) fn translate_wire_for_host(wf: WireFrame, host_supports_resize_px: bool) -> WireFrame {
    match wf {
        WireFrame::ResizePx { cols, rows, .. } if !host_supports_resize_px => {
            WireFrame::Resize { cols, rows }
        }
        other => other,
    }
}

async fn relay_loop(
    sid: SessionId,
    attach_gen: u64,
    host_supports_resize_px: bool,
    stream: HostIpcStream,
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    mut decoder: FrameDecoder,
    ctx: SubsystemContext,
) {
    let (mut ipc_rd, mut ipc_wr) = tokio::io::split(stream);
    // Dedicated reader task makes `tokio::select!` 100% cancel-safe (partial
    // `IpcFrame::read_from` reads can NEVER be cancelled mid-frame!).
    let (ipc_tx, mut ipc_rx) = mpsc::channel::<IpcFrame>(128);
    let ipc_reader = tokio::spawn(async move {
        while let Ok(Some(frame)) = IpcFrame::read_from(&mut ipc_rd).await {
            if ipc_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    let mut terminated_or_exited = false;
    let mut superseded_flag = false;
    let mut pending_exit: Option<ExitStatusInfo> = None;
    let mut pending_exit_deadline: Option<tokio::time::Instant> = None;

    'outer: loop {
        // First drain any already-buffered client frames from `decoder`.
        while let Ok(Some(wf)) = decoder.next_wire() {
            let is_detach = matches!(wf, WireFrame::Detach);
            let is_term = matches!(wf, WireFrame::Terminate);
            let is_exit_ack = matches!(wf, WireFrame::ExitAck);
            let wf = translate_wire_for_host(wf, host_supports_resize_px);
            let ipc_write_res = IpcFrame::Wire(wf).write_to(&mut ipc_wr).await;
            if is_exit_ack {
                if let Some(st) = pending_exit.take() {
                    mark_ended(&sid, st);
                    terminated_or_exited = true;
                }
                break 'outer;
            }
            if ipc_write_res.is_err() {
                break 'outer;
            }
            if is_detach {
                debug!(sid = %sid.short_hex(), "ssh-persist: client detached cleanly");
                break 'outer;
            }
            if is_term {
                // Wait briefly for the host to confirm child termination with
                // `WireFrame::Exited` so `mh ssh --kill` / `~.` get confirmed exit.
                let wait_until = tokio::time::Instant::now() + Duration::from_secs(3);
                while tokio::time::Instant::now() < wait_until {
                    let rem = wait_until.saturating_duration_since(tokio::time::Instant::now());
                    match tokio::time::timeout(rem, ipc_rx.recv()).await {
                        Ok(Some(IpcFrame::Wire(WireFrame::Exited(st)))) => {
                            mark_ended(&sid, st.clone());
                            terminated_or_exited = true;
                            let _ =
                                send_wire(&ctx.handle, ctx.channel, &WireFrame::Exited(st)).await;
                            break;
                        }
                        Ok(Some(IpcFrame::Wire(other))) => {
                            let _ = send_wire(&ctx.handle, ctx.channel, &other).await;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => break,
                    }
                }
                break 'outer;
            }
        }

        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                // Daemon shutting down or session generation cancelled.
                // Do NOT kill the host here — CloseAccess explicitly calls
                // `ssh_persist::terminate_all`, while restart/update leaves hosts alive!
                break;
            }
            _ = async {
                match pending_exit_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                // Bounded ExitAck linger expired: leave session detached so client
                // can still reconnect and recover final output + exit status.
                break;
            }
            chunk = in_rx.recv() => {
                match chunk {
                    Some(bytes) => {
                        decoder.push(&bytes);
                    }
                    None => break,
                }
            }
            frame = ipc_rx.recv() => {
                match frame {
                    Some(IpcFrame::Wire(wf)) => {
                        let superseded = matches!(
                            wf,
                            WireFrame::Notice(meshharbor_node_core::pty_resume::NoticeKind::Superseded)
                        );
                        let exited_status = if let WireFrame::Exited(ref st) = wf {
                            Some(st.clone())
                        } else {
                            None
                        };
                        if send_wire(&ctx.handle, ctx.channel, &wf).await.is_err() {
                            // Do NOT mark_ended before `Exited` actually wrote
                            // to the SSH channel — a drop right here leaves the
                            // session replayable so the client can reconnect and
                            // receive its final output + exit status.
                            break;
                        }
                        if let Some(st) = exited_status {
                            // Enter bounded ExitedPendingAck linger: keep the
                            // session live until the client explicitly ACKs
                            // receipt of final stdout + Exited (`WireFrame::ExitAck`).
                            pending_exit = Some(st);
                            pending_exit_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_secs(15));
                        }
                        if superseded {
                            superseded_flag = true;
                            break;
                        }
                    }
                    Some(_) => {}
                    None => break,
                }
            }
        }
    }

    ipc_reader.abort();
    if !terminated_or_exited && !superseded_flag {
        mark_detached(&sid, attach_gen);
    }
    let _ = ctx.handle.close(ctx.channel).await;
}

async fn read_next_wire(
    in_rx: &mut mpsc::Receiver<Vec<u8>>,
    decoder: &mut FrameDecoder,
) -> Result<Option<WireFrame>, String> {
    loop {
        if let Some(frame) = decoder.next_wire().map_err(|e| e.to_string())? {
            return Ok(Some(frame));
        }
        match in_rx.recv().await {
            Some(chunk) => decoder.push(&chunk),
            None => return Ok(None),
        }
    }
}

async fn send_wire(
    handle: &russh::server::Handle,
    channel: ChannelId,
    frame: &WireFrame,
) -> Result<(), ()> {
    let raw = frame.encode().map_err(|_| ())?;
    handle.data(channel, raw).await.map_err(|_| ())
}

async fn await_subsystem_consent(
    asker: &crate::ssh::Asker,
    caller: &str,
    sentinel: &str,
    summary: &str,
) -> Result<(), String> {
    crate::ssh::ask_here_for_subsystem(asker, caller, sentinel, summary).await
}

#[cfg(all(test, unix, feature = "ssh-server"))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::oneshot;

    #[test]
    fn translate_wire_for_host_downgrades_resize_px_only_for_legacy_hosts() {
        let px = WireFrame::ResizePx {
            cols: 120,
            rows: 40,
            xpixel: 1440,
            ypixel: 900,
        };
        assert_eq!(
            translate_wire_for_host(px.clone(), false),
            WireFrame::Resize {
                cols: 120,
                rows: 40,
            }
        );
        assert_eq!(translate_wire_for_host(px.clone(), true), px);
    }

    #[tokio::test]
    async fn relay_loop_translates_resize_px_to_legacy_resize_when_host_lacks_cap() {
        struct CaptureServer {
            ready_tx: Option<oneshot::Sender<(russh::server::Handle, ChannelId)>>,
            in_tx: mpsc::Sender<Vec<u8>>,
        }
        impl russh::server::Handler for CaptureServer {
            type Error = russh::Error;

            async fn auth_none(
                &mut self,
                _user: &str,
            ) -> Result<russh::server::Auth, Self::Error> {
                Ok(russh::server::Auth::Accept)
            }

            async fn channel_open_session(
                &mut self,
                channel: russh::Channel<russh::server::Msg>,
                reply: russh::server::ChannelOpenHandle,
                session: &mut russh::server::Session,
            ) -> Result<(), Self::Error> {
                reply.accept().await;
                if let Some(tx) = self.ready_tx.take() {
                    let _ = tx.send((session.handle(), channel.id()));
                }
                Ok(())
            }

            async fn data(
                &mut self,
                _channel: ChannelId,
                data: &[u8],
                _session: &mut russh::server::Session,
            ) -> Result<(), Self::Error> {
                let _ = self.in_tx.send(data.to_vec()).await;
                Ok(())
            }
        }

        struct AcceptAny;
        impl russh::client::Handler for AcceptAny {
            type Error = russh::Error;

            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKey,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }

        let host_key = russh::keys::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[9u8; 32]),
        );
        let server_cfg = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (in_tx, in_rx) = mpsc::channel(16);
        let srv = tokio::spawn(russh::server::run_stream(
            server_cfg,
            server_io,
            CaptureServer {
                ready_tx: Some(ready_tx),
                in_tx,
            },
        ));

        let client_cfg = Arc::new(russh::client::Config::default());
        let mut client = russh::client::connect_stream(client_cfg, client_io, AcceptAny)
            .await
            .unwrap();
        assert!(client.authenticate_none("meshharbor").await.unwrap().success());
        let ch = client.channel_open_session().await.unwrap();

        let (srv_handle, srv_ch_id) = ready_rx.await.unwrap();
        let (daemon_stream, mut host_stream) = tokio::net::UnixStream::pair().unwrap();
        let cancel = tokio_util::sync::CancellationToken::new();
        let ctx = SubsystemContext {
            handle: srv_handle,
            channel: srv_ch_id,
            org_id: "org-test".into(),
            agent_id: "agent-test".into(),
            host_key_fp: "SHA256:host".into(),
            client_key_fp: "SHA256:client".into(),
            client_key_in_authorized_list: false,
            classic_counted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            via_service: false,
            peer: "127.0.0.1:12345".parse().unwrap(),
            open_auth: None,
            resume_only: None,
            activity: None,
            cancel: cancel.clone(),
        };
        let sid = SessionId::generate();
        let relay = tokio::spawn(relay_loop(
            sid,
            1,
            false,
            daemon_stream,
            in_rx,
            FrameDecoder::new(),
            ctx,
        ));

        let raw_px = WireFrame::ResizePx {
            cols: 132,
            rows: 48,
            xpixel: 1320,
            ypixel: 960,
        }
        .encode()
        .unwrap();
        ch.data(&raw_px[..]).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), IpcFrame::read_from(&mut host_stream))
            .await
            .expect("host must receive translated Resize")
            .expect("valid IPC frame")
            .expect("non-EOF");
        assert_eq!(
            received,
            IpcFrame::Wire(WireFrame::Resize {
                cols: 132,
                rows: 48,
            })
        );

        cancel.cancel();
        let _ = relay.await;
        let _ = client
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        srv.abort();
    }
}
