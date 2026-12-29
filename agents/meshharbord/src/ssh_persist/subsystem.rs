// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — SSH subsystem `meshharbor-pty@v1` handler and bidirectional
//! channel ⇄ `ssh-pty-host` IPC relay.

use std::time::Duration;

use meshharbor_node_core::pty_resume::{
    DEFAULT_RING_BYTES, ExitStatusInfo, PROTO_VERSION, RefuseReason, RunAsDescriptor,
    SessionDescriptor, SessionId, SessionMode,
    frame::{
        AttachFrame, FrameDecoder, HelloFrame, OpenedFrame, WireFrame, encode_raw, read_raw_frame,
        write_raw_frame,
    },
    ipc::{AttachStartFrame, IpcFrame, SpawnSpec},
    now_unix_ms,
    proof::compute_server_proof,
    v2::types::{AttachRequestV2, AttachRole, OpenRequestV2, PROTO_VERSION_V2, SessionTtl},
};
use meshharbor_remote_control::models::SshActivityKind;
use rand::RngCore;
use russh::ChannelId;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::{
    HostIpcStream, IdempotentSpawnOutcome, ResumeLookup, SpawnV2Options, attach_started_session,
    catalog_ops, compute_live_policy_digest, handle_mgmt_request_v2, mark_detached, mark_ended,
    mark_watcher_detached, resolve_session_ttl, resume_enabled_globally, snapshot_enabled_globally,
    spawn_session_idempotent_v2,
    v2_proto::{
        AttachedV2, MgmtRequestV2, OpenedV2, WIRE_V2_ATTACH, WIRE_V2_ATTACHED, WIRE_V2_META_UPDATE,
        WIRE_V2_MGMT_REQ, WIRE_V2_MGMT_RESP, WIRE_V2_OPEN, WIRE_V2_OPENED,
    },
    verify_and_attach_v2, verify_and_attach_with_pixels,
};
use crate::ssh_pty_host::{
    AttachStartV2, AttachedV2Host, HostStateRespV2, IPC_V2_ATTACH_START, IPC_V2_ATTACHED,
    IPC_V2_META_PUSH,
};

/// Everything the `meshharbor-pty@v1` / `meshharbor-pty@v2` subsystem task needs from `ssh::Handler`.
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
    /// `true` when negotiated over `meshharbor-pty@v2`; `false` for legacy `meshharbor-pty@v1`.
    pub protocol_v2: bool,
    /// When set (shared-device stream), cancelling this token revokes/terminates
    /// the spawned persistent PTY immediately rather than detaching it, and TTL
    /// is bounded to the shared lease `session_secs`.
    pub shared_lease_cancel: Option<tokio_util::sync::CancellationToken>,
    pub peer: std::net::SocketAddr,
    /// `Some` if the connection authenticated as a fresh grant or key-list session;
    /// `None` if authenticated as `ConnClass::ResumeOnly`.
    pub open_auth: Option<OpenAuthContext>,
    /// `Some` if authenticated as `ConnClass::ResumeOnly` (may ONLY send `Attach` or scoped `Mgmt`).
    pub resume_only: Option<ResumeLookup>,
    pub activity: Option<(crate::ssh::ActivitySink, Option<String>, String)>,
    /// Unconditional lightweight lifecycle sink (`Ended` envelope only, never
    /// commands/PTY content) so `BUG-01` completion signals work even when
    /// `ssh_activity_log` is off.
    pub lifecycle_activity: Option<(crate::ssh::ActivitySink, Option<String>, String)>,
    /// Synchronously reserved before spawning `run_subsystem` so `Handler::drop`
    /// cannot emit a premature `Ended` while an `Open` is queued or running (`Codex R3 #1`).
    pub(crate) pending_open_guard: Option<super::PendingGrantOpenGuard>,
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

/// Serve one `meshharbor-pty@v1` or `meshharbor-pty@v2` SSH subsystem channel.
pub async fn run_subsystem(mut ctx: SubsystemContext, mut in_rx: mpsc::Receiver<Vec<u8>>) {
    let mut server_nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut server_nonce);

    let mut caps = vec!["bytes".to_string(), "resize_px".to_string()];
    if snapshot_enabled_globally() {
        caps.push("snapshot".to_string());
    }
    if ctx.protocol_v2 {
        caps.extend([
            "v2".to_string(),
            "watch".to_string(),
            "takeover".to_string(),
            "mgmt".to_string(),
            "flood_coalesce".to_string(),
        ]);
    }
    let hello = WireFrame::Hello(HelloFrame {
        proto_max: if ctx.protocol_v2 {
            PROTO_VERSION_V2
        } else {
            PROTO_VERSION
        },
        server_nonce,
        caps,
    });
    if send_wire(&ctx.handle, ctx.channel, &hello).await.is_err() {
        return;
    }

    let mut decoder = FrameDecoder::new();
    // Wait up to 10 s for the opening `Open` / `Attach` / `Mgmt` frame.
    let (first_ty, first_body) = match tokio::time::timeout(
        Duration::from_secs(10),
        read_next_raw(&mut in_rx, &mut decoder),
    )
    .await
    {
        Ok(Ok(Some(raw))) => raw,
        _ => {
            let _ = ctx.handle.close(ctx.channel).await;
            return;
        }
    };

    // ── Non-attaching v2 target management RPC (`WIRE_V2_MGMT_REQ`) ──
    if first_ty == WIRE_V2_MGMT_REQ {
        let mut cur_body = first_body;
        let bound_sid_only = match &ctx.resume_only {
            Some(ResumeLookup::Live(sid)) => Some(*sid),
            Some(ResumeLookup::Tombstone { sid, .. }) => Some(*sid),
            _ => None,
        };
        let principal = ctx.open_auth.as_ref().map(|a| a.principal.as_str());
        loop {
            let resp = match serde_json::from_slice::<MgmtRequestV2>(&cur_body) {
                Ok(req) => handle_mgmt_request_v2(&ctx.org_id, principal, bound_sid_only, req).await,
                Err(e) => super::v2_proto::MgmtResponseV2::err(format!("malformed mgmt request: {e}")),
            };
            if send_raw_json(&ctx.handle, ctx.channel, WIRE_V2_MGMT_RESP, &resp)
                .await
                .is_err()
            {
                break;
            }
            // Allow pipelining additional management requests on the same channel.
            match tokio::time::timeout(
                Duration::from_secs(5),
                read_next_raw(&mut in_rx, &mut decoder),
            )
            .await
            {
                Ok(Ok(Some((WIRE_V2_MGMT_REQ, next_body)))) => {
                    cur_body = next_body;
                }
                _ => break,
            }
        }
        let _ = ctx.handle.close(ctx.channel).await;
        return;
    }

    // ── V2 1-RTT Open (`WIRE_V2_OPEN` -> `OpenRequestV2`) ──
    if first_ty == WIRE_V2_OPEN {
        let open_v2 = match serde_json::from_slice::<OpenRequestV2>(&first_body) {
            Ok(o) => o,
            Err(e) => {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: format!("malformed OpenRequestV2: {e}"),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }
        };
        handle_open_v2(ctx, in_rx, decoder, server_nonce, open_v2).await;
        return;
    }

    // ── V2 Attach / Watch / Takeover (`WIRE_V2_ATTACH` -> `AttachRequestV2`) ──
    if first_ty == WIRE_V2_ATTACH {
        let attach_v2 = match serde_json::from_slice::<AttachRequestV2>(&first_body) {
            Ok(a) => a,
            Err(e) => {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Policy {
                        detail: format!("malformed AttachRequestV2: {e}"),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }
        };
        handle_attach_v2(ctx, in_rx, decoder, server_nonce, attach_v2).await;
        return;
    }

    let first = match WireFrame::decode_parts(first_ty, &first_body) {
        Ok(frame) => frame,
        Err(_) => {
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
            if !resume_enabled_globally()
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

            // Refuse immediately if the parent SSH generation was cancelled
            // before opening (`Codex R4 F1`).
            if ctx.cancel.is_cancelled() {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Revoked {
                        detail: "SSH grant cancelled before durable PTY spawn".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }

            // Transfer the synchronously-reserved pending-open guard (or reserve
            // one if invoked directly in tests) across consent wait and async spawn
            // so a transport disconnect mid-open never marks the grant complete (`BUG-01`).
            let _pending_open_guard = ctx.pending_open_guard.take().unwrap_or_else(|| {
                super::begin_pending_open_for_grant(
                    &ctx.org_id,
                    auth.grant_id.as_deref(),
                    ctx.lifecycle_activity.as_ref().or(ctx.activity.as_ref()),
                )
            });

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

            // Re-check generation cancellation AFTER consent wait so V1 Open
            // cannot escape a `close_all_and_wait` sweep (`Codex R4 F1`).
            if ctx.cancel.is_cancelled() {
                let _ = send_wire(
                    &ctx.handle,
                    ctx.channel,
                    &WireFrame::Refused(RefuseReason::Revoked {
                        detail: "SSH grant cancelled before durable PTY spawn".into(),
                    }),
                )
                .await;
                let _ = ctx.handle.close(ctx.channel).await;
                return;
            }

            let sid = SessionId::generate();
            let now = now_unix_ms();
            // SSH v2 TTL policy: default 7d (or configured `forever`), orphan
            // survival ALWAYS inherits remaining detached TTL — never a hidden
            // 10-minute kill! Shared-device streams clamp TTL to the share lease.
            let effective_ttl = if ctx.shared_lease_cancel.is_some() {
                SessionTtl::DurationSecs(auth.session_secs.max(1))
            } else {
                resolve_session_ttl(None)
            };
            let (deadline_ms, detach_ttl_ms, orphan_ttl_ms) = match effective_ttl {
                SessionTtl::Forever => (u64::MAX, u64::MAX, u64::MAX),
                SessionTtl::DurationSecs(secs) => {
                    let ms = secs.saturating_mul(1000);
                    let dl = now.saturating_add(ms);
                    let rem = SessionTtl::remaining_detach_ttl_ms(Some(dl), now);
                    let orphan = SessionTtl::orphan_ttl_ms(rem).unwrap_or(ms);
                    (dl, ms, orphan)
                }
            };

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

            let v2_opts = SpawnV2Options {
                ttl: Some(effective_ttl),
                shell_or_cmd: open.command.clone(),
                cancel: Some(ctx.cancel.clone()),
                ..Default::default()
            };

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

            let spawn_outcome =
                match spawn_session_idempotent_v2(descriptor, spec, open_req_id, v2_opts).await {
                    Ok(s) => s,
                    Err(reason) => {
                        let _ =
                            send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason)).await;
                        let _ = ctx.handle.close(ctx.channel).await;
                        return;
                    }
                };

            match spawn_outcome {
                IdempotentSpawnOutcome::Fresh(spawned) => {
                    // Post-spawn tombstone + generation-cancel re-check closes the async spawn window (`Codex R4 F1`).
                    if ctx.cancel.is_cancelled()
                        || crate::ssh::is_grant_or_principal_revoked(
                            &ctx.org_id,
                            auth.grant_id.as_deref(),
                            &auth.principal,
                            &auth.caller_label,
                        )
                    {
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
                    if let Some(shared_cancel) = ctx.shared_lease_cancel.clone() {
                        let org_clone = ctx.org_id.clone();
                        let sid_hex = sid.to_hex();
                        tokio::spawn(async move {
                            shared_cancel.cancelled().await;
                            let _ = super::terminate_session_in_org(
                                &org_clone,
                                &sid_hex,
                                meshharbor_node_core::pty_resume::TerminateReason::Revoked,
                            )
                            .await;
                        });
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
            if !resume_enabled_globally() {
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

async fn handle_open_v2(
    mut ctx: SubsystemContext,
    in_rx: mpsc::Receiver<Vec<u8>>,
    decoder: FrameDecoder,
    server_nonce: [u8; 32],
    open: OpenRequestV2,
) {
    if ctx.resume_only.is_some() {
        let _ = send_wire(
            &ctx.handle,
            ctx.channel,
            &WireFrame::Refused(RefuseReason::Policy {
                detail: "resume-only connection may only Attach to an existing session".into(),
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
    if !resume_enabled_globally()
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

    // Refuse immediately if the parent transport/grant was already cancelled or
    // revoked before opening (`Codex R3 #1`).
    if ctx.cancel.is_cancelled() {
        let _ = send_wire(
            &ctx.handle,
            ctx.channel,
            &WireFrame::Refused(RefuseReason::Revoked {
                detail: "SSH grant cancelled before durable PTY spawn".into(),
            }),
        )
        .await;
        let _ = ctx.handle.close(ctx.channel).await;
        return;
    }

    // Transfer the synchronously-reserved pending-open guard (or reserve one
    // if invoked directly in tests) across consent wait and async spawn.
    let _pending_open_guard = ctx.pending_open_guard.take().unwrap_or_else(|| {
        super::begin_pending_open_for_grant(
            &ctx.org_id,
            auth.grant_id.as_deref(),
            ctx.lifecycle_activity.as_ref().or(ctx.activity.as_ref()),
        )
    });

    if let Some(sentinel) = &auth.consent_sentinel
        && let Err(why) = await_subsystem_consent(
            &auth.asker,
            &auth.caller_label,
            sentinel,
            "open a durable SSH v2 interactive shell",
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

    // Re-check cancellation AFTER consent wait so a revocation/disconnect
    // during consent never spawns an orphaned durable PTY (`Codex R3 #1`).
    if ctx.cancel.is_cancelled() {
        let _ = send_wire(
            &ctx.handle,
            ctx.channel,
            &WireFrame::Refused(RefuseReason::Revoked {
                detail: "SSH grant cancelled before durable PTY spawn".into(),
            }),
        )
        .await;
        let _ = ctx.handle.close(ctx.channel).await;
        return;
    }

    let sid = open.session_id.unwrap_or_else(SessionId::generate);
    let now = now_unix_ms();
    let effective_ttl = if ctx.shared_lease_cancel.is_some() {
        let cap = auth.session_secs.max(1);
        match resolve_session_ttl(open.ttl) {
            SessionTtl::Forever => SessionTtl::DurationSecs(cap),
            SessionTtl::DurationSecs(s) => SessionTtl::DurationSecs(s.min(cap)),
        }
    } else {
        resolve_session_ttl(open.ttl)
    };
    let (deadline_ms, detach_ttl_ms, orphan_ttl_ms) = match effective_ttl {
        SessionTtl::Forever => (u64::MAX, u64::MAX, u64::MAX),
        SessionTtl::DurationSecs(secs) => {
            let ms = secs.saturating_mul(1000);
            let dl = now.saturating_add(ms);
            let rem = SessionTtl::remaining_detach_ttl_ms(Some(dl), now);
            let orphan = SessionTtl::orphan_ttl_ms(rem).unwrap_or(ms);
            (dl, ms, orphan)
        }
    };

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

    let notify_policy = open.notify_enabled.map(|enabled| {
        if enabled {
            meshharbor_node_core::session::NotifyPolicy::Default
        } else {
            meshharbor_node_core::session::NotifyPolicy::Never
        }
    });
    let v2_opts = SpawnV2Options {
        name: open.name.clone(),
        tags: open.tags.clone(),
        ttl: Some(effective_ttl),
        desired_carrier: open.desired_carrier,
        shell_or_cmd: open.command.clone(),
        host_name: None,
        record_opt_out: open.record_opt_out,
        notify_policy,
        cancel: Some(ctx.cancel.clone()),
        ..Default::default()
    };

    let (eff_ram, _) = catalog_ops::probe_effective_ram_and_avail();
    let tier_ring = meshharbor_node_core::pty_resume::v2::SessionWarningThresholds::for_effective_ram(
        eff_ram,
    )
    .ring_bytes as u32;

    let spec = SpawnSpec {
        mode: open.mode,
        term: if open.term.is_empty() {
            "xterm-256color".into()
        } else {
            open.term.clone()
        },
        cols: open.cols,
        rows: open.rows,
        command: open.command.clone(),
        env: meshharbor_node_core::pty_resume::filter_open_env(&open.env),
        run_as: run_as_desc,
        ring_bytes: tier_ring,
    };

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

    let spawn_outcome = match spawn_session_idempotent_v2(
        descriptor,
        spec,
        open.open_request_id,
        v2_opts,
    )
    .await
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
            if ctx.cancel.is_cancelled()
                || crate::ssh::is_grant_or_principal_revoked(
                    &ctx.org_id,
                    auth.grant_id.as_deref(),
                    &auth.principal,
                    &auth.caller_label,
                )
            {
                let _ = super::terminate_session_in_org(
                    &ctx.org_id,
                    &spawned.entry.sid.to_hex(),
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
            let server_proof = compute_server_proof(
                &spawned.resume_secret,
                &spawned.entry.sid,
                &open.client_nonce,
                &server_nonce,
            );
            let mut stream = spawned.stream;
            let (bound_epoch, bound_candidate_id) = match attach_fresh_v2_on_host(
                &mut stream,
                spawned.entry.host_supports_v2,
                spawned.entry.sid,
                server_nonce,
                open.client_nonce,
                open.cols,
                open.rows,
                open.xpixel,
                open.ypixel,
                snapshot_enabled_globally(),
                server_proof,
            )
            .await
            {
                Ok(pair) => pair,
                Err(detail) => {
                    mark_detached(&spawned.entry.sid, attach_gen);
                    let _ = send_wire(
                        &ctx.handle,
                        ctx.channel,
                        &WireFrame::Refused(RefuseReason::Internal { detail }),
                    )
                    .await;
                    let _ = ctx.handle.close(ctx.channel).await;
                    return;
                }
            };
            let opened_v2 = OpenedV2 {
                session_id: spawned.entry.sid,
                resume_secret: *spawned.resume_secret,
                persist: spawned.entry.persist.clone(),
                meta: spawned.entry.meta.clone(),
                epoch: bound_epoch,
                ring_bytes: tier_ring,
                detached_count_on_host: spawned.detached_count_on_host,
                warnings: spawned.warnings.clone(),
                candidate_id: bound_candidate_id,
            };
            if send_raw_json(&ctx.handle, ctx.channel, WIRE_V2_OPENED, &opened_v2)
                .await
                .is_err()
            {
                mark_detached(&spawned.entry.sid, attach_gen);
                return;
            }
            if spawned.entry.persist.survives_restart {
                crate::ssh::release_classic_connection_slot(&ctx.classic_counted);
            }
            if let Some(shared_cancel) = ctx.shared_lease_cancel.clone() {
                let org_clone = ctx.org_id.clone();
                let sid_hex = spawned.entry.sid.to_hex();
                tokio::spawn(async move {
                    shared_cancel.cancelled().await;
                    let _ = super::terminate_session_in_org(
                        &org_clone,
                        &sid_hex,
                        meshharbor_node_core::pty_resume::TerminateReason::Revoked,
                    )
                    .await;
                });
            }
            if let Some((sink, grant_id, caller)) = &ctx.activity {
                sink.report(
                    grant_id.clone(),
                    caller,
                    SshActivityKind::Shell,
                    Some(format!("persistent-v2 sid={}", spawned.entry.sid.short_hex())),
                    None,
                    true,
                );
            }
            relay_loop_ex(
                spawned.entry.sid,
                attach_gen,
                spawned.entry.host_supports_resize_px,
                false,
                stream,
                in_rx,
                decoder,
                ctx,
            )
            .await;
        }
        IdempotentSpawnOutcome::AlreadyStarted(existing_sid) => {
            let mut client_nonce = open.client_nonce;
            if client_nonce == [0u8; 32] {
                rand::rng().fill_bytes(&mut client_nonce);
            }
            let (attached, resume_secret) = match attach_started_session(
                &ctx.org_id,
                &existing_sid,
                &server_nonce,
                &client_nonce,
                &ctx.client_key_fp,
                ctx.client_key_in_authorized_list,
                open.cols,
                open.rows,
                open.xpixel,
                open.ypixel,
            )
            .await
            {
                Ok(res) => res,
                Err(reason) => {
                    let _ = send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason)).await;
                    let _ = ctx.handle.close(ctx.channel).await;
                    return;
                }
            };
            let warnings = catalog_ops::evaluate_live_host_warnings(
                Some(&ctx.org_id),
                Some(&attached.entry.descriptor.principal),
            );
            let opened_v2 = OpenedV2 {
                session_id: existing_sid,
                resume_secret: *resume_secret,
                persist: attached.entry.persist.clone(),
                meta: attached.entry.meta.clone(),
                epoch: 1,
                ring_bytes: attached.entry.meta.ring_bytes,
                detached_count_on_host: 0,
                warnings,
                candidate_id: None,
            };
            if send_raw_json(&ctx.handle, ctx.channel, WIRE_V2_OPENED, &opened_v2)
                .await
                .is_err()
            {
                mark_detached(&existing_sid, attached.attach_gen);
                return;
            }
            if attached.entry.persist.survives_restart {
                crate::ssh::release_classic_connection_slot(&ctx.classic_counted);
            }
            relay_loop_ex(
                existing_sid,
                attached.attach_gen,
                attached.entry.host_supports_resize_px,
                false,
                attached.stream,
                in_rx,
                decoder,
                ctx,
            )
            .await;
        }
    }
}

/// Attach a freshly spawned v2 session to `ssh-pty-host` using `IPC_V2_ATTACH_START`
/// with a real stable `candidate_id` (avoiding the legacy synthetic `[0xAA..conn_id]`
/// owner that caused the first make-before-break reconnect to hit `Busy`).
///
/// Falls back cleanly to legacy `IpcFrame::AttachStart` only when talking to a
/// pre-v2 `ssh-pty-host`.
#[allow(clippy::too_many_arguments)]
async fn attach_fresh_v2_on_host<S>(
    stream: &mut S,
    host_supports_v2: bool,
    sid: SessionId,
    server_nonce: [u8; 32],
    client_nonce: [u8; 32],
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    snapshot_allowed: bool,
    server_proof: [u8; 32],
) -> Result<(u64, Option<[u8; 16]>), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    IpcFrame::Wire(WireFrame::Hello(HelloFrame {
        proto_max: PROTO_VERSION,
        server_nonce,
        caps: Vec::new(),
    }))
    .write_to(stream)
    .await
    .map_err(|e| format!("send host hello nonces: {e}"))?;

    IpcFrame::Wire(WireFrame::Attach(AttachFrame {
        session_id: sid,
        client_nonce,
        proof: [0u8; 32],
        last_rx: 0,
        last_rx_stderr: 0,
        c2s_next: 0,
        cols,
        rows,
        xpixel,
        ypixel,
    }))
    .write_to(stream)
    .await
    .map_err(|e| format!("send host attach context: {e}"))?;

    if host_supports_v2 {
        let mut open_candidate_id = [0u8; 16];
        rand::rng().fill_bytes(&mut open_candidate_id);
        let req_v2 = AttachStartV2 {
            role: AttachRole::Controller,
            epoch: 1,
            candidate_id: open_candidate_id,
            last_rx: 0,
            c2s_next_client: 0,
            cols,
            rows,
            xpixel,
            ypixel,
            snapshot_allowed,
            server_proof,
        };
        let body = serde_json::to_vec(&req_v2)
            .map_err(|e| format!("encode AttachStartV2: {e}"))?;
        write_raw_frame(stream, IPC_V2_ATTACH_START, &body)
            .await
            .map_err(|e| format!("send AttachStartV2: {e}"))?;

        match tokio::time::timeout(Duration::from_secs(2), read_raw_frame(stream)).await {
            Ok(Ok(Some((IPC_V2_ATTACHED, resp_body)))) => {
                let attached: AttachedV2Host = serde_json::from_slice(&resp_body)
                    .map_err(|e| format!("decode AttachedV2Host: {e}"))?;
                Ok((attached.epoch.max(1), Some(open_candidate_id)))
            }
            Ok(Ok(Some((ty, resp_body)))) => match IpcFrame::decode_parts(ty, &resp_body) {
                Ok(IpcFrame::Wire(WireFrame::Refused(r))) => {
                    Err(format!("host refused fresh v2 attach: {r:?}"))
                }
                other => Err(format!("unexpected host reply to v2 open attach: {other:?}")),
            },
            _ => Err("timed out waiting for host AttachedV2 on open".into()),
        }
    } else {
        IpcFrame::AttachStart(AttachStartFrame {
            last_rx: 0,
            c2s_next_client: 0,
            cols,
            rows,
            snapshot_allowed,
            server_proof,
        })
        .write_to(stream)
        .await
        .map_err(|e| format!("send legacy AttachStart: {e}"))?;

        match tokio::time::timeout(Duration::from_secs(2), IpcFrame::read_from(stream)).await {
            Ok(Ok(Some(IpcFrame::Wire(WireFrame::Attached(_))))) => Ok((1, None)),
            _ => Err("timed out waiting for legacy host Attached on open".into()),
        }
    }
}

async fn handle_attach_v2(
    ctx: SubsystemContext,
    in_rx: mpsc::Receiver<Vec<u8>>,
    decoder: FrameDecoder,
    server_nonce: [u8; 32],
    attach: AttachRequestV2,
) {
    if !resume_enabled_globally() {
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
    if let Some(ResumeLookup::Tombstone { reason, .. }) = &ctx.resume_only {
        let _ = send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason.clone())).await;
        let _ = ctx.handle.close(ctx.channel).await;
        return;
    }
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

    let attached = match verify_and_attach_v2(
        &ctx.org_id,
        &attach.session_id,
        attach.role,
        attach.epoch,
        attach.candidate_id,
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
            let _ = send_wire(&ctx.handle, ctx.channel, &WireFrame::Refused(reason)).await;
            let _ = ctx.handle.close(ctx.channel).await;
            return;
        }
    };

    let attached_wire = AttachedV2 {
        server_proof: attached.attached_host.server_proof,
        replay: attached.attached_host.replay,
        replay_base_seq: attached.attached_host.replay_base_seq,
        s2c_head: attached.attached_host.s2c_head,
        gap_bytes: attached.attached_host.gap_bytes,
        c2s_acked: attached.attached_host.c2s_acked,
        epoch: attached.attached_host.epoch,
        role: attached.attached_host.role,
        meta: attached.entry.meta.clone(),
        warnings: attached.warnings.clone(),
    };
    let is_watcher = attach.role == AttachRole::Watch;
    if send_raw_json(&ctx.handle, ctx.channel, WIRE_V2_ATTACHED, &attached_wire)
        .await
        .is_err()
    {
        if is_watcher {
            mark_watcher_detached(&attach.session_id);
        } else {
            mark_detached(&attach.session_id, attached.attach_gen);
        }
        return;
    }

    if attached.entry.persist.survives_restart {
        crate::ssh::release_classic_connection_slot(&ctx.classic_counted);
    }

    relay_loop_ex(
        attach.session_id,
        attached.attach_gen,
        attached.entry.host_supports_resize_px,
        is_watcher,
        attached.stream,
        in_rx,
        decoder,
        ctx,
    )
    .await;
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
    in_rx: mpsc::Receiver<Vec<u8>>,
    decoder: FrameDecoder,
    ctx: SubsystemContext,
) {
    relay_loop_ex(
        sid,
        attach_gen,
        host_supports_resize_px,
        false,
        stream,
        in_rx,
        decoder,
        ctx,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn relay_loop_ex(
    sid: SessionId,
    attach_gen: u64,
    host_supports_resize_px: bool,
    is_watcher: bool,
    stream: HostIpcStream,
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    mut decoder: FrameDecoder,
    ctx: SubsystemContext,
) {
    enum RelayIpcMsg {
        Frame(IpcFrame),
        MetaPush(HostStateRespV2),
    }

    let (mut ipc_rd, mut ipc_wr) = tokio::io::split(stream);
    let (ipc_tx, mut ipc_rx) = mpsc::channel::<RelayIpcMsg>(128);
    let ipc_reader = tokio::spawn(async move {
        while let Ok(Some((ty, body))) = read_raw_frame(&mut ipc_rd).await {
            if ty == IPC_V2_META_PUSH {
                if let Ok(hs) = serde_json::from_slice::<HostStateRespV2>(&body)
                    && ipc_tx.send(RelayIpcMsg::MetaPush(hs)).await.is_err()
                {
                    break;
                }
                continue;
            }
            if let Ok(frame) = IpcFrame::decode_parts(ty, &body)
                && ipc_tx.send(RelayIpcMsg::Frame(frame)).await.is_err()
            {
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
            // Read-only watchers may only send Ping/Pong/Ack/Detach!
            if is_watcher
                && !matches!(
                    wf,
                    WireFrame::Ping { .. }
                        | WireFrame::Pong { .. }
                        | WireFrame::Ack { .. }
                        | WireFrame::Detach
                )
            {
                continue;
            }
            let wf = translate_wire_for_host(wf, host_supports_resize_px);
            let ipc_write_res = IpcFrame::Wire(wf).write_to(&mut ipc_wr).await;
            if is_exit_ack && !is_watcher {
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
                debug!(sid = %sid.short_hex(), is_watcher, "ssh-persist: client detached cleanly");
                break 'outer;
            }
            if is_term && !is_watcher {
                let wait_until = tokio::time::Instant::now() + Duration::from_secs(3);
                while tokio::time::Instant::now() < wait_until {
                    let rem = wait_until.saturating_duration_since(tokio::time::Instant::now());
                    match tokio::time::timeout(rem, ipc_rx.recv()).await {
                        Ok(Some(RelayIpcMsg::Frame(IpcFrame::Wire(WireFrame::Exited(st))))) => {
                            mark_ended(&sid, st.clone());
                            terminated_or_exited = true;
                            let _ =
                                send_wire(&ctx.handle, ctx.channel, &WireFrame::Exited(st)).await;
                            break;
                        }
                        Ok(Some(RelayIpcMsg::Frame(IpcFrame::Wire(other)))) => {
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
                break;
            }
            _ = async {
                match pending_exit_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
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
            msg = ipc_rx.recv() => {
                match msg {
                    Some(RelayIpcMsg::MetaPush(hs)) => {
                        if let Some(meta) = catalog_ops::sync_host_state_into_registry(&sid, &hs)
                            && ctx.protocol_v2
                        {
                            let _ = send_raw_json(
                                &ctx.handle,
                                ctx.channel,
                                WIRE_V2_META_UPDATE,
                                &meta,
                            )
                            .await;
                        }
                    }
                    Some(RelayIpcMsg::Frame(IpcFrame::Wire(wf))) => {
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
                            break;
                        }
                        if let Some(st) = exited_status && !is_watcher {
                            pending_exit = Some(st);
                            pending_exit_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_secs(15));
                        }
                        if superseded {
                            superseded_flag = true;
                            break;
                        }
                    }
                    Some(RelayIpcMsg::Frame(_)) => {}
                    None => break,
                }
            }
        }
    }

    ipc_reader.abort();
    if is_watcher {
        mark_watcher_detached(&sid);
    } else if !terminated_or_exited && !superseded_flag {
        mark_detached(&sid, attach_gen);
    }
    let _ = ctx.handle.close(ctx.channel).await;
}

async fn read_next_raw(
    in_rx: &mut mpsc::Receiver<Vec<u8>>,
    decoder: &mut FrameDecoder,
) -> Result<Option<(u8, Vec<u8>)>, String> {
    loop {
        if let Some(raw) = decoder.next_raw().map_err(|e| e.to_string())? {
            return Ok(Some(raw));
        }
        match in_rx.recv().await {
            Some(chunk) => decoder.push(&chunk),
            None => return Ok(None),
        }
    }
}

async fn send_raw_json<T: serde::Serialize>(
    handle: &russh::server::Handle,
    channel: ChannelId,
    frame_type: u8,
    val: &T,
) -> Result<(), ()> {
    let body = serde_json::to_vec(val).map_err(|_| ())?;
    let raw = encode_raw(frame_type, &body).map_err(|_| ())?;
    handle.data(channel, raw).await.map_err(|_| ())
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
            protocol_v2: false,
            shared_lease_cancel: None,
            peer: "127.0.0.1:12345".parse().unwrap(),
            open_auth: None,
            resume_only: None,
            activity: None,
            lifecycle_activity: None,
            pending_open_guard: None,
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

    #[tokio::test]
    async fn fresh_v2_open_binds_stable_candidate_id_for_first_make_before_break_reconnect() {
        use meshharbor_node_core::pty_resume::ReplayKind;
        use meshharbor_remote_control::stream_v2::{
            AttachmentEpoch, AttachmentFence, CandidateAction, StreamRole,
        };

        let sid = SessionId::generate();
        let server_nonce = [0x11u8; 32];
        let client_nonce = [0x22u8; 32];
        let server_proof = [0x33u8; 32];

        let (mut daemon_io, mut host_io) = tokio::io::duplex(16 * 1024);

        // Simulated v2 ssh-pty-host using real AttachmentFence.
        let host_task = tokio::spawn(async move {
            let mut fence = AttachmentFence::new();
            // 1. Expect Hello + Attach + IPC_V2_ATTACH_START (NOT legacy AttachStart!).
            let f1 = IpcFrame::read_from(&mut host_io).await.unwrap().unwrap();
            assert!(matches!(f1, IpcFrame::Wire(WireFrame::Hello(_))));
            let f2 = IpcFrame::read_from(&mut host_io).await.unwrap().unwrap();
            assert!(matches!(f2, IpcFrame::Wire(WireFrame::Attach(_))));
            let (ty, body) = read_raw_frame(&mut host_io).await.unwrap().unwrap();
            assert_eq!(
                ty, IPC_V2_ATTACH_START,
                "fresh v2 Open MUST use IPC_V2_ATTACH_START, never legacy synthetic candidate"
            );
            let req: AttachStartV2 = serde_json::from_slice(&body).unwrap();
            assert_eq!(req.role, AttachRole::Controller);
            assert_eq!(req.epoch, 1);

            let act = fence
                .stage_candidate(
                    req.candidate_id,
                    AttachmentEpoch::new(req.epoch),
                    StreamRole::Active,
                )
                .expect("fresh v2 Open stages cleanly");
            assert!(matches!(act, CandidateAction::FreshStaged { .. }));
            let promoted = fence.promote_candidate(req.candidate_id).unwrap();
            assert_eq!(promoted.value(), 1);

            let attached = AttachedV2Host {
                server_proof,
                replay: ReplayKind::Bytes,
                replay_base_seq: 0,
                s2c_head: 0,
                gap_bytes: 0,
                c2s_acked: 0,
                epoch: promoted.value(),
                role: AttachRole::Controller,
            };
            write_raw_frame(
                &mut host_io,
                IPC_V2_ATTACHED,
                &serde_json::to_vec(&attached).unwrap(),
            )
            .await
            .unwrap();
            (fence, req.candidate_id)
        });

        let (bound_epoch, bound_candidate) = attach_fresh_v2_on_host(
            &mut daemon_io,
            true,
            sid,
            server_nonce,
            client_nonce,
            100,
            30,
            1000,
            600,
            true,
            server_proof,
        )
        .await
        .expect("fresh v2 attach succeeds");

        let (mut fence, host_cand) = host_task.await.unwrap();
        assert_eq!(bound_epoch, 1);
        let client_cand = bound_candidate.expect("OpenedV2 must carry bound candidate_id");
        assert_eq!(client_cand, host_cand);

        // Now simulate the client's FIRST make-before-break suspect reconnect while
        // the initial Open controller is still active on the host!
        let mbb_act = fence
            .stage_candidate(
                client_cand,
                AttachmentEpoch::new(bound_epoch + 1),
                StreamRole::Active,
            )
            .expect("first make-before-break reconnect with Returned OpenedV2 candidate_id MUST NOT fail Busy");
        assert!(
            matches!(mbb_act, CandidateAction::SameOwnerStaged { .. }),
            "expected SameOwnerStaged without self-supersession, got {mbb_act:?}"
        );
        let new_epoch = fence.promote_candidate(client_cand).unwrap();
        assert_eq!(new_epoch.value(), 2);
    }
}
