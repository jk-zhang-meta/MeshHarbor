// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-43 P2a — the worker side of the GUI-worker delegation channel.
//!
//! The counterpart to [`crate::delegate`]. A worker the macOS supervisor
//! spawned is told so with `run --supervised` and reads its attach secret as
//! one line on **stdin**, then dials the daemon's LocalAPI socket and holds the
//! channel open for the daemon to push sessions down in P2b.
//!
//! ## Why stdin, and not the environment
//!
//! Because the environment does not arrive. The spawn chain runs through
//! `sudo`, and this host's `/etc/sudoers` carries the stock `Defaults
//! env_reset`, so everything the parent sets is discarded — measured on a real
//! Mac, and the reason P1's `MESHHARBOR_MACOS_SUPERVISED` marker turned out never
//! to have reached a single worker. Nothing noticed because nothing read it
//! yet.
//!
//! Of the three channels that DO survive the chain (measured: stdin, `sudo -E`,
//! and a `VAR=value` argument), stdin is the only one that is neither
//! world-readable nor dependent on sudoers policy:
//!
//! | channel | who can read it |
//! |---|---|
//! | `VAR=value` argument | **any** user on the box, via `ps` |
//! | `sudo -E` environment | root and the owning uid — but silently empty again if a policy ever sets `!setenv` |
//! | **stdin** | only the parent that holds the pipe |
//!
//! The `--supervised` flag is deliberately in argv, where it is harmless and
//! actually useful to an operator reading `ps`; only the secret is on the
//! pipe.
//!
//! ## Why a DEDICATED socket, and not the LocalAPI one
//!
//! Because an unprivileged worker cannot open the control socket, and must not
//! be able to: `/var/run/meshharbor/meshharbor.sock` is `0600 root` inside a `0700
//! root` directory, and it carries `config set`, `route add` and the rest. The
//! first shape of this code dialled it and failed in the field with
//! `Permission denied (os error 13)`.
//!
//! The fix is better than the thing it replaces. The delegation channel now has
//! its own `0600`-owned-by-the-worker socket in a `0711` directory, which means
//! LocalAPI keeps its request/response invariant **completely untouched** —
//! there is no longer any streaming exception on the control protocol at all.
//! The exception was the invasive part of the design; the field removed it.
//!
//! The worker still DIALS rather than listens: the daemon knows the console uid
//! and can create the endpoint before spawning, so there is no ordering
//! problem, and a channel that exists exactly when a worker is alive to serve
//! it is the honest shape.
//!
//! ## Failure is quiet and non-fatal, deliberately
//!
//! A two-row Mac's worker is still fully enrolled and still serves its own rc
//! sessions, so a failed attach costs it nothing, and must not take it down:
//! the supervisor would respawn it, fail again, and after `MAX_FAST_EXITS` give
//! up on a machine whose remote-desktop half was working perfectly well. It
//! retries on a ladder and says so, once per transition.
//!
//! FR-43 P3 — an UNENROLLED worker (a single-enrollment Mac, where the daemon's
//! row is the device's only one; `delegate::is_unenrolled_worker`) serves
//! nothing but this channel, so for it the ladder is the whole job: the common
//! cause of a lost channel is the daemon restarting, and it comes back in
//! seconds. Exiting instead would trade that for the supervisor's backoff.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};

use crate::delegate::DelegateFrame;
use crate::delegate::WorkerInbound;
use crate::delegate::WorkerLane;
use crate::delegate::WorkerOrder;
use crate::delegate::write_frame;
use meshharbor_remote_control::signaling::ClientMsg;

/// How often the worker proves the channel is alive.
///
/// A channel with no traffic is indistinguishable from a wedged one, and the
/// daemon needs to know which *before* a controller is waiting on it. 20 s is
/// well inside any reasonable session-setup budget and costs two small frames a
/// minute.
const PING_EVERY: Duration = Duration::from_secs(20);

/// Reconnect ladder bounds. The floor is short because a daemon restart is the
/// common cause and it comes back in seconds; the ceiling is low because the
/// worker is idle anyway and a minute of blindness after a transient failure is
/// a minute of a feature not working.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Active-only fallback cadence while at least one delegated session is live,
/// so mid-session metadata transitions (`recording`, `asking`) still propagate
/// even when triggered outside `signaling.rs`. When idle (zero live sessions),
/// the worker relies solely on [`notify_sessions_changed`] (zero wakeups).
const SESSIONS_POLL: Duration = Duration::from_secs(1);

fn sessions_rev_tx() -> &'static tokio::sync::watch::Sender<u64> {
    static TX: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> = std::sync::OnceLock::new();
    TX.get_or_init(|| tokio::sync::watch::channel(0u64).0)
}

/// Notify any attached delegation worker that the live RC session list may have
/// changed so it pushes a `WorkerSessions` frame immediately without idle polling.
pub fn notify_sessions_changed() {
    sessions_rev_tx().send_modify(|rev| *rev = rev.wrapping_add(1));
}

fn subscribe_sessions_rev() -> tokio::sync::watch::Receiver<u64> {
    sessions_rev_tx().subscribe()
}

async fn sessions_rev_changed(rx: &mut tokio::sync::watch::Receiver<u64>) {
    if rx.changed().await.is_ok() {
        return;
    }
    std::future::pending::<()>().await
}

/// What this worker tells the daemon it can do: the capture grants it holds
/// (FR-43 P2c) and, FR-85 P1e-mac, its `record` caps — the DEVICE's row
/// advertises them, because a delegated session records here, with this
/// process's recorder and under the person's own gates.
fn own_caps() -> meshharbor_remote_control::models::AgentCaps {
    let caps = crate::encode::caps::detect();
    #[cfg(feature = "recording")]
    let caps = meshharbor_remote_control::models::AgentCaps {
        record: crate::recording::remote::advertised(),
        ..caps
    };
    caps
}

/// FR-85 P1e-mac — the person's remote-recording gates, watched so a change
/// re-sends [`own_caps`]. Without the recorder there is nothing to watch.
#[cfg(feature = "recording")]
type GateWatch = tokio::sync::watch::Receiver<crate::recording::remote::Gates>;
#[cfg(not(feature = "recording"))]
struct GateWatch;

fn watch_gates() -> GateWatch {
    #[cfg(feature = "recording")]
    {
        crate::recording::remote::subscribe_gates()
    }
    #[cfg(not(feature = "recording"))]
    {
        GateWatch
    }
}

/// Resolves when the gates change; never, without the recorder (or if their
/// sender is ever gone, which a `static` cannot be — pending beats spinning).
async fn gates_changed(w: &mut GateWatch) {
    #[cfg(feature = "recording")]
    {
        if w.changed().await.is_ok() {
            return;
        }
    }
    #[cfg(not(feature = "recording"))]
    let _ = w;
    std::future::pending::<()>().await
}

/// Consecutive immediate refusals (connected to the delegation socket, sent our
/// secret, and the daemon closed the stream before greeting) after which a
/// `--supervised` worker concludes its secret was superseded by a newer daemon
/// restart and triggers graceful self-shutdown so the supervisor can respawn a
/// fresh worker without hitting the single-instance lock.
const MAX_CONSECUTIVE_REFUSALS: u32 = 4;

/// Run the worker's side of the channel for the process lifetime.
///
/// Returns immediately unless this process was started as `run --supervised`,
/// which is every case except a worker the supervisor itself spawned:
/// launchd-owned workers, a hand-run `meshharbord run`, and the daemon.
pub async fn run(
    supervised: bool,
    // FR-43 P2b-2 — the signalling loop's two ends: delegated messages go IN,
    // a delegated session's replies come OUT. `None` when this process is not
    // a worker, in which case `supervised` is false too and we return at once.
    // FR-130 P2b — and the third: the daemon's orders about the sessions it
    // will claim, on their own lane.
    channels: Option<(
        tokio::sync::mpsc::Sender<WorkerInbound>,
        tokio::sync::mpsc::Receiver<ClientMsg>,
        tokio::sync::mpsc::Sender<WorkerOrder>,
    )>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    // FR-43 P3 — this process's live-session registry: listed to the daemon,
    // which answers the person's desktop app, and the target of the daemon's
    // `Disconnect`.
    sessions: crate::rc_sessions::RcSessionRegistry,
) {
    if !supervised {
        tracing::debug!("delegation: not a supervised worker; not attaching");
        return;
    }
    let Some((to_signaling, mut from_signaling, orders_tx)) = channels else {
        tracing::warn!("delegation: --supervised but no signalling channels; not attaching");
        return;
    };
    let Some(secret) = read_secret_from_stdin().await else {
        // LOUD, not silent: `--supervised` with no secret means the supervisor
        // and the worker disagree about how the secret travels, which is
        // exactly the failure that made P1's env marker a no-op for three
        // releases without anyone noticing.
        tracing::warn!(
            "delegation: started with --supervised but no secret arrived on stdin; not attaching"
        );
        return;
    };

    let mut backoff = BACKOFF_MIN;
    let mut last_error: Option<String> = None;
    let mut consecutive_refusals: u32 = 0;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let mut lane = OrdersLane::new(&orders_tx);
        let attach = attach_once(
            &secret,
            &to_signaling,
            &mut from_signaling,
            &mut lane,
            &mut shutdown,
            &sessions,
        )
        .await;
        // FR-130 P2b — a greeted attach's end, with its cause.
        lane.ended(match &attach {
            Ok(()) => "closed".to_string(),
            Err(e) => e.to_string(),
        });
        // `attach_once` may have consumed the `shutdown` watch notification
        // before returning; check the current value here so we never log a
        // spurious disconnect or enter a reconnect sleep after shutdown.
        if *shutdown.borrow() {
            return;
        }
        match attach {
            Ok(()) => {
                tracing::info!("delegation: channel closed by the daemon");
                backoff = BACKOFF_MIN;
                last_error = None;
                consecutive_refusals = 0;
            }
            Err(e) => {
                let refused = e.kind() == std::io::ErrorKind::PermissionDenied;
                if refused {
                    consecutive_refusals = consecutive_refusals.saturating_add(1);
                } else {
                    consecutive_refusals = 0;
                }
                let msg = e.to_string();
                // Log the transition, not every retry: this loop runs for the
                // worker's whole life and a daemon that is simply absent would
                // otherwise fill the log with one line per second.
                if last_error.as_deref() != Some(msg.as_str()) {
                    tracing::warn!(
                        error = %msg,
                        retry_in_secs = backoff.as_secs(),
                        consecutive_refusals,
                        "delegation: attach failed"
                    );
                    last_error = Some(msg);
                }
                if consecutive_refusals >= MAX_CONSECUTIVE_REFUSALS {
                    tracing::warn!(
                        consecutive_refusals,
                        "delegation: attach refused repeatedly — secret superseded by a restarted daemon; stopping orphaned supervised worker"
                    );
                    let _ = shutdown_tx.send(true);
                    return;
                }
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

/// FR-130 P2b (B4, B9) — the orders lane as one attach holds it: the daemon's
/// orders go on it, and a greeted attach's end is said on it once, however
/// the attach ends, with its cause ([`WorkerOrder::Paused`]). The delegated
/// sessions close there, since the daemon ended each as `error`, and the line
/// that says so names the cause. Never waits.
struct OrdersLane<'a> {
    tx: &'a tokio::sync::mpsc::Sender<WorkerOrder>,
    /// Greeted, and its end not said yet.
    up: bool,
}

impl<'a> OrdersLane<'a> {
    fn new(tx: &'a tokio::sync::mpsc::Sender<WorkerOrder>) -> Self {
        Self { tx, up: false }
    }

    /// The daemon greeted the attach: the channel is up again.
    fn attached(&mut self) {
        self.up = true;
        let _ = self.tx.try_send(WorkerOrder::Attached);
    }

    /// Hand one order from the daemon to the signalling loop.
    fn order(&self, order: WorkerOrder) -> bool {
        self.tx.try_send(order).is_ok()
    }

    /// The attach ended: said once, and only for a greeted one.
    fn ended(&mut self, cause: String) {
        if std::mem::take(&mut self.up) {
            let _ = self.tx.try_send(WorkerOrder::Paused { cause });
        }
    }
}

impl Drop for OrdersLane<'_> {
    fn drop(&mut self) {
        self.ended("the attach loop stopped".to_string());
    }
}

/// One attach attempt: connect, authorise, then pump until the channel ends.
async fn attach_once(
    secret: &str,
    to_signaling: &tokio::sync::mpsc::Sender<WorkerInbound>,
    from_signaling: &mut tokio::sync::mpsc::Receiver<ClientMsg>,
    lane: &mut OrdersLane<'_>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    sessions: &crate::rc_sessions::RcSessionRegistry,
) -> std::io::Result<()> {
    if *shutdown.borrow() {
        return Ok(());
    }
    // Dial the daemon's DEDICATED delegation socket, not the LocalAPI control
    // socket. The control socket is `0600 root` in a `0700 root` directory —
    // an unprivileged worker cannot open it, and it should not be able to: it
    // carries `config set`, `route add` and the rest. Field-measured on the
    // MacBook, where the first shape of this code failed with
    // `Permission denied (os error 13)`.
    let uid = unsafe { libc::getuid() };
    let path = crate::delegate::socket_path(uid);
    let mut stream = tokio::net::UnixStream::connect(&path).await?;
    {
        use tokio::io::AsyncWriteExt;
        stream.write_all(secret.as_bytes()).await?;
        stream
            .write_all(
                b"
",
            )
            .await?;
        stream.flush().await?;
    }
    let (rd, mut wr) = tokio::io::split(stream);
    let mut lines = BufReader::new(rd).lines();

    // The daemon greets an accepted attach and silently closes a refused one,
    // so "the stream ended before a greeting" IS the refusal. There is
    // deliberately no reason on the wire — see `delegate::serve`.
    let greeting = match lines.next_line().await? {
        Some(line) => line,
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "daemon refused the attach (no greeting)",
            ));
        }
    };
    match serde_json::from_str::<DelegateFrame>(&greeting) {
        Ok(DelegateFrame::Attached { daemon_version }) => {
            if daemon_version != env!("CARGO_PKG_VERSION") {
                // Not fatal: the two halves are replaced independently, so a
                // brief mismatch across an update is normal. Worth saying once,
                // because a PERSISTENT mismatch means one half is not being
                // restarted and that is a real deployment fault.
                tracing::warn!(
                    daemon_version = %daemon_version,
                    worker_version = env!("CARGO_PKG_VERSION"),
                    "delegation: attached to a daemon of a different version"
                );
            } else {
                tracing::info!(version = %daemon_version, "delegation: attached to the daemon");
            }
        }
        Ok(other) => {
            return Err(std::io::Error::other(format!(
                "expected an `attached` greeting, got {other:?}"
            )));
        }
        Err(e) => {
            return Err(std::io::Error::other(format!("unparseable greeting: {e}")));
        }
    }
    // FR-130 P2b (B9) — the channel is up: the delegated sessions' links point
    // at it again, and its end, whatever ends it, is said on the lane with
    // its cause ([`OrdersLane::ended`]).
    lane.attached();

    // FR-43 P2c — tell the daemon what THIS process can do, as the first thing
    // after the handshake. The daemon is in session 0 and honestly reports
    // `no-gui-session`; these are the grants that make the DEVICE a capture
    // target, and without them its row tells the operator it is not one.
    //
    // Sent once per attach rather than on a timer: a permission change on macOS
    // requires re-launching the process anyway (TCC grants are read at start),
    // so a re-attach is exactly when it can differ. FR-85 P1e-mac — except the
    // `record` caps, which follow the person's live remote-recording gate: a
    // change re-sends them (the arm below). Subscribed BEFORE the first
    // announcement, so a change in between is never missed.
    let mut gates = watch_gates();
    {
        let caps = own_caps();
        tracing::info!(
            permissions = ?caps.permissions,
            record = ?caps.record,
            "delegation: announcing our capabilities to the daemon"
        );
        write_frame(
            &mut wr,
            &DelegateFrame::WorkerCaps {
                caps: Box::new(caps),
                features: crate::delegate::worker_features(),
            },
        )
        .await?;
    }

    // FR-43 P3 — what the daemon last heard about our sessions. Subscribed
    // BEFORE the initial snapshot so changes during attach are never lost,
    // and pushed immediately so a restarted daemon sees the current list
    // without an idle 1 s polling loop.
    let mut sessions_rev = subscribe_sessions_rev();
    let mut sessions_told: Option<Vec<tunnel_core::localapi::RcSessionInfo>> = None;
    if let Some(frame) = sessions_update(sessions.list(), &mut sessions_told) {
        write_frame(&mut wr, &frame).await?;
    }

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let has_active_sessions = sessions_told.as_ref().is_some_and(|s| !s.is_empty());
        tokio::select! {
            () = sessions_rev_changed(&mut sessions_rev) => {
                if let Some(frame) = sessions_update(sessions.list(), &mut sessions_told) {
                    write_frame(&mut wr, &frame).await?;
                }
            }
            () = async {
                if has_active_sessions {
                    tokio::time::sleep(SESSIONS_POLL).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if let Some(frame) = sessions_update(sessions.list(), &mut sessions_told) {
                    write_frame(&mut wr, &frame).await?;
                }
            }
            line = lines.next_line() => {
                match line? {
                    None => return Ok(()),
                    Some(line) if line.trim().is_empty() => {}
                    // FR-130 P2b (B4) — each frame takes its lane: params and
                    // rc messages the inbound lane, the daemon's orders their
                    // own, the rest this loop ([`crate::delegate::worker_lane`]).
                    Some(line) => match serde_json::from_str::<DelegateFrame>(&line).map(crate::delegate::worker_lane) {
                        Ok(WorkerLane::Here(DelegateFrame::Ping)) => write_frame(&mut wr, &DelegateFrame::Pong).await?,
                        Ok(WorkerLane::Here(DelegateFrame::Pong)) => {}
                        Ok(WorkerLane::Here(DelegateFrame::Attached { .. })) => {
                            tracing::debug!("delegation: a second `attached` frame; ignoring");
                        }
                        // Params must reach the signalling loop BEFORE the
                        // offer that consumes them; one ordered channel both
                        // ways is what guarantees it.
                        Ok(WorkerLane::Inbound(WorkerInbound::Params(p))) => {
                            let sid = p.session_id.clone();
                            if to_signaling.try_send(WorkerInbound::Params(p)).is_err() {
                                tracing::warn!(
                                    session_id = %sid,
                                    "delegation: signalling queue full or closed; dropped session params"
                                );
                            }
                        }
                        Ok(WorkerLane::Order(order)) => {
                            let kind = order.kind();
                            let sessions: Vec<String> = order
                                .session_ids()
                                .into_iter()
                                .map(str::to_string)
                                .collect();
                            if !lane.order(order) {
                                tracing::warn!(
                                    order = kind,
                                    ?sessions,
                                    "delegation: orders queue full or closed; dropped an order (FR-130 P2b)"
                                );
                            }
                        }
                        Ok(WorkerLane::Inbound(WorkerInbound::Msg(msg))) => {
                            let kind = crate::delegate::server_msg_kind(&msg);
                            // A full queue means the signalling loop is wedged,
                            // not merely busy. Dropping and SAYING SO beats
                            // blocking this loop, which would also stop the
                            // liveness ping and make the daemon think the
                            // channel died when it is the loop that is stuck.
                            if to_signaling.try_send(WorkerInbound::Msg(msg)).is_err() {
                                tracing::warn!(
                                    kind,
                                    "delegation: signalling queue full or closed; dropped a message"
                                );
                            } else {
                                tracing::debug!(kind, "delegation: serving an rc message");
                            }
                        }
                        // #1882 — the overlay's blocks, from the daemon that
                        // runs it. This process runs none, and its OWN
                        // sessions resolve the device's `rc_overlay` against
                        // this registry: empty, the `utunN` address read as
                        // foreign and stayed a host candidate.
                        Ok(WorkerLane::Here(DelegateFrame::OverlayFootprint { v4_nets })) => {
                            tunnel_core::overlay_footprint::note_v4_blocks(&v4_nets);
                            tracing::info!(
                                blocks = v4_nets.len(),
                                "delegation: the daemon's overlay footprint received"
                            );
                        }
                        // FR-92 — a `mh keep-busy status|off` reached the
                        // DAEMON's LocalAPI (a root caller never sees our
                        // per-user socket), and keep busy runs HERE. Answered
                        // inline: a status is immediate and an `off` waits at
                        // most `LOCAL_OFF_WAIT`, well inside the ping cadence.
                        Ok(WorkerLane::Here(DelegateFrame::KeepBusyAsk { id, off })) => {
                            let info = crate::keep_busy::answer_local(off).await;
                            tracing::info!(
                                id,
                                off,
                                on = info.on,
                                phase = %info.phase,
                                "delegation: answered the daemon's keep-busy question"
                            );
                            write_frame(
                                &mut wr,
                                &DelegateFrame::KeepBusyTold {
                                    id,
                                    info: Box::new(info),
                                },
                            )
                            .await?;
                        }
                        // FR-43 P3 — the person pressed Disconnect in a desktop
                        // app that reached the daemon. Our registry ends it the
                        // way our own banner would; the next list drops it.
                        Ok(WorkerLane::Here(DelegateFrame::Disconnect { session_id })) => {
                            let ended = meshharbor_id::ObjectId::parse_str(&session_id)
                                .is_ok_and(|oid| sessions.disconnect(&oid));
                            tracing::info!(
                                %session_id,
                                ended,
                                "delegation: the daemon relayed the person's Disconnect"
                            );
                            notify_sessions_changed();
                        }
                        Ok(WorkerLane::Here(
                            DelegateFrame::FromWorker { .. }
                            | DelegateFrame::WorkerCaps { .. }
                            | DelegateFrame::KeepBusyTold { .. }
                            | DelegateFrame::WorkerSessions { .. }
                            | DelegateFrame::ToWorker { .. }
                            | DelegateFrame::SessionParams(_)
                            | DelegateFrame::Detached { .. }
                            | DelegateFrame::Resumed { .. }
                            | DelegateFrame::Close { .. }
                            | DelegateFrame::Ended { .. },
                        )) => {
                            // Worker → daemon only. A daemon sending one is
                            // confused about which end it is.
                            tracing::warn!("delegation: daemon sent a worker-only frame; ignoring");
                        }
                        // Skip, never close: a NEWER daemon may push a frame
                        // this worker has never heard of, and an additive
                        // protocol is only additive if old readers skip it.
                        Err(e) => tracing::debug!(error = %e, "delegation: skipping a frame"),
                    },
                }
            }
            // Replies from a delegated session: the answer, its peer's ICE,
            // its stats, its terminate. Written from THIS loop so they are
            // ordered with respect to each other and to the liveness frames.
            reply = from_signaling.recv() => {
                match reply {
                    Some(msg) => {
                        write_frame(&mut wr, &DelegateFrame::FromWorker { msg: Box::new(msg) })
                            .await?;
                    }
                    // The signalling loop is gone; so is any session it held.
                    None => return Ok(()),
                }
            }
            _ = tokio::time::sleep(PING_EVERY) => {
                write_frame(&mut wr, &DelegateFrame::Ping).await?;
            }
            // FR-85 P1e-mac — the person switched remote recording on or off:
            // the device's row must say so within a heartbeat, and an OFF
            // must stop the hub granting RECORD.
            () = gates_changed(&mut gates) => {
                let caps = own_caps();
                tracing::info!(
                    record = ?caps.record,
                    "delegation: the remote-recording gates changed; re-announcing our capabilities"
                );
                write_frame(
                    &mut wr,
                    &DelegateFrame::WorkerCaps {
                        caps: Box::new(caps),
                        features: crate::delegate::worker_features(),
                    },
                )
                .await?;
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

/// Read the attach secret: one line on stdin, bounded.
///
/// Bounded because a worker that hangs waiting for a line that will never come
/// is worse than one that gives up — the supervisor would see a process that
/// starts and does nothing, and the operator would see a remote-desktop half
/// that is running and useless. Five seconds is far longer than a parent that
/// already has the secret in hand needs.
async fn read_secret_from_stdin() -> Option<String> {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::io::BufReader::new(tokio::io::stdin())
            .read_line(&mut line)
            .await
    })
    .await;
    match read {
        Ok(Ok(n)) if n > 0 => {
            let secret = line.trim().to_string();
            (!secret.is_empty()).then_some(secret)
        }
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "delegation: could not read the secret from stdin");
            None
        }
        Err(_) => {
            tracing::warn!("delegation: timed out waiting for the secret on stdin");
            None
        }
    }
}

/// FR-43 P3 — the `WorkerSessions` frame to send, when the list differs from
/// what the daemon last heard (`told`), which it then becomes. `None` when
/// nothing changed.
fn sessions_update(
    now: Vec<tunnel_core::localapi::RcSessionInfo>,
    told: &mut Option<Vec<tunnel_core::localapi::RcSessionInfo>>,
) -> Option<DelegateFrame> {
    if told.as_ref() == Some(&now) {
        return None;
    }
    *told = Some(now.clone());
    Some(DelegateFrame::WorkerSessions { sessions: now })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_core::localapi::RcSessionInfo;

    fn session(id: &str) -> RcSessionInfo {
        RcSessionInfo {
            session_id: id.into(),
            controller_name: "someone".into(),
            ..Default::default()
        }
    }

    /// A fresh attach always tells the daemon the list, even an empty one: a
    /// daemon that restarted holds nothing, and silence would leave it so.
    #[test]
    fn a_fresh_attach_tells_the_daemon_even_an_empty_list() {
        let mut told = None;
        assert!(matches!(
            sessions_update(vec![], &mut told),
            Some(DelegateFrame::WorkerSessions { sessions }) if sessions.is_empty()
        ));
        assert!(sessions_update(vec![], &mut told).is_none());
    }

    /// A session starting and ending each reach the daemon once; an unchanged
    /// list sends nothing, so the poll costs no traffic.
    #[test]
    fn each_change_is_told_once() {
        let mut told = Some(vec![]);
        let one = vec![session("000000000000000000000001")];
        assert!(sessions_update(one.clone(), &mut told).is_some());
        assert!(sessions_update(one, &mut told).is_none());
        assert!(matches!(
            sessions_update(vec![], &mut told),
            Some(DelegateFrame::WorkerSessions { sessions }) if sessions.is_empty()
        ));
    }

    /// FR-130 P2b — a greeted attach says `Attached`, then `Paused` once with
    /// its cause; an un-greeted attach says neither.
    #[test]
    fn a_greeted_attach_says_its_end_once_with_its_cause() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        {
            let mut un_greeted = OrdersLane::new(&tx);
            un_greeted.ended("refused".into());
        }
        assert!(rx.try_recv().is_err(), "never greeted, never paused");

        {
            let mut greeted = OrdersLane::new(&tx);
            greeted.attached();
            greeted.ended("eof".into());
            greeted.ended("again".into());
        }
        assert_eq!(rx.try_recv().unwrap(), WorkerOrder::Attached);
        assert_eq!(
            rx.try_recv().unwrap(),
            WorkerOrder::Paused {
                cause: "eof".into()
            }
        );
        assert!(rx.try_recv().is_err(), "said once");

        {
            let mut dropped = OrdersLane::new(&tx);
            dropped.attached();
        }
        assert_eq!(rx.try_recv().unwrap(), WorkerOrder::Attached);
        assert!(matches!(rx.try_recv().unwrap(), WorkerOrder::Paused { .. }));
    }
}
