// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! WebSocket signaling loop against `/ws?role=agent&token=...`.
//!
//! Handles the full rc:* handshake and owns a map of per-session
//! [`AgentPeer`] values that back each live WebRTC PeerConnection.
//!
//! Reconnect strategy: exponential backoff capped at 60 s, restarted at 1 s by
//! a connection that lived (#2221). An HTTP 401 on upgrade is `AuthRejected`:
//! one token recovery (FR-103), then the auth ladder (30 s, 60 s, 5 min, then
//! hourly) with the re-enrollment sentinel. For regular enrollments it never
//! exits (only a typed `rc:goodbye` is fatal); for a temporary invitation whose
//! local deadline has already passed, 3 consecutive 401s cleanly reap the
//! expired local enrollment just like a planned `rc:goodbye`.

use anyhow::{Context, Result};
use futures::{SinkExt, StreamExt};
use meshharbor_remote_control::{
    models::{AgentCaps, DisplayInfo, EndReason, OsKind, RpcCap},
    signaling::{AgentCloseReason, ClientMsg, CloseReason, LIMIT_NO_COMMON_CODEC, ServerMsg},
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

use crate::config::AgentConfig;
use crate::indicator::ViewerIndicator;
use crate::notify;
use crate::peer::AgentPeer;
use crate::session_table::{ConnExit, SessionTable};
use crate::tunnel::quic_setup::{Begin, QuicSetupError, Settled};
use crate::watchdog;
use tunnel_core::localapi::OverlayView;
use tunnel_core::transport::relay;

/// Capacity of the outbound channel peers use to push `ClientMsg` back into
/// the signaling loop (ICE trickles, terminate signals). 64 is generous for
/// one session's ICE gather phase.
const PEER_OUTBOUND_CAP: usize = 64;

/// Per-flow `connect()` budget for `rc:tunnel.tcp.forward` requests.
/// Matches the dialer's default — see `tunnel::dialer::DEFAULT_TIMEOUT`.
const TUNNEL_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// rc.58: hard upper bound on a single `connect_async` attempt. Without
/// a wrapper, a hung TLS handshake (e.g. server-side renegotiation
/// race against a rustls client that refuses re-negotiation) sits
/// inside `connect_async` indefinitely and the outer backoff ladder
/// never fires. 30 s is much longer than a healthy WSS handshake
/// (<1 s typical) and short enough that the operator notices in field
/// logs. Timeouts are routed through `ConnectError::Transient` so the
/// backoff loop handles them like any other connection failure.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Receive-liveness deadline for the ESTABLISHED control WS. The server
/// auto-pongs our 25 s keepalive Pings, so a healthy link never goes this
/// long (3 keepalive periods + margin) without SOME inbound frame. Send
/// success alone proves nothing: a TLS-inspecting corp middlebox terminates
/// TCP locally and keeps ACKing our Pings after its upstream leg has died —
/// field case WINHOST-A 2026-08-02, where the agent sat "connected" for 45+
/// minutes after a server pod roll while registered on no pod (heartbeats,
/// log uploads and overlay all fine; rc/tunnel dead). Reconnect must key on
/// frames RECEIVED, not frames sent.
pub(crate) const WS_RX_DEADLINE: Duration = Duration::from_secs(80);

/// Hard bound on a single WS frame WRITE on the established connection.
/// Every select arm awaits its sends inline, so one wedged `ws.send`
/// freezes the whole loop: no arm runs, no `watchdog::tick`, and at 90 s
/// the process watchdog kills the worker. Field case WINHOST-A 2026-08-15
/// 13:42:47Z — a corp-VPN connect captured the default route mid-flight,
/// the kernel kept retransmitting the WS TCP stream into the void, the
/// loop froze on a send and `stalled=signaling=92s` turned a routing
/// blip into a process death: full overlay teardown, warm relay
/// allocations lost, >2 min blackout. A send that can't complete in 15 s
/// IS a dead connection — surface it as `ConnectError::Transient` and
/// let the reconnect ladder cycle the WS (the persistent overlay runtime
/// rides through WS reconnects untouched; the `SignalingPumpGuard`
/// disarms the stall budget during backoff). 15 s tolerates a slow-but-
/// alive link (3 missed RTOs) and leaves 75 s of watchdog headroom.
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard bound on one session's `get_stats()` read in the heartbeat arm.
/// webrtc-rs stats await internal ICE locks; on a peer whose network was
/// just captured (corp-VPN connect mid-RC-session) those locks are held by
/// tasks retransmitting into the void, and the await blocks for MINUTES —
/// field WINHOST-A 2026-08-15, FOUR `stalled=signaling=9xs` process deaths
/// in one day (09:48, 13:42, 18:22, 19:13), the last two AFTER the WS
/// writes were bounded: the freeze was never only the socket. Telemetry is
/// decorative — a wedged peer forfeits its stats round, the loop moves on.
const SESSION_STATS_BUDGET: Duration = Duration::from_secs(3);

/// Hard bound on one peer's `pc.close()` during connection teardown — the
/// same webrtc-internals hang class as [`SESSION_STATS_BUDGET`], on the
/// paths that run BEFORE the reconnect can start (`SessionTable` &c.).
/// Bounding it is safe: the P6 session-scoped teardown (arbiter dereg,
/// display-match release) runs in `AgentPeer`'s Drop on every path, so an
/// expired close forfeits only the polite goodbye to a peer that is
/// unreachable anyway.
const PEER_CLOSE_BUDGET: Duration = Duration::from_secs(5);

/// FR-27 P10 — how long the host's Disconnect keeps the peer up AFTER the
/// server has been told, so the viewer hears the reason over signalling
/// before it sees the peer die.
///
/// The order is the whole fix. Before P10 the peer was closed first (up to
/// [`PEER_CLOSE_BUDGET`]) and the server told after, and the browser's
/// control data-channel `onclose` won every time: it read the drop as an
/// ordinary one, scheduled a reconnect, and hung the old session up itself
/// — so the audit said `controller_hangup` and the viewer was back within
/// 3 s of the person at the device sending it away. Now the Terminate goes
/// out first; the hub forwards it to the controller BEFORE it echoes it to
/// us; the viewer closes as "ended by the person at the device" and tears
/// its own peer down. The grace only covers a slow signalling path. On a
/// dead control WS there is nothing to wait for and the close is immediate.
///
/// `MESHHARBORD_HOST_DISCONNECT_GRACE_MS` overrides it, `0` restoring the
/// pre-P10 timing (the kill switch), capped at [`PEER_CLOSE_BUDGET`].
const HOST_DISCONNECT_GRACE_DEFAULT: Duration = Duration::from_millis(1000);

/// The grace from the environment, or the default. Read per Disconnect: it
/// is a field knob, and a daemon that has to restart to honour it is one
/// nobody will set.
fn host_disconnect_grace() -> Duration {
    host_disconnect_grace_from(
        std::env::var("MESHHARBORD_HOST_DISCONNECT_GRACE_MS")
            .ok()
            .as_deref(),
    )
}

fn host_disconnect_grace_from(raw: Option<&str>) -> Duration {
    match raw.map(str::trim).and_then(|s| s.parse::<u64>().ok()) {
        Some(ms) => Duration::from_millis(ms).min(PEER_CLOSE_BUDGET),
        None => HOST_DISCONNECT_GRACE_DEFAULT,
    }
}

/// The one message the host's Disconnect puts on the wire. A function so a
/// test can hold the daemon to the spelling the viewer and the audit key on.
fn host_disconnect_terminate(session_id: meshharbor_id::ObjectId) -> ClientMsg {
    ClientMsg::Terminate {
        session_id,
        reason: EndReason::HostDisconnect,
        limit: None,
    }
}

/// FR-101 P4b-2 — the one message the idle limit puts on the wire: the reason
/// every server already knows, and the limit a newer one names to the viewer
/// and the audit (an older server ignores `limit` and ends the session as
/// `IdleTimeout` all the same).
fn idle_terminate(session_id: meshharbor_id::ObjectId) -> ClientMsg {
    ClientMsg::Terminate {
        session_id,
        reason: EndReason::IdleTimeout,
        limit: Some("idle".to_string()),
    }
}

/// FR-101 P4b-2 — why the DEVICE is ending a session: the person at it
/// pressed Disconnect (FR-27 P10), or the session sat idle past its limit
/// (`session_idle`). Both end it the same way, saying so first and closing
/// after the grace, under their own reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceEnd {
    HostDisconnect,
    Idle,
}

impl DeviceEnd {
    fn terminate(self, session_id: meshharbor_id::ObjectId) -> ClientMsg {
        match self {
            Self::HostDisconnect => host_disconnect_terminate(session_id),
            Self::Idle => idle_terminate(session_id),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::HostDisconnect => "host_disconnect",
            Self::Idle => "idle_timeout",
        }
    }
}

/// The next session the device ends, from either channel. Both `recv`s are
/// cancel-safe, so losing the outer `select!` drops no hand-back.
async fn device_end(
    kill_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
    idle_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
) -> Option<(meshharbor_id::ObjectId, DeviceEnd)> {
    tokio::select! {
        Some(sid) = kill_rx.recv() => Some((sid, DeviceEnd::HostDisconnect)),
        Some(sid) = idle_rx.recv() => Some((sid, DeviceEnd::Idle)),
        else => None,
    }
}

/// Run a session's peer close (a remote-control or a tunnel peer) within
/// [`PEER_CLOSE_BUDGET`], and SAY so when the budget runs out (#1738). The
/// session-scoped teardown still runs in Drop, but a close dropped at its
/// budget never reaches `RTCPeerConnection::close`'s ICE step, and the
/// webrtc internals it did not reach (the ICE agent's connectivity checker, a
/// 200 ms tick) stay alive for the life of the process. Every close site goes
/// through here so that it never happens without a line.
pub(crate) async fn close_within_budget(
    close: impl std::future::Future<Output = ()>,
    session: meshharbor_id::ObjectId,
    why: &'static str,
) {
    if tokio::time::timeout(PEER_CLOSE_BUDGET, close)
        .await
        .is_err()
    {
        warn!(
            session = %session,
            why,
            budget_ms = PEER_CLOSE_BUDGET.as_millis() as u64,
            "peer close overran its budget — dropping it (webrtc internals it did not reach stay alive)"
        );
    }
}

/// FR-27 — how long to wait for `companion::ensure_running` before deciding
/// this host has no on-screen prompt surface.
///
/// Bounded because the probe shells out (`launchctl`, `loginctl`,
/// `systemd-run`, `tasklist`) and the attended prompt is already counting down
/// against a 30 s window the controller shares: spending a large slice of it
/// waiting on a wedged helper would turn a slow answer into no answer. A
/// timeout is treated as "no surface", which is the same thing the operator
/// experiences.
pub(crate) const COMPANION_START_BUDGET: Duration = Duration::from_secs(3);

/// What `rc:request` resolves for a session and `rc:sdp.offer` consumes:
/// P6's controller display name and the device policy's input mode, FR-27's
/// asking org (the "Being viewed by" banner is raised at peer-build time, not
/// request time), FR-85 P3b's record-channel context, #1882's overlay
/// decision, FR-101 P4b-2's idle limit in seconds (armed once the session
/// is live), and FR-99 P3b's lock ask (handed to `lock_on_end` as the session
/// goes live).
type SessionMeta = (
    String,
    Option<meshharbor_remote_control::models::InputMode>,
    Option<String>,
    Option<RecordMeta>,
    crate::rc_overlay::RcOverlay,
    Option<u32>,
    Option<meshharbor_remote_control::models::LockOnEnd>,
    Option<PendingFileChildParent>,
    Option<meshharbor_remote_control::signaling::InitialResolution>,
    bool,
    String,
);

/// A candidate from the server Request, never a claim from control/proof JSON.
/// Its local consent result travels with this exact candidate into peer setup.
#[derive(Clone)]
pub(crate) struct PendingFileChildParent {
    scope: Option<FileChildParentScope>,
    decision: Arc<std::sync::atomic::AtomicU8>,
}

#[derive(Clone)]
pub(crate) struct FileChildParentScope {
    pub(crate) session_id: meshharbor_id::ObjectId,
    pub(crate) agent_id: meshharbor_id::ObjectId,
    pub(crate) controller_user_id: meshharbor_id::ObjectId,
    pub(crate) permissions: meshharbor_remote_control::permissions::Permissions,
}

const FILE_PARENT_WAITING: u8 = 0;
const FILE_PARENT_GRANTED: u8 = 1;
const FILE_PARENT_DENIED: u8 = 2;
const FILE_PARENT_CLOSED: u8 = 3;
const FILE_PARENT_BOUND: u8 = 4;

impl PendingFileChildParent {
    fn from_server_request(msg: &ServerMsg, agent_id: &str, delegated_owner: bool) -> Option<Self> {
        let ServerMsg::Request {
            session_id,
            controller_user_id,
            permissions,
            shared_lease,
            external,
            consent_mode,
            ..
        } = msg
        else {
            return None;
        };
        let local_ordinary = !delegated_owner
            && shared_lease.is_none()
            && external.is_none()
            && !matches!(
                consent_mode,
                Some(
                    meshharbor_remote_control::models::ConsentMode::Email
                        | meshharbor_remote_control::models::ConsentMode::Push
                )
            );
        let scope = if local_ordinary {
            meshharbor_id::ObjectId::parse_str(agent_id)
                .ok()
                .filter(|id| id.to_hex() == agent_id)
                .map(|agent_id| FileChildParentScope {
                    session_id: *session_id,
                    agent_id,
                    controller_user_id: *controller_user_id,
                    permissions: *permissions,
                })
        } else {
            None
        };
        Some(Self {
            scope,
            decision: Arc::new(std::sync::atomic::AtomicU8::new(FILE_PARENT_WAITING)),
        })
    }

    fn restrict_permissions(
        &mut self,
        permissions: meshharbor_remote_control::permissions::Permissions,
    ) {
        if let Some(scope) = &mut self.scope {
            scope.permissions &= permissions;
        }
    }

    fn note_local_consent(&self, granted: bool) {
        // A late prompt cannot overwrite a closed/denied candidate.
        let _ = self.decision.compare_exchange(
            FILE_PARENT_WAITING,
            if granted {
                FILE_PARENT_GRANTED
            } else {
                FILE_PARENT_DENIED
            },
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }

    pub(crate) fn close(&self) {
        self.decision
            .store(FILE_PARENT_CLOSED, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn approved_scope(&self) -> Option<FileChildParentScope> {
        let scope = self.scope.as_ref()?;
        (self.decision.load(std::sync::atomic::Ordering::Acquire) == FILE_PARENT_GRANTED
            && scope
                .permissions
                .contains(meshharbor_remote_control::permissions::Permissions::FILES))
        .then(|| scope.clone())
    }

    /// The candidate can belong to only one peer. Failed peer preconditions
    /// are checked before this CAS, and closed/denied candidates never reset.
    pub(crate) fn claim_for_binding(&self) -> bool {
        self.decision
            .compare_exchange(
                FILE_PARENT_GRANTED,
                FILE_PARENT_BOUND,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
    }

    pub(crate) fn binding_is_live(&self) -> bool {
        self.decision.load(std::sync::atomic::Ordering::Acquire) == FILE_PARENT_BOUND
    }
}

/// FR-85 P3b — what a session's `record` channel needs, resolved when the
/// session is requested and consumed when its peer is built.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(feature = "recording"), allow(dead_code))]
pub(crate) struct RecordMeta {
    controller_user_id: meshharbor_id::ObjectId,
    /// `Some(window)` = the session was consented on the host, so a
    /// recording asks again; `None` = auto-granted.
    prompt_window: Option<Duration>,
    /// FR-141 — whether this session was approved by owner-side consent (`Email`/`Push`).
    owner_side_approved: bool,
    /// FR-141 — bitmask of host-approved `FeaturePolicy::Ask` features.
    approved_ask_bits: u8,
}

/// What the agent puts on the wire for a resolved host consent prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConsentReply {
    pub granted: bool,
    /// FR-27 — WHY, when the answer is no. A bare `false` reaches the
    /// controller as "the user denied your request", which is a lie whenever
    /// the truth is that the prompt stood unanswered, or that nothing could
    /// raise one.
    pub reason: Option<meshharbor_remote_control::consent::ConsentDenyReason>,
}

/// Map a prompt's [`crate::consent::Decision`] to the `rc:consent` the agent
/// sends — or to `None`, meaning **send nothing**.
///
/// `have_surface` is whether a human could have been asked at all: a timeout
/// with no surface is `no_prompt_surface`, not `timeout`.
///
/// #1632 — `Cancelled` is the one decision with no reply. The prompt was
/// withdrawn because the session it asked about was terminated (the
/// controller closed its tab, switched device, or the server timed the
/// session out first), so the server has already forgotten the session and
/// no verdict is owed; a `granted:false` would only be audited against
/// nothing, or read as a refusal nobody made.
/// #2416 — a consent prompt's answer, or [`Decision::Cancelled`] once the
/// control socket it came over has closed (a server roll reset it, the network
/// dropped). Its session went with that socket: a viewer that redials asks
/// again under a new session id, and an answer to this one could only fail to
/// send. On 0.4.141 the native panel stayed up, answerable, beside the new
/// session's question, and its Approve did nothing ("outbound consent send
/// failed (channel closed)"). Withdrawn here, as a `Terminate` would withdraw
/// it: dropping `prompt` clears the broker's pending entry and the companion's
/// `.pending` marker, and the caller takes the panel and the notification down.
///
/// `outbound` is this connection's sender. Its receiver lives in the
/// connection's loop, so `closed()` resolves when that connection ends and
/// never before. A decision that is ready at the same moment wins.
///
/// [`Decision::Cancelled`]: crate::consent::Decision::Cancelled
pub(crate) async fn await_prompt_or_socket_end(
    prompt: impl std::future::Future<Output = crate::consent::Decision>,
    outbound: &mpsc::Sender<ClientMsg>,
    session_hex: &str,
) -> crate::consent::Decision {
    tokio::select! {
        biased;
        decision = prompt => decision,
        () = outbound.closed() => {
            info!(
                session = %session_hex,
                "consent prompt withdrawn — its control socket closed before an answer (#2416)"
            );
            crate::consent::Decision::Cancelled
        }
    }
}

pub(crate) fn consent_reply(
    decision: crate::consent::Decision,
    have_surface: bool,
) -> Option<ConsentReply> {
    use crate::consent::Decision;
    use meshharbor_remote_control::consent::ConsentDenyReason;
    let reason = match decision {
        Decision::Granted | Decision::Denied => None,
        Decision::Timeout if !have_surface => Some(ConsentDenyReason::NoPromptSurface),
        Decision::Timeout => Some(ConsentDenyReason::HostTimeout),
        Decision::Cancelled => return None,
    };
    Some(ConsentReply {
        granted: decision.granted(),
        reason,
    })
}

/// Finish the common on-host decision BEFORE the Consent can leave. Both
/// prompted and AutoGrant sessions use this path. External consent is finalized
/// first, then the parent records that final grant; cancellation closes it.
fn complete_local_consent(
    decision: crate::consent::Decision,
    have_surface: bool,
    external_cfg: Option<&crate::remote_config::RemoteConfigServices>,
    session_id: meshharbor_id::ObjectId,
    pending: Option<&PendingFileChildParent>,
) -> Option<ConsentReply> {
    let Some(mut reply) = consent_reply(decision, have_surface) else {
        if let Some(pending) = pending {
            pending.close();
        }
        return None;
    };
    // The external grant precedes both the parent record and the wire reply:
    // the offer it unlocks must never overtake check_offer's binding.
    if let Some(cfg) = external_cfg {
        if reply.granted {
            reply.granted = crate::extauth::grant_consent(cfg, session_id);
        } else {
            crate::extauth::end_session(cfg, session_id);
        }
    }
    if let Some(pending) = pending {
        pending.note_local_consent(reply.granted);
    }
    Some(reply)
}

/// Pong-RTT degradation bound for the control WS. Field winhost-a 2026-08-15
/// ~20:00Z: a WS that SURVIVED a corp-VPN route capture kept "working"
/// with application round-trips over 60 s — every send completed into the
/// local TCP
/// buffer ([`WS_SEND_TIMEOUT`] never fired) and frames DID eventually
/// arrive (the RX deadline never fired), but overlay relay grants and
/// fleet-RPC rode a molasses path: the primary org's pairs sat
/// carrier-less while the SECONDARY org, whose WS had reconnected fresh
/// after the capture, relayed fine. Liveness checks cannot see this; only
/// latency can. The keepalive ping carries its send time and the echoed
/// pong measures the true round trip.
const WS_PONG_RTT_DEGRADED: Duration = Duration::from_secs(20);

/// Consecutive degraded pongs before the WS is cycled — one slow pong can
/// be a scheduler/GC blip; two spaced a keepalive interval apart is a path
/// verdict. A ping whose pong hasn't arrived within
/// [`WS_PONG_RTT_DEGRADED`] by the next keepalive check counts as a strike
/// too — waiting for the late pong itself made each verdict cost a full
/// zombie round-trip (field 2026-08-15: 41 s RTT ⇒ conviction at ~90 s;
/// with missing-pong strikes + [`WS_PING_RETRY_ACCEL`] it lands ≈ 50-65 s,
/// and the relay rebuild escapes the zombie one round-trip sooner).
const WS_PONG_RTT_STRIKES: u32 = 2;

/// After the FIRST strike the keepalive re-arms at this interval instead of
/// the normal 25 s, so the confirming verdict lands quickly. Only the
/// cadence accelerates — the [`WS_PONG_RTT_DEGRADED`] deadline per ping is
/// unchanged, so a healthy-but-jittery link still gets its full window to
/// answer before the second strike.
const WS_PING_RETRY_ACCEL: Duration = Duration::from_secs(10);

/// Slowness-cycle treadmill cap: consecutive YOUNG connections (see
/// [`WS_TREADMILL_FRESH_WINDOW`]) convicted for RTT degradation before the
/// loop stops cycling and HOLDS the alive-but-slow WS instead.
///
/// The degraded-cycle verdict exists for the regime where a fresh
/// connection escapes a zombie (field 2026-08-15: the secondary org
/// reconnected fresh after a capture and relayed fine while the primary's
/// grandfathered WS crawled). But the OPPOSITE regime is just as real
/// (field 2026-08-17, winhost-a in-VPN morning): Check Point throttled EVERY
/// connection to ~41 s RTTs, so each cycle bought a fresh WS that
/// re-convicted within 2-3 min — a treadmill whose collateral was worse
/// than the slowness itself (each cycle flaps server presence
/// offline→online, so every peer's netmap churns and half-rebuilt pairs
/// park "blocked"; grants/netmap/exec stall in every down-window). Two
/// consecutive fresh connections that ALSO went slow prove cycling is not
/// helping — from then on slowness only detects (logged, strikes reset),
/// never selects the cycle. True deadness still convicts: the
/// [`WS_RX_DEADLINE`] path and send failures are untouched.
const WS_SLOWNESS_TREADMILL_CAP: u32 = 2;

/// A connection that stayed healthy at least this long before its first
/// degradation verdict starts a FRESH slowness episode (treadmill counter
/// rearms at 1): the path evidently worked, so cycling deserves another
/// chance. Connections convicted younger than this are treadmill evidence.
const WS_TREADMILL_FRESH_WINDOW: Duration = Duration::from_secs(600);

/// Tracks the currently in-flight keepalive ping and any recently timed-out
/// ping payloads whose strike has already been counted, so a single delayed
/// pong for ping A cannot BOTH clear replacement ping B AND book a second
/// strike (double-counting one slow RTT as two consecutive strikes).
#[derive(Default)]
struct KeepalivePingTracker {
    in_flight: Option<(std::time::Instant, Vec<u8>)>,
    timed_out_payloads: std::collections::VecDeque<Vec<u8>>,
    last_stamp_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum PongVerdict {
    /// Pong belonged to a ping that already timed out (and was already
    /// counted); keep any newer in-flight ping intact and do not strike again.
    LateAlreadyCounted,
    /// Matched the current ping (or another uncounted stamped ping) with this
    /// RTT.
    Measured(Duration),
    /// Foreign or unstamped pong payload — proves socket liveness only.
    Foreign,
}

impl KeepalivePingTracker {
    fn next_payload(&mut self, epoch: std::time::Instant) -> Vec<u8> {
        let now_ms = epoch.elapsed().as_millis() as u64;
        // Strictly monotonic stamp guarantees distinct payloads even when a
        // replacement ping goes out within the same millisecond.
        let stamp = now_ms.max(self.last_stamp_ms.saturating_add(1));
        self.last_stamp_ms = stamp;
        stamp.to_be_bytes().to_vec()
    }

    fn record_sent(&mut self, sent_at: std::time::Instant, payload: Vec<u8>) {
        self.in_flight = Some((sent_at, payload));
    }

    fn is_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    fn in_flight_sent_at(&self) -> Option<std::time::Instant> {
        self.in_flight.as_ref().map(|(at, _)| *at)
    }

    /// Move the current in-flight ping into the already-counted set when its
    /// timeout strike is booked before sending a replacement ping.
    fn mark_current_timed_out(&mut self) {
        if let Some((_, payload)) = self.in_flight.take() {
            if self.timed_out_payloads.len() >= 8 {
                self.timed_out_payloads.pop_front();
            }
            self.timed_out_payloads.push_back(payload);
        }
    }

    fn on_pong(&mut self, payload: &[u8], epoch: std::time::Instant) -> PongVerdict {
        if let Some(pos) = self
            .timed_out_payloads
            .iter()
            .position(|p| p.as_slice() == payload)
        {
            self.timed_out_payloads.remove(pos);
            return PongVerdict::LateAlreadyCounted;
        }
        let matches_current = self
            .in_flight
            .as_ref()
            .is_some_and(|(_, p)| p.as_slice() == payload);
        if matches_current || self.in_flight.is_none() {
            if matches_current {
                self.in_flight = None;
            }
            return match pong_rtt(payload, epoch) {
                Some(rtt) => PongVerdict::Measured(rtt),
                None => PongVerdict::Foreign,
            };
        }
        // Unrecognised older payload while a newer ping is still awaiting its
        // own reply: do not clear the newer ping or double-count.
        PongVerdict::Foreign
    }
}

/// `true` = HOLD the degraded-but-alive WS (cycling has been shown not to
/// help); `false` = cycle as before. Books this conviction on the
/// cross-connection counter either way.
fn slowness_treadmill_holds(cycles: &mut u32, connection_age: Duration) -> bool {
    if connection_age >= WS_TREADMILL_FRESH_WINDOW {
        *cycles = 1;
        return false;
    }
    *cycles = cycles.saturating_add(1);
    *cycles > WS_SLOWNESS_TREADMILL_CAP
}

/// netstate PR-2 — a MAJOR network change (default route moved / addresses
/// vanished) probes the control WS immediately: a ping with this deadline,
/// [`WS_NETCHANGE_PROBE_STRIKES`] chances. The first cut (5 s, single
/// strike) cycled WORKING sockets all over an in-VPN host: under Check
/// Point throttle a healthy WS legitimately answers in 6-15 s, and the
/// route-flap storm re-fired the probe every couple of minutes — reattach
/// loops, netmap/grant starvation, every pair "blocked" (field 2026-08-16
/// 19:0xZ). 2×10 s convicts a genuinely dead socket in ≤20 s — still 2-4×
/// faster than the organic path — while a slow-but-alive one survives.
const WS_NETCHANGE_PROBE_DEADLINE: Duration = Duration::from_secs(10);

/// Missed probe windows before the WS is cycled (see above).
const WS_NETCHANGE_PROBE_STRIKES: u8 = 2;

/// netstate PR-2 — the delta receiver, feature-shaped: the overlay builds
/// subscribe to the process-wide monitor; a no-overlay build has no
/// subsystem and the arm pends forever.
#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
type NetDeltaRx = tokio::sync::broadcast::Receiver<tunnel_core::overlay::netstate::NetDelta>;
#[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
type NetDeltaRx = std::convert::Infallible;

/// Yield the summary of the next MATERIAL+MAJOR network delta; pend forever
/// with no subscription (or after the monitor closes). Minor/immaterial
/// deltas and `Lagged` are absorbed here — the probe is strictly for "the
/// network moved" moments. Cancel-safe (broadcast `recv` is cancel-safe).
async fn next_major_netchange(rx: &mut Option<NetDeltaRx>) -> String {
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        use tokio::sync::broadcast::error::RecvError;
        use tunnel_core::overlay::netstate::Severity;
        while let Some(r) = rx.as_mut() {
            match r.recv().await {
                Ok(d) if d.material && d.severity == Severity::Major => return d.summary,
                Ok(_) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => {
                    *rx = None;
                    break;
                }
            }
        }
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let _ = rx;
    std::future::pending().await
}

/// A5 — minimum wall-vs-monotonic skew that reads as suspend/resume at a
/// keepalive tick (mirrors the overlay runtime's `RESUME_SKEW_THRESHOLD`).
/// Below this it's scheduler jitter; above it the host slept and the WS is
/// cycled proactively instead of trusting a possibly-dead socket for up to
/// another RX-deadline window. FR-130 P2a-2 (M2) — also the pause at the RX
/// deadline that ends the connection as a resume from suspend
/// (`ConnExit::after_rx_deadline`): FR-130's line, past which a session is
/// not kept.
pub(crate) const RESUME_SKEW_MIN: Duration = Duration::from_secs(120);

/// A5 — a control-WS outage this long (or longer) triggers an immediate
/// update check on reconnect: the standing fleet-heal path for an agent
/// that missed a server-pushed `rc:agent.update` while its socket was
/// wedged/split (the push rides this very WS). One hour matches "a broken
/// agent should pick up the fixed build within minutes of recovering, not
/// at the next periodic check".
const UPDATE_RECHECK_AFTER_DOWN: Duration = Duration::from_secs(3600);

/// #2221 — a connection that sent its hello and then ran this long proves the
/// path, so the outage that ends it retries from 1 s instead of from wherever
/// the LAST outage left the ladder. The bar is the session's life, not the
/// handshake: a server that accepts and drops at once must still climb the
/// ladder, or a fleet would reconnect to it every second.
const LADDER_PROVEN_AFTER: Duration = Duration::from_secs(30);

/// #2221 — the reconnect ladder after a transient drop. `started_outage`: the
/// attempt that just ended had sent its hello (see [`OrgCtx::note_ws_down`]);
/// `lasted`: how long that attempt ran.
fn ladder_after_drop(backoff: Duration, started_outage: bool, lasted: Duration) -> Duration {
    if started_outage && lasted >= LADDER_PROVEN_AFTER {
        Duration::from_secs(1)
    } else {
        backoff
    }
}

/// Multi-org P1 — per-enrollment context for one supervised signaling loop.
/// `run_cmd` builds one per enabled enrollment (the config's scalar primary
/// + each `[[orgs]]` entry) and spawns one [`run`] per context.
#[derive(Clone)]
pub struct OrgCtx {
    invite_cleanup: Option<crate::localapi_state::invite_cleanup::Wake>,
    /// `primary` or the `[[orgs]]` label. Log/CLI-facing.
    pub label: String,
    /// Only the primary enrollment drives PROCESS-WIDE effects: the
    /// self-updater (`rc:agent.update` + the long-outage recheck),
    /// attention sentinels (the notify subsystem has no per-org files),
    /// exit-route purges, and the `process::exit` escalations — a secondary
    /// org's terminal conditions stop ITS loop, never the daemon.
    pub is_primary: bool,
    /// Watchdog pump name, registered by `run_cmd` before spawn:
    /// `signaling` for the primary (kept verbatim for log/tooling
    /// continuity) and `signaling:<label>` for secondaries — per-org pumps
    /// so one org's healthy ticks can't mask another org's stalled loop.
    /// `&'static` because the watchdog registry is keyed on static strs;
    /// secondary names are INTERNED once per [`OrgCtx::secondary`] call
    /// (bounded by the org count for the process lifetime — `run_cmd`
    /// builds each org's ctx exactly once and clones it thereafter).
    pub pump: &'static str,
    /// A5 — epoch-ms of the moment THIS org's control WS first went down in
    /// the current outage; 0 = up (or never connected). Was a process-global
    /// static pre-multi-org: one org's reconnect would have erased another
    /// org's outage stamp (and fired the update recheck off the wrong org).
    down_since_ms: Arc<std::sync::atomic::AtomicI64>,
    /// `rc:agent.update` pushes ignored on this org's WS because it is not
    /// the primary. Surfaced in the LocalAPI `OrgStatus`.
    pub updates_ignored: Arc<std::sync::atomic::AtomicU32>,
    /// FR-103 — this enrollment's LIVE agent token. The socket, the DERP
    /// dialer, the device-list requests and the uploaders read it at the
    /// moment of use, so a renewal, or a token re-enrolled on disk, reaches
    /// all of them on their next use without a restart.
    pub token: crate::token_slot::TokenSlot,
    /// FR-103 — the renewal knobs. [`crate::token_renewal::Settings::default`]
    /// unless `run_cmd` read the environment's ([`Self::with_renewal`]).
    pub renewal: crate::token_renewal::Settings,
    /// FR-103 — rung once the server has ACCEPTED the token on a connect:
    /// the renewal task looks after every connect.
    renewal_connected: Arc<tokio::sync::Notify>,
    /// FR-43 P3 — this loop belongs to a GUI worker with no enrollment of its
    /// own ([`crate::delegate::is_unenrolled_worker`]). It dials no server: its
    /// control connection is a loopback sink ([`local_control_sink`]) and the
    /// root daemon's delegated messages are all it serves. No hello, no token
    /// renewal, nothing reported upstream except through the delegation channel.
    pub unenrolled: bool,
    /// Detected process supervisor (`Supervision::None` in tests or
    /// unsupervised runs) so planned temporary/standby exits use the
    /// supervisor-appropriate restart exit code.
    pub supervision: crate::supervision::Supervision,
    /// Shared retirement flag (primary enrollment only): once set by
    /// `retire_primary_runtime`, any mid-setup signaling/overlay work aborts
    /// and drops its overlay runtime slot instead of recreating it.
    pub retired: Arc<AtomicBool>,
    /// Set to `true` ONLY after a live `ServerMsg::OverlayNetmap` frame has
    /// been received on THIS control connection and applied by the overlay
    /// runtime (reset to `false` on every connect/disconnect so `AccessReady`
    /// never accepts a stale cached overlay IP).
    pub live_netmap_applied: Arc<AtomicBool>,
    /// Active RC session IDs owned by this signaling loop (primary loop shares
    /// this set with `DaemonState` so `retire_primary_runtime` disconnects ONLY
    /// primary RC sessions and leaves surviving secondary org sessions intact).
    pub active_rc_sessions: Arc<std::sync::Mutex<std::collections::HashSet<meshharbor_id::ObjectId>>>,
    /// Unified Smart Mesh VPN runtime manager (primary enrollment only).
    pub vpn: Option<Arc<crate::vpn::VpnRuntimeManager>>,
    /// Opt-in Edge Public Ingress reverse-proxy supervisor (primary enrollment only;
    /// `None` on every host without `MESHHARBORD_PUBLIC_INGRESS_BIND`).
    pub public_ingress: Option<Arc<crate::public_ingress::PublicIngressSupervisor>>,
    /// SOTA #5 (`P1-R5-10`) — Live host-side HarborFabric RC QUIC direct media listener
    /// control plane used to register/revoke RC sessions and advertise `quic_endpoint` +
    /// `quic_cert_sha256` into signaling (`rc:consent` -> `rc:ready`).
    pub rc_quic_host: Option<crate::rc_quic_host::RcQuicHostControl>,
    /// Serialized Directory Publisher Actor emitting authenticated `DirectoryEnvelope`s
    /// over agent signaling (`P1 #4`).
    pub directory_publisher: Option<crate::ssh_persist::directory_publisher::DirectoryPublisherHandle>,
    pub directory_out_rx: Option<
        Arc<
            tokio::sync::Mutex<
                mpsc::Receiver<meshharbor_node_core::session::DirectoryEnvelope>,
            >,
        >,
    >,
    directory_connected_once: Arc<AtomicBool>,
    /// Live remote browser WSS session stream channels keyed by `stream_id` (`P1 #11`).
    /// Cleared on signaling disconnect so all remote stream relays detach immediately.
    remote_ssh_streams: Arc<dashmap::DashMap<String, mpsc::Sender<Vec<u8>>>>,
}

impl OrgCtx {
    /// Returns `true` only when this enrollment context is active and enrolled
    /// (neither retired by `retire_primary_runtime` nor an unenrolled GUI worker).
    fn is_active_enrolled_host(&self) -> bool {
        !self.retired.load(Ordering::Acquire) && !self.unenrolled
    }

    pub fn with_invite_cleanup(mut self, wake: &crate::localapi_state::invite_cleanup::Wake) -> Self {
        self.invite_cleanup = Some(wake.clone());
        self
    }

    fn cleanup_wake(&self) -> Option<&crate::localapi_state::invite_cleanup::Wake> {
        self.invite_cleanup.as_ref().filter(|wake| {
            !self.unenrolled && !self.retired.load(Ordering::Acquire) && !wake.is_closed()
        })
    }

    pub fn primary(token: crate::token_slot::TokenSlot) -> Self {
        Self {
            label: crate::config::PRIMARY_ORG_LABEL.to_string(),
            is_primary: true,
            pump: "signaling",
            down_since_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            token,
            renewal: Default::default(),
            renewal_connected: Arc::new(tokio::sync::Notify::new()),
            invite_cleanup: None,
            unenrolled: false,
            supervision: crate::supervision::Supervision::None,
            retired: Arc::new(AtomicBool::new(false)),
            live_netmap_applied: Arc::new(AtomicBool::new(false)),
            active_rc_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            vpn: None,
            public_ingress: None,
            rc_quic_host: None,
            directory_publisher: None,
            directory_out_rx: None,
            directory_connected_once: Arc::new(AtomicBool::new(false)),
            remote_ssh_streams: Arc::new(dashmap::DashMap::new()),
        }
    }

    pub fn secondary(label: &str, token: crate::token_slot::TokenSlot) -> Self {
        Self {
            label: label.to_string(),
            is_primary: false,
            // Interned (see the `pump` field doc): the watchdog registry
            // wants `&'static str`; one bounded leak per org per process.
            pump: Box::leak(format!("signaling:{label}").into_boxed_str()),
            down_since_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            token,
            renewal: Default::default(),
            renewal_connected: Arc::new(tokio::sync::Notify::new()),
            invite_cleanup: None,
            unenrolled: false,
            supervision: crate::supervision::Supervision::None,
            retired: Arc::new(AtomicBool::new(false)),
            live_netmap_applied: Arc::new(AtomicBool::new(false)),
            active_rc_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            vpn: None,
            public_ingress: None,
            rc_quic_host: None,
            directory_publisher: None,
            directory_out_rx: None,
            directory_connected_once: Arc::new(AtomicBool::new(false)),
            remote_ssh_streams: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Attach the serialized SSH Session Directory Publisher Actor (`P1 #4`, primary org only).
    pub fn with_directory_publisher(
        mut self,
        publisher: crate::ssh_persist::directory_publisher::DirectoryPublisherHandle,
        out_rx: Arc<
            tokio::sync::Mutex<
                mpsc::Receiver<meshharbor_node_core::session::DirectoryEnvelope>,
            >,
        >,
    ) -> Self {
        if self.is_primary {
            self.directory_publisher = Some(publisher);
            self.directory_out_rx = Some(out_rx);
        }
        self
    }

    /// Attach the host-side HarborFabric RC QUIC direct media listener handle (P1-R5-10).
    pub fn with_rc_quic_host(
        mut self,
        rc_quic_host: crate::rc_quic_host::RcQuicHostControl,
    ) -> Self {
        self.rc_quic_host = Some(rc_quic_host);
        self
    }

    fn effective_rc_quic_host(&self) -> Option<crate::rc_quic_host::RcQuicHostControl> {
        self.rc_quic_host
            .clone()
            .or_else(crate::rc_quic_host::primary_rc_quic_host)
    }

    /// Attach the unified Smart Mesh VPN runtime manager (primary org only).
    pub fn with_vpn(mut self, vpn: Arc<crate::vpn::VpnRuntimeManager>) -> Self {
        if self.is_primary {
            self.vpn = Some(vpn);
        }
        self
    }

    /// Attach the opt-in Edge Public Ingress supervisor (primary org only).
    pub fn with_public_ingress(
        mut self,
        public_ingress: Arc<crate::public_ingress::PublicIngressSupervisor>,
    ) -> Self {
        if self.is_primary {
            self.public_ingress = Some(public_ingress);
        }
        self
    }

    /// Attach the detected process supervisor so planned standby / promotion
    /// transitions exit with the supervisor's restart exit code.
    pub fn with_supervision(mut self, supervision: crate::supervision::Supervision) -> Self {
        self.supervision = supervision;
        self
    }

    /// Share the primary retirement flag with `DaemonState` so mid-setup
    /// overlay bring-up aborts and drops its slot if retirement fires.
    pub fn with_retired(mut self, retired: Arc<AtomicBool>) -> Self {
        self.retired = retired;
        self
    }

    /// Share the live post-connect netmap readiness flag with `OrgRuntime`.
    pub fn with_live_netmap_applied(mut self, live_netmap_applied: Arc<AtomicBool>) -> Self {
        self.live_netmap_applied = live_netmap_applied;
        self
    }

    /// Share the set of active RC session IDs owned by this loop with
    /// `DaemonState` so primary retirement never disconnects secondary orgs.
    pub fn with_active_rc_sessions(
        mut self,
        active_rc_sessions: Arc<std::sync::Mutex<std::collections::HashSet<meshharbor_id::ObjectId>>>,
    ) -> Self {
        self.active_rc_sessions = active_rc_sessions;
        self
    }

    /// FR-103 — replace the renewal knobs (`run_cmd` passes the
    /// environment's; a test passes its own).
    pub fn with_renewal(mut self, renewal: crate::token_renewal::Settings) -> Self {
        self.renewal = renewal;
        self
    }

    /// FR-43 P3 — mark the PRIMARY loop as an unenrolled GUI worker's (see the
    /// field). A secondary org is an enrollment by definition, so it never is.
    pub fn unenrolled(mut self, unenrolled: bool) -> Self {
        self.unenrolled = unenrolled && self.is_primary;
        self
    }

    /// Stamp the start of an outage. `true` when this failure STARTED one: the
    /// attempt before it had sent its hello (which clears the stamp), or no
    /// attempt had failed yet (#2221).
    fn note_ws_down(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        // Only the FIRST failure of an outage stamps (CAS from 0).
        self.down_since_ms
            .compare_exchange(
                0,
                now,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
    }

    fn note_ws_up_and_maybe_recheck_update(&self) {
        let since = self
            .down_since_ms
            .swap(0, std::sync::atomic::Ordering::Relaxed);
        if since == 0 {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let down_ms = now.saturating_sub(since);
        if down_ms < UPDATE_RECHECK_AFTER_DOWN.as_millis() as i64 {
            return;
        }
        if self.is_primary {
            let fired = crate::updater::request_update_now(None);
            info!(
                down_mins = down_ms / 60_000,
                update_check_fired = fired,
                "control WS recovered after a long outage — requesting an immediate update check"
            );
        } else {
            // The machine-wide updater is the primary's to drive; a
            // secondary's outage recovering says nothing about the
            // primary's ability to receive pushes.
            info!(
                org = %self.label,
                down_mins = down_ms / 60_000,
                "org control WS recovered after a long outage (update recheck is primary-only)"
            );
        }
    }
}

/// rc.58: format an error chain by walking `source()` so the top-level
/// `Display` (which `tokio_tungstenite::Error` keeps deliberately
/// terse) doesn't hide the root cause — TLS handshake error,
/// ECONNREFUSED, EAI_NONAME, etc. Field repro 2026-05-24: a flaky
/// network turned every cold start into `error=ws connect` with no
/// further detail, making it impossible to tell a DNS failure from a
/// TLS failure without packet capture. The `preflight` module ships
/// the same helper; duplicated here to avoid forcing every consumer
/// crate to depend on `preflight`.
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut src = err.source();
    while let Some(cause) = src {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        src = cause.source();
    }
    out
}

/// rc.58: RAII guard that flips the watchdog's `signaling` pump on
/// for the lifetime of a single live WebSocket connection. On drop
/// (every return path from `connect_once`, including `?` early-exit)
/// the pump goes back to gated-off so the next reconnect-backoff loop
/// doesn't count its silence against the 90 s stall threshold.
///
/// Before rc.58 the pump was registered with `active=true` from
/// process start, so the watchdog's 90 s timer ran during initial
/// exponential backoff against an unreachable server — every cold
/// start with a flaky network got force-exited at 90 s and the
/// supervisor crash-looped forever. See `main.rs` register call for
/// the symmetric flip there.
struct SignalingPumpGuard {
    pump: &'static str,
}

impl SignalingPumpGuard {
    /// Activate the watchdog pump for THIS org's loop and reset its
    /// `last_tick` (the `gate(false → true)` transition resets the
    /// timer; see `watchdog.rs::Watchdog::gate`). Use right after
    /// `connect_async` returns Ok.
    fn activate(pump: &'static str) -> Self {
        watchdog::gate(pump, true);
        Self { pump }
    }
}

impl Drop for SignalingPumpGuard {
    fn drop(&mut self) {
        watchdog::gate(self.pump, false);
    }
}

/// Unification P1 — RAII flag that marks the daemon "connected to the
/// coordination server" for the LocalAPI (`mh status`) while a WS
/// connection is live, and clears it on EVERY exit path from `connect_once`
/// (Ok, `?`-propagated Err, explicit return) — same discipline as
/// [`SignalingPumpGuard`]. The `DaemonState` reads this flag; while it's false
/// `peers()` reports none (the overlay carriers are torn down on disconnect).
struct ConnectedGuard(Arc<AtomicBool>);

impl ConnectedGuard {
    fn mark(flag: Arc<AtomicBool>, clear_attention: bool) -> Self {
        flag.store(true, Ordering::Relaxed);
        // S1b — a healthy authenticated connect resolves (almost) every
        // attention reason by definition: auth works, no goodbye, no live
        // duel. Clear stale sentinels in BOTH locations so the desktop's
        // "Attention required" banner can't outlive the condition (the old
        // code cleared only after a same-process auth-failure streak, so
        // e.g. test-artifact sentinels stuck forever).
        //
        // FR-53: `rollback_failed` used to be spared unconditionally, which
        // left a recovered device claiming a crash loop in a build it no
        // longer runs — measured on a host asserting "0.4.34 has crashed 3
        // times, reinstall manually" while running 0.4.41. It is now spared
        // only while the accused build is the one connecting, which is the
        // case the exemption was actually written for. The version passed
        // here is this binary's own, so it is a fact and not a claim.
        //
        // Multi-org P1: PRIMARY-only. The notify subsystem has no per-org
        // sentinel files, so a healthy SECONDARY connect must not clear a
        // sentinel the (possibly still-broken) primary raised.
        if clear_attention {
            crate::notify::clear_attention_on_healthy_connect_from(env!("CARGO_PKG_VERSION"));
        }
        Self(flag)
    }
}

impl Drop for ConnectedGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// P1.8 — RAII guard that resets `live_netmap_applied` to `false` whenever a
/// new control connection begins AND whenever it exits, so `AccessReady` never
/// trusts a cached overlay IP or a previous connection's netmap state.
struct LiveNetmapResetGuard(Arc<AtomicBool>);

impl LiveNetmapResetGuard {
    fn enter(flag: Arc<AtomicBool>) -> Self {
        flag.store(false, Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for LiveNetmapResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Aborts a task when dropped: ties a helper task (FR-103's renewal) to the
/// loop that owns it, on every return path.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Exit code after a temporary primary enrollment ends locally (entering
/// standby or promoting a remaining enrollment): under a known supervisor,
/// exit with `supervision.restart_exit_code()` so launchd (`KeepAlive{SuccessfulExit:false}`),
/// systemd, Windows SCM, and macOS supervisor relaunch the daemon cleanly into
/// standby (or the promoted primary) and keep LocalAPI reachable. Unsupervised
/// runs exit `0` when entering standby or `75` when another enrollment was promoted.
fn temporary_primary_end_exit_code(
    supervision: crate::supervision::Supervision,
    promoted: bool,
) -> i32 {
    if supervision.is_supervised() {
        supervision.restart_exit_code()
    } else if promoted {
        75
    } else {
        0
    }
}

/// Drive the signaling loop forever. Returns only on fatal error (e.g.
/// auth rejection) or shutdown signal.
/// B1 — the CURRENT connection's RTT-sample sink. Each overlay start
/// installs a hook wrapping a WEAK handle to its runtime's event
/// channel (weak by design — the runtime tears down when its
/// connection's `evt_tx` drops, and a strong clone held by the
/// process-lifetime prober would defeat that; a dead weak sender just
/// drops the sample). Type-erased so this compiles without the overlay
/// features (`tunnel_core::overlay` is feature-gated): the slot simply
/// stays `None` and the prober's hook is inert.
pub type RttSampleSlot = Arc<std::sync::RwLock<Option<crate::localapi_state::RttSampleHook>>>;

#[allow(clippy::too_many_arguments)]
pub async fn run(
    // Multi-org P1 — which enrollment this loop serves ([`OrgCtx::primary`]
    // for the config's scalar identity; `run_cmd` synthesizes a per-org
    // `AgentConfig` via `AgentConfig::for_org` for secondaries).
    ctx: OrgCtx,
    // FR-43 P2b — this process's part in delegation. Owned so the reconnect
    // loop can lend it per attempt. Only the PRIMARY org's loop ever acts on it
    // (`handle_server_msg` gates on `ctx.is_primary`), but it is passed to all
    // of them so the gate lives in one place rather than at three call sites
    // that could each forget it.
    mut delegation: crate::delegate::Delegation,
    // `mut` for exactly one reason: FR-40 key rotation swaps the overlay
    // secret in this snapshot between two connections (see
    // `ConnectError::KeyRotated`). Nothing else writes it after start.
    mut cfg: AgentConfig,
    encoder_preference: crate::encode::EncoderPreference,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    // Unification P1 — LocalAPI live handles (stable across reconnects, owned by
    // `run_cmd`): a flag flipped while connected, and the channel the overlay
    // runtime publishes its mesh view on.
    connected: Arc<AtomicBool>,
    overlay_view_tx: tokio::sync::watch::Sender<OverlayView>,
    // B1 — where each connection publishes its (downgraded) overlay event
    // sender for the RTT prober bridge.
    rtt_sample_slot: RttSampleSlot,
    // P2b — the operator-consent broker, created in `run_cmd` and SHARED with the
    // LocalAPI's DaemonState so its live `pending` set gates LocalAPI decisions.
    consent_broker: crate::consent::ConsentBroker,
    // P3b-2 PR-C — the tunnel-client hub, created in `run_cmd` and SHARED with the
    // LocalAPI's DaemonState (create/kill/flows verbs). The signaling loop
    // publishes the live agent-WS egress into it + demuxes client-bound replies.
    tunnel_hub: crate::tunnel::client_mgr::TunnelClientHub,
    // Remote config (docs/remote-config.md) — the config path, the daemon-wide
    // write lock and the LIVE `exec_enabled` as one value. Machine-wide, so the
    // SAME instance is shared by every org loop; only the primary ever applies.
    remote_cfg: crate::remote_config::RemoteConfigServices,
    // FR-27 — the daemon-wide live-session registry, so a thin client can see
    // "Being viewed by …" and end a session. Each loop registers its OWN kill
    // channel per session, which is what makes a Disconnect on a multi-org
    // daemon reach the loop that actually owns that session.
    rc_sessions: crate::rc_sessions::RcSessionRegistry,
) -> Result<()> {
    // Overlay "Disconnect" control → this channel → the connect_once
    // loop, which tears the session down (peer close + ClientMsg::Terminate).
    // Created once; the receiver is polled inside connect_once across
    // reconnects. A `kill_tx` clone is retained below for the whole loop
    // so the channel never fully closes — a closed receiver would busy-
    // spin the select! — even when the overlay is disabled.
    let (kill_tx, mut kill_rx) = mpsc::channel::<meshharbor_id::ObjectId>(4);
    // #1754 — where a tunnel peer reports that its client is gone, so the
    // loop reaps it without waiting for a `rc:tunnel.terminate` that an
    // older client, a crashed one or a dead network never sends. Same
    // shape as `kill_tx`: created once per ORG loop (a process-global
    // sender would land a secondary org's reap in the primary's maps),
    // the receiver borrowed into every connection so a report that lands
    // during a reconnect gap is drained by the next connection, and this
    // sender retained for the loop's life so the receiver never closes.
    // Each connection's peers get a clone via `handle_server_msg`.
    let (tunnel_reap_tx, mut tunnel_reap_rx) =
        mpsc::channel::<crate::tunnel::reap::TunnelReap>(crate::tunnel::reap::TUNNEL_REAP_CAP);
    // #1761 — where a TURN-relayed QUIC setup, run on its own task, hands
    // the peer it built back to the loop. Same shape as the reap channel:
    // per ORG loop (a secondary org's peer must never land in the primary's
    // maps), the receiver borrowed into every connection so a setup that
    // finishes during a reconnect gap is drained — and closed, its
    // connection being gone — by the next one, and this sender retained
    // for the loop's life so the receiver never closes.
    let (quic_setup_tx, mut quic_setup_rx) =
        mpsc::channel::<crate::tunnel::quic_setup::QuicSetupOutcome>(
            crate::tunnel::quic_setup::QUIC_SETUP_OUTCOME_CAP,
        );
    // FR-101 P4b-2 — where a live session's idle watcher hands the session
    // back when its limit is reached. Same shape as the reap channel: per ORG
    // loop (a secondary org's session must be ended by the loop that holds
    // it), the receiver borrowed into every connection, and this sender held
    // for the loop's life so the receiver never closes and never busy-spins
    // the `select!`. A hand-back during a reconnect gap is drained by the next
    // connection, whose maps no longer hold the session: nothing to end.
    let (idle_tx, mut idle_rx) = mpsc::channel::<meshharbor_id::ObjectId>(16);
    // FR-102 P9d — where a live session's carrier observation reports that it
    // has LANDED, so this loop sends ONE `rc:session.stats` for it promptly
    // instead of waiting for the free-running 30 s tick (a session shorter than
    // one tick's gap after the observation would otherwise record no carrier at
    // all — the P9d field evidence). Same shape as `idle_tx`: created once per
    // ORG loop, the receiver borrowed into every connection so a signal that
    // lands during a reconnect gap is drained by the next connection (whose
    // `peers` map no longer holds the session — nothing to send), and this
    // sender held for the loop's life so the receiver never closes and never
    // busy-spins the `select!`. Each live peer gets a clone via
    // `handle_server_msg` → `AgentPeer::new`.
    let (carrier_ready_tx, mut carrier_ready_rx) = mpsc::channel::<meshharbor_id::ObjectId>(32);
    // rc.307 (B) — multi-region DERP admission-ticket cache, hoisted from
    // connect_once scope: the PERSISTENT overlay runtime's regional-DERP
    // factory captures this slot ONCE, so a per-connection slot went stale
    // after the first reconnect (nothing refilled the captured copy →
    // tickets expired → regional relays permanently degraded to central).
    // Process-scope + threaded into every connection, like rtt_sample_slot.
    let derp_ticket_slot: crate::relay_probe::DerpTicketSlot = Default::default();
    // One overlay handle, reused across reconnects. Failing to bring up
    // the indicator is non-fatal — the session still works, the user
    // just doesn't get the visual "you're being watched" cue.
    // FR-27 — where a NATIVE consent panel's Approve/Deny comes back. The
    // backend never resolves consent itself: the answer lands here, the loop
    // below feeds it to the broker, and the broker applies the gate it already
    // has. One decision point for the native panel, the companion and the CLI
    // — three would be three chances to disagree about whether a session was
    // approved. A retained sender keeps the receiver from closing (same reason
    // as `kill_tx`), so the `select!` cannot busy-spin where no panel exists.
    let (consent_tx, mut consent_rx) = mpsc::channel::<(String, bool)>(4);
    let indicator =
        match ViewerIndicator::new(kill_tx.clone(), rc_sessions.clone(), consent_tx.clone()) {
            Ok(v) => {
                // FR-99 — the overlay that draws a privacy curtain is running,
                // so the device may say a curtain is possible here.
                #[cfg(all(target_os = "windows", feature = "viewer-indicator"))]
                crate::privacy::set_overlay_up(true);
                v
            }
            Err(e) => {
                warn!(%e, "viewer-indicator init failed; continuing without overlay");
                // FR-27 — an overlay that could not start must NOT also cost the
                // device its session registry: `disabled()` carries a private one,
                // so rebuild the real handle around it. This is the ordinary case
                // on macOS and Linux, where there is no native overlay at all and
                // the companion's banner is the only one.
                ViewerIndicator::disabled().with_registry(kill_tx.clone(), rc_sessions.clone())
            }
        };
    let _consent_keepalive = consent_tx;
    // Keep the sender alive for the loop's lifetime (see above).
    let _kill_keepalive = kill_tx;
    // FR-130 P2a — this org's remote-control sessions, owned here and lent to
    // each connection, so a live one can outlive the socket it was built on.
    // Every return below closes it first.
    let base_end_hook = crate::session_table::real_end_hook(indicator.clone());
    let tracked_sessions = ctx.active_rc_sessions.clone();
    let end_hook: crate::session_table::EndHook = Arc::new(move |session_id, end| {
        if let Ok(mut set) = tracked_sessions.lock() {
            set.remove(&session_id);
        }
        base_end_hook(session_id, end);
    });
    let mut table: SessionTable = SessionTable::new(
        usize::from(crate::encode::caps::rc_max_sessions()),
        end_hook,
    );
    // FR-130 P2b — on a supervised Mac's daemon, the table keeps records of
    // keepable delegated sessions and sends the worker orders through the host.
    if let Some(host) = delegation.host() {
        table.set_host(host.clone());
    }
    // FR-130 P2b (B1) — on a GUI worker, a second table beside the worker's
    // own, driven by the daemon's orders instead of the worker's connection.
    // Every return below closes it too (`close_side`).
    let mut side: Option<DelegatedSide> = delegation.worker_side().map(|(orders, channel)| {
        DelegatedSide::new(
            SessionTable::for_worker(
                usize::from(crate::encode::caps::rc_max_sessions()),
                crate::session_table::real_end_hook(indicator.clone()),
                &channel,
            ),
            orders,
            channel,
        )
    });
    // Operator-consent broker: created in `run_cmd` and passed in (P2b), so the
    // LocalAPI shares the SAME instance and its live `pending` set. Lives across
    // reconnects, so a sentinel dropped while the WS was down is still honoured.
    let mut backoff = Duration::from_secs(1);
    // netstate PR-2b — a MAJOR network change during a reconnect backoff
    // cuts the wait and resets the ladder: the transition that killed this
    // WS has ended (or moved again), and an exponential grown to 60 s while
    // the corp path blackholed fresh TLS must not ALSO delay the recovery
    // attempt. Field 2026-08-16, org{label=jovanov}: the WS spent most of a
    // 5-minute captive window parked in backoff — no WS ⇒ no grants, no
    // netmap, no honored pins ⇒ the org's entire overlay sat dark until the
    // ladder happened to line up with a reconnectable path.
    let mut ladder_net_rx: Option<NetDeltaRx> = {
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        {
            tunnel_core::overlay::netstate::handle().map(|h| h.subscribe())
        }
        #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
        {
            None
        }
    };
    let mut ladder_wake_rx = crate::sleep_notice::subscribe_wake();
    let mut auth_failures: u32 = 0;
    // rc.53: rolling window of recent `ReplacedByNewerConnection`
    // events. Three within 5 min escalates from "back off 60 s and
    // hope the duel settles" to "operator action required +
    // process::exit(AGENT_DELETED_EXIT_CODE)" — at that point the
    // duel is real, neither instance can win, and the operator needs
    // to find + stop the duplicate (or re-enrol THIS host with a
    // fresh enrollment JWT to mint a new agent_id).
    let mut recent_replacements: Vec<std::time::Instant> = Vec::new();
    // Slowness-cycle treadmill (see [`WS_SLOWNESS_TREADMILL_CAP`]): spans
    // reconnects so "the fresh connection ALSO went slow" is countable.
    let mut slowness_cycles: u32 = 0;
    // FR-103 — this enrollment's token renewal, for exactly as long as this
    // loop runs: a secondary org's loop that stops takes its task with it.
    let renewal = crate::token_renewal::Enrollment {
        label: ctx.label.clone(),
        server_url: cfg.server_url.clone(),
        tenant_id: cfg.tenant_id.clone(),
        agent_id: cfg.agent_id.clone(),
        token: ctx.token.clone(),
    };
    // FR-43 P3 — an unenrolled worker holds no token to renew, and no
    // invitation to watch: neither task exists for it.
    let _renewal_task = (!ctx.unenrolled).then(|| {
        AbortOnDrop(tokio::spawn(crate::token_renewal::run(
            renewal.clone(),
            remote_cfg.clone(),
            ctx.renewal,
            ctx.renewal_connected.clone(),
        )))
    });
    // Temporary devices — the server's word on this enrollment's invitations
    // (a renewal moves a deadline), kept in `temporary.json` beside the
    // config so the goodbye at the end is told apart from a fault. Every
    // enrollment: a machine may hold invitations in several organizations.
    let _temporary_task = (!ctx.unenrolled).then(|| {
        AbortOnDrop(tokio::spawn(temporary_watch(
            cfg.server_url.clone(),
            ctx.token.clone(),
            remote_cfg.config_path().to_path_buf(),
            cfg.agent_id.clone(),
            cfg.tenant_id.clone(),
            ctx.is_primary,
            ctx.cleanup_wake().cloned(),
        )))
    });
    // FR-103 — the previous attempt was a recovery's prompt retry (see the
    // `AuthRejected` arm): a second refusal in a row waits out the ladder.
    let mut recovered_last = false;
    // FR-139 — cold-boot the persistent overlay runtime from the verified
    // signed local netmap cache BEFORE the first control-WS connect attempt,
    // so LAN direct paths, MagicDNS, and local SSH interception come up
    // immediately even when the machine starts with no WAN connectivity.
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    if !ctx.unenrolled && !ctx.retired.load(Ordering::SeqCst) && !*shutdown.borrow() {
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        let _ = crate::overlay::seed_from_cache(
            &cfg,
            &remote_cfg,
            ctx.token.clone(),
            overlay_view_tx.clone(),
            derp_ticket_slot.clone(),
            crate::ssh::SessionServices {
                power_activity: Some(crate::power::shared_activity().clone()),
                asker: crate::ssh::Asker::Here {
                    broker: consent_broker.clone(),
                    indicator: indicator.clone(),
                },
                activity: crate::ssh::ActivitySink::new(&cfg, closed_tx.clone()),
                lifecycle: Some(crate::ssh::ActivitySink::always(closed_tx)),
            },
        )
        .await;
        if ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
            crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
            table.close_all(ConnExit::Shutdown.label()).await;
            close_side(&mut side, ConnExit::Shutdown.label()).await;
            return Ok(());
        }
    }
    loop {
        if *shutdown.borrow() || ctx.retired.load(Ordering::SeqCst) {
            info!("shutdown signalled; exiting signaling loop");
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            if ctx.retired.load(Ordering::SeqCst) {
                crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
            }
            table.close_all(ConnExit::Shutdown.label()).await;
            close_side(&mut side, ConnExit::Shutdown.label()).await;
            return Ok(());
        }

        // #2221 — how long this attempt runs decides whether its drop
        // restarts the ladder (see `ladder_after_drop`).
        let attempt_started = std::time::Instant::now();
        let attempt = connect_once(
            &ctx,
            &cfg,
            &remote_cfg,
            encoder_preference,
            shutdown.clone(),
            indicator.clone(),
            consent_broker.clone(),
            connected.clone(),
            overlay_view_tx.clone(),
            rtt_sample_slot.clone(),
            derp_ticket_slot.clone(),
            tunnel_hub.clone(),
            &mut slowness_cycles,
            &mut delegation,
            &mut kill_rx,
            &mut consent_rx,
            &tunnel_reap_tx,
            &mut tunnel_reap_rx,
            &quic_setup_tx,
            &mut quic_setup_rx,
            &idle_tx,
            &mut idle_rx,
            &carrier_ready_tx,
            &mut carrier_ready_rx,
            &mut table,
            &mut side,
        )
        .await;
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        crate::overlay::note_control_detached(&cfg.org_runtime_key());
        // FR-130 — an exit that skipped its arm (a `?`) strands no session.
        table.close_stranded().await;
        if !matches!(attempt, Err(ConnectError::AuthRejected)) {
            recovered_last = false;
        }
        match attempt {
            Ok(()) => {
                info!("signaling connection closed cleanly, reconnecting");
                backoff = Duration::from_secs(1);
                slowness_cycles = 0;
                if auth_failures > 0 {
                    info!(
                        prior_auth_failures = auth_failures,
                        "auth recovered; clearing attention sentinel"
                    );
                    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                    crate::overlay_cache::unsuspend_cache(
                        remote_cfg.config_path(),
                        &cfg.org_runtime_key(),
                    );
                    // Multi-org P1: sentinels are primary-owned (no per-org
                    // files) — a secondary's recovery must not clear one.
                    if ctx.is_primary {
                        notify::clear_attention();
                    }
                    auth_failures = 0;
                }
            }
            Err(ConnectError::AuthRejected) => {
                // FR-139 — persist auth-suspension marker without deleting the
                // cache file AND stop any already-seeded overlay runtime + clear
                // its p2pctl directory while the server refuses our token.
                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                {
                    let org_key = cfg.org_runtime_key();
                    crate::overlay_cache::suspend_cache(remote_cfg.config_path(), &org_key);
                    crate::overlay::drop_runtime_slot(&org_key);
                }
                // FR-130 — a refused token: the device's credential is gone,
                // so the sessions it kept go with it.
                table.close_all("token_refused").await;
                // FR-103 — before the ladder: a newer token in the config file
                // (re-enrolled while this ran), else a renewal, which the
                // server grants up to 90 days past expiry. Either puts a
                // different token in use, worth ONE prompt retry; a refusal
                // right after a recovery waits out the ladder, so a server
                // that renews a token its socket then refuses cannot spin
                // this loop.
                if !recovered_last
                    && crate::token_renewal::recover(&renewal, &remote_cfg, ctx.renewal).await
                {
                    recovered_last = true;
                    tokio::select! {
                        _ = serving_delegated(tokio::time::sleep(Duration::from_secs(1)), &mut side) => {},
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                close_side(&mut side, ConnExit::Shutdown.label()).await;
                                return Ok(());
                            }
                        },
                    }
                    continue;
                }
                recovered_last = false;
                auth_failures = auth_failures.saturating_add(1);
                let auth_backoff = auth_backoff_for(auth_failures);
                warn!(
                    consecutive = auth_failures,
                    retry_in_secs = auth_backoff.as_secs(),
                    "agent token rejected; will retry — re-enrollment may be required"
                );
                // If this enrollment is a temporary invitation (whether its deadline
                // already passed OR it was revoked offline while `access_until_ms`
                // is still in the future), the server reaped the temporary agent
                // row and answers HTTP 401 instead of `rc:goodbye`. Run bounded
                // self-auth confirmation (`/self/temporary` + `/self/renew`) and
                // retire the guest grant cleanly on definitive 401 instead of
                // dialing forever.
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let live_token = {
                    let tok = ctx.token.get();
                    if tok.trim().is_empty() {
                        cfg.agent_token.clone()
                    } else {
                        tok
                    }
                };
                let temporary_marker = meshharbor_node_core::device_invite::marker_for(
                    remote_cfg.config_path(),
                    &cfg.agent_id,
                    ctx.is_primary,
                );
                let known_unpromoted_history = temporary_marker.is_none()
                    && !cfg.agent_id.is_empty()
                    && meshharbor_node_core::device_invite::read_history(remote_cfg.config_path())
                        .into_iter()
                        .any(|h| h.agent_id == cfg.agent_id && !h.promoted_permanent);
                let history_expired = auth_failures >= 3
                    && temporary_marker.is_none()
                    && meshharbor_node_core::device_invite::is_known_expired_invite_agent(
                        remote_cfg.config_path(),
                        &cfg.agent_id,
                        now_ms,
                    );
                let local_temporary_candidate = should_confirm_temporary_on_auth_rejected(
                    auth_failures,
                    temporary_marker.as_ref(),
                    known_unpromoted_history,
                ) || should_reap_expired_temporary_on_auth_rejected(
                    auth_failures,
                    temporary_marker.as_ref(),
                    now_ms,
                ) || history_expired;
                // Authoritatively verify with the server before retiring: a
                // renewed or promoted enrollment must NEVER be deleted based on
                // stale local evidence or a transient socket-level 401.
                let confirmed_reaped = if local_temporary_candidate {
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        meshharbor_node_core::device_invite::probe_self_auth(
                            &cfg.server_url,
                            &live_token,
                        ),
                    )
                    .await
                    {
                        Ok(meshharbor_node_core::device_invite::SelfAuthProbe::Rejected401) => {
                            true
                        }
                        Ok(meshharbor_node_core::device_invite::SelfAuthProbe::Temporary(live)) => {
                            let _ = meshharbor_node_core::device_invite::write_marker_for(
                                remote_cfg.config_path(),
                                &cfg.agent_id,
                                ctx.is_primary,
                                Some(&live),
                            );
                            false
                        }
                        Ok(meshharbor_node_core::device_invite::SelfAuthProbe::Permanent) => {
                            meshharbor_node_core::device_invite::mark_history_promoted(
                                remote_cfg.config_path(),
                                &cfg.agent_id,
                            );
                            let _ = meshharbor_node_core::device_invite::write_marker_for(
                                remote_cfg.config_path(),
                                &cfg.agent_id,
                                ctx.is_primary,
                                None,
                            );
                            false
                        }
                        Ok(meshharbor_node_core::device_invite::SelfAuthProbe::Indeterminate)
                        | Err(_) => false,
                    }
                } else {
                    false
                };
                if confirmed_reaped {
                    // Atomically compare the exact `(agent_id, agent_token)` under
                    // the cross-process config lock BEFORE removing or dropping
                    // runtime slots, so a concurrent re-enroll or token rotation
                    // is never clobbered.
                    use meshharbor_node_core::device_invite::LocalEnd;
                    match meshharbor_node_core::device_invite::end_enrollment_locally_matching_token(
                        remote_cfg.config_path(),
                        &cfg.agent_id,
                        &live_token,
                    ) {
                        Ok(LocalEnd::NotFound) => {
                            warn!(
                                org = %ctx.label,
                                "temporary device: on-disk credential changed before local retirement; preserving config"
                            );
                        }
                        Ok(done) => {
                            connected.store(false, Ordering::SeqCst);
                            let _ = overlay_view_tx.send(tunnel_core::localapi::OverlayView::default());
                            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                            {
                                let org_key = cfg.org_runtime_key();
                                crate::overlay_cache::delete_cache(
                                    remote_cfg.config_path(),
                                    &org_key,
                                );
                                crate::overlay::drop_runtime_slot(&org_key);
                                crate::overlay::release_org(&org_key);
                            }
                            if !ctx.is_primary {
                                info!(
                                    org = %ctx.label,
                                    ?done,
                                    "temporary device: enrollment rejected (401); removed locally"
                                );
                                close_side(&mut side, "loop_ended").await;
                                return Err(InvitationEnded {
                                    label: ctx.label.clone(),
                                }
                                .into());
                            }
                            match done {
                                LocalEnd::Promoted { label } => {
                                    notify::clear_attention();
                                    crate::purge_exit_routes();
                                    let code = temporary_primary_end_exit_code(ctx.supervision, true);
                                    info!(
                                        %label,
                                        exit_code = code,
                                        "temporary device: enrollment rejected (401); restarting with next enrollment as primary"
                                    );
                                    std::process::exit(code);
                                }
                                other => {
                                    notify::clear_attention();
                                    crate::purge_exit_routes();
                                    let code = temporary_primary_end_exit_code(ctx.supervision, false);
                                    info!(
                                        ?other,
                                        exit_code = code,
                                        "temporary device: enrollment rejected (401); restarting into standby"
                                    );
                                    std::process::exit(code);
                                }
                            }
                        }
                        Err(e) => {
                            // Never clobber the entire multi-org config on a
                            // write error; preserve config and fall through.
                            warn!(
                                org = %ctx.label,
                                error = %e,
                                "temporary device: could not retire rejected enrollment; preserving config"
                            );
                        }
                    }
                }
                // MeshHarbor v7.18 — Guest device permanently rejected (HTTP 401
                // on both WS upgrade >= 3 times and self-auth probe): retire to
                // quiet standby (`guest_revoked = true`) so a super-admin-deleted
                // Guest device does NOT immediately respawn in an infinite loop.
                if !confirmed_reaped
                    && ctx.is_primary
                    && cfg.guest_enrollment
                    && auth_failures >= 3
                    && !ctx.retired.load(Ordering::SeqCst)
                {
                    let confirmed_guest_revoked = matches!(
                        tokio::time::timeout(
                            Duration::from_secs(10),
                            meshharbor_node_core::device_invite::probe_self_auth(
                                &cfg.server_url,
                                &live_token,
                            ),
                        )
                        .await,
                        Ok(meshharbor_node_core::device_invite::SelfAuthProbe::Rejected401)
                    );
                    if confirmed_guest_revoked {
                        use crate::guest_enroll::GuestRetireOutcome;
                        match crate::guest_enroll::retire_revoked_guest_locally(
                            remote_cfg.config_path(),
                            &cfg.agent_id,
                            &live_token,
                        ) {
                            Ok(GuestRetireOutcome::AlreadyChanged) => {
                                info!(
                                    "guest device: on-disk credential changed before revocation retirement; preserving config"
                                );
                            }
                            Ok(done) => {
                                connected.store(false, Ordering::SeqCst);
                                let _ = overlay_view_tx
                                    .send(tunnel_core::localapi::OverlayView::default());
                                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                                {
                                    let org_key = cfg.org_runtime_key();
                                    crate::overlay_cache::delete_cache(
                                        remote_cfg.config_path(),
                                        &org_key,
                                    );
                                    crate::overlay::drop_runtime_slot(&org_key);
                                    crate::overlay::release_org(&org_key);
                                }
                                notify::clear_attention();
                                crate::purge_exit_routes();
                                let _ = crate::kwg_fastlane::shutdown_active_supervisor().await;
                                let promoted =
                                    matches!(done, GuestRetireOutcome::Promoted { .. });
                                let code =
                                    temporary_primary_end_exit_code(ctx.supervision, promoted);
                                info!(
                                    ?done,
                                    exit_code = code,
                                    "guest device: enrollment permanently rejected (401); retired to quiet standby (guest_revoked=true)"
                                );
                                std::process::exit(code);
                            }
                            Err(e) => {
                                warn!(
                                    error = %e,
                                    "guest device: failed to retire revoked guest enrollment; preserving config"
                                );
                            }
                        }
                    }
                }
                // On fatal/persistent 401 (`>= 3`), release the overlay adapter/netstack
                // surface and clear the published view so the host does not hold stale
                // overlay state while awaiting re-authentication.
                if auth_failures >= 3 {
                    let _ = overlay_view_tx.send(tunnel_core::localapi::OverlayView::default());
                    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                    {
                        let org_key = cfg.org_runtime_key();
                        crate::overlay::release_org(&org_key);
                    }
                }
                // Raise the attention sentinel after the third
                // consecutive 401 — by then a transient server-side
                // JWT-cache miss has had time to recover and the
                // operator genuinely needs to act. Multi-org P1: the
                // sentinel is primary-only; a secondary org's auth death
                // is surfaced via the LocalAPI `OrgStatus` + logs.
                if auth_failures == 3
                    && ctx.is_primary
                    && temporary_marker.is_none()
                    && !cfg.guest_enrollment
                    && !ctx.retired.load(Ordering::SeqCst)
                {
                    let still_current_disk = crate::config::read_if_present(
                        &remote_cfg.config_path().to_path_buf(),
                    )
                    .is_none_or(|disk_cfg| {
                        !disk_cfg.is_standby() && disk_cfg.agent_id == cfg.agent_id
                    });
                    let active_match = if still_current_disk {
                        resolve_active_profile_id_for_agent(
                            remote_cfg.config_path(),
                            &cfg.server_url,
                            &cfg.tenant_id,
                            &cfg.agent_id,
                        )
                    } else {
                        ActiveProfileMatch::ActiveBelongsToOtherProfile
                    };
                    if let ActiveProfileMatch::Matched(ref profile_id) = active_match {
                        let _ = meshharbor_node_core::profiles::mark_profile_reauth_required(
                            remote_cfg.config_path(),
                            Some(profile_id.as_str()),
                        );
                    }
                    if !matches!(active_match, ActiveProfileMatch::ActiveBelongsToOtherProfile) {
                        let msg = "MeshHarbor agent: re-enrollment required.\n\n\
                                  The server is rejecting this agent's token. \
                                  Either the device was removed or re-enrolled \
                                  elsewhere, or its token expired and could not \
                                  be renewed. Run:\n\n\
                                  \tmeshharbord re-enroll --token <new-jwt>\n\n\
                                  with a fresh enrollment JWT from the admin UI \
                                  to restore service.";
                        match notify::raise_attention_with_reason(notify::REASON_AUTH, msg) {
                            Ok(path) => warn!(
                                path = %path.display(),
                                "wrote needs-attention sentinel"
                            ),
                            Err(e) => warn!(error = %e, "failed to write needs-attention sentinel"),
                        }
                    }
                }
                tokio::select! {
                    _ = serving_delegated(tokio::time::sleep(auth_backoff), &mut side) => {},
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            close_side(&mut side, ConnExit::Shutdown.label()).await;
                            return Ok(());
                        }
                    },
                }
            }
            Err(ConnectError::FatalGoodbye {
                reason,
                message,
                session_token,
            }) => {
                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                {
                    let org_key = cfg.org_runtime_key();
                    crate::overlay_cache::delete_cache(remote_cfg.config_path(), &org_key);
                    crate::overlay::drop_runtime_slot(&org_key);
                }
                // Multi-org P1: a SECONDARY org's goodbye (row deleted /
                // policy refused in THAT org) terminates only its own loop.
                // No sentinel (primary-owned), no exit-route purge (the
                // primary's overlay owns those routes), no process exit —
                // the supervisor in `run_cmd` records the terminal error
                // for the LocalAPI `OrgStatus`.
                //
                // P1.2: Use the immutable token that authenticated THIS WS
                // connection — NEVER re-read mutable `ctx.token.get()`, which
                // may already hold a replacement credential installed on disk.
                let live_token = if session_token.is_empty() {
                    cfg.agent_token.clone()
                } else {
                    session_token
                };
                if !ctx.is_primary
                    && meshharbor_node_core::device_invite::marker_for(
                        remote_cfg.config_path(),
                        &cfg.agent_id,
                        false,
                    )
                    .is_some()
                {
                    // A temporary enrollment's planned end: only retire this
                    // exact credential under the config lock so a concurrent
                    // re-enrollment or token rotation is never clobbered.
                    match meshharbor_node_core::device_invite::retire_matching_enrollment_locally(
                        remote_cfg.config_path(),
                        &cfg.agent_id,
                        &cfg.server_url,
                        &live_token,
                    ) {
                        Ok(done) => info!(org = %ctx.label, ?done, ?reason,
                            "temporary device: this organization's access ended"),
                        Err(e) => warn!(org = %ctx.label, error = %e,
                            "temporary device: could not remove the ended enrollment"),
                    }
                    let _ = (reason, message);
                    close_side(&mut side, "loop_ended").await;
                    return Err(InvitationEnded {
                        label: ctx.label.clone(),
                    }
                    .into());
                }
                if !ctx.is_primary {
                    // #1750 — the ONE line this org gets per start; the
                    // goodbye arm and the supervisor stay at DEBUG for it.
                    let gone = SecondaryGoodbye {
                        label: ctx.label.clone(),
                        reason,
                        message,
                    };
                    warn!(
                        org = %ctx.label,
                        "{gone} — stopping this org's loop (other orgs unaffected)"
                    );
                    close_side(&mut side, "loop_ended").await;
                    return Err(gone.into());
                }
                // Coordinate with any in-flight LocalAPI `LeaveInvite` RPC: the
                // server sends `Goodbye` before replying to `POST /leave`, so
                // wait briefly for the RPC to finish and flush its reply onto
                // the LocalAPI pipe/socket before this process exits.
                crate::localapi_state::wait_for_inflight_leave_rpc(Duration::from_millis(1500))
                    .await;
                // Temporary devices: the server removing a temporary device
                // is the planned end of its access (the deadline, a
                // revocation, a leave) — not a fault for anyone to fix.
                // Retire ONLY if disk still holds this exact credential under
                // the config lock (never overwrite a newer enrollment with a
                // stale in-memory `cfg`), then exit with the supervisor-aware
                // restart code.
                if meshharbor_node_core::device_invite::marker_for(
                    remote_cfg.config_path(),
                    &cfg.agent_id,
                    true,
                )
                .is_some()
                {
                    use meshharbor_node_core::device_invite::LocalEnd;
                    let done =
                        meshharbor_node_core::device_invite::retire_matching_enrollment_locally(
                            remote_cfg.config_path(),
                            &cfg.agent_id,
                            &cfg.server_url,
                            &live_token,
                        );
                    notify::clear_attention();
                    crate::purge_exit_routes();
                    let _ = crate::kwg_fastlane::shutdown_active_supervisor().await;
                    let promoted = match &done {
                        Ok(LocalEnd::Promoted { .. }) => true,
                        Ok(LocalEnd::NotFound) => crate::config::read_if_present(
                            &remote_cfg.config_path().to_path_buf(),
                        )
                        .is_some_and(|disk_cfg| !disk_cfg.is_standby()),
                        _ => false,
                    };
                    let code = temporary_primary_end_exit_code(ctx.supervision, promoted);
                    match done {
                        Ok(LocalEnd::Promoted { label }) => {
                            info!(
                                %label,
                                ?reason,
                                exit_code = code,
                                "temporary device: this organization's access ended; restarting with the next enrollment as primary"
                            );
                        }
                        Ok(LocalEnd::NotFound) => info!(
                            ?reason,
                            promoted,
                            exit_code = code,
                            "temporary device: disk config already changed before Goodbye; preserving newer config and restarting cleanly"
                        ),
                        Ok(done) => info!(
                            ?done,
                            ?reason,
                            exit_code = code,
                            "temporary device: access ended; transitioning to standby"
                        ),
                        Err(e) => {
                            warn!(
                                error = %e,
                                "temporary device: exact-credential retirement failed on Goodbye; preserving disk config"
                            );
                        }
                    }
                    std::process::exit(code);
                }
                // Race guard: if `LeaveInvite`, `SignOutPersonal`, or a
                // concurrent re-enrollment already retired or replaced this
                // primary on disk before this `Goodbye` frame was processed,
                // DO NOT raise a fatal-goodbye sentinel or exit 7 — restart
                // cleanly via the supervisor.
                if let Some(disk_cfg) =
                    crate::config::read_if_present(&remote_cfg.config_path().to_path_buf())
                    && (disk_cfg.is_standby()
                        || disk_cfg.agent_id != cfg.agent_id
                        || disk_cfg.agent_token != live_token)
                {
                    notify::clear_attention();
                    crate::purge_exit_routes();
                    let _ = crate::kwg_fastlane::shutdown_active_supervisor().await;
                    let promoted = !disk_cfg.is_standby();
                    let code = temporary_primary_end_exit_code(ctx.supervision, promoted);
                    info!(
                        ?reason,
                        standby = disk_cfg.is_standby(),
                        exit_code = code,
                        "primary enrollment already retired or replaced locally before Goodbye; restarting cleanly"
                    );
                    std::process::exit(code);
                }
                // MeshHarbor v7.18 — Guest device deleted/revoked by a
                // super-admin: clear credentials, mark `guest_revoked = true`
                // atomically without `.prev`, and transition cleanly to quiet
                // standby instead of raising a fatal-goodbye alarm or looping.
                if cfg.guest_enrollment {
                    use crate::guest_enroll::GuestRetireOutcome;
                    let done = crate::guest_enroll::retire_revoked_guest_locally(
                        remote_cfg.config_path(),
                        &cfg.agent_id,
                        &live_token,
                    );
                    notify::clear_attention();
                    crate::purge_exit_routes();
                    let _ = crate::kwg_fastlane::shutdown_active_supervisor().await;
                    let promoted = match &done {
                        Ok(GuestRetireOutcome::Promoted { .. }) => true,
                        Ok(GuestRetireOutcome::AlreadyChanged) => crate::config::read_if_present(
                            &remote_cfg.config_path().to_path_buf(),
                        )
                        .is_some_and(|disk_cfg| !disk_cfg.is_standby()),
                        _ => false,
                    };
                    let code = temporary_primary_end_exit_code(ctx.supervision, promoted);
                    match done {
                        Ok(outcome) => info!(
                            ?outcome,
                            ?reason,
                            exit_code = code,
                            "guest device: server goodbye received; retired to quiet standby (guest_revoked=true)"
                        ),
                        Err(e) => warn!(
                            error = %e,
                            ?reason,
                            "guest device: failed to persist guest_revoked on Goodbye; preserving disk config"
                        ),
                    }
                    std::process::exit(code);
                }
                // rc.53: server told us to stop reconnecting. The
                // teardown of in-flight peers already ran in the
                // `handle_server_msg::ServerMsg::Goodbye` arm
                // (the session table + close_all_tunnel_peers) — this
                // arm only writes the operator sentinel + exits.
                // #2293 — the last line names what brings this install back:
                // systemd never restarts exit 7.
                let after =
                    crate::service::Install::detect(remote_cfg.config_path()).after_removal();
                let body = format!(
                    "MeshHarbor agent: server-side close — {reason:?}.\n\n{message}\n\n\
                     The agent will not reconnect. Re-enrol with a fresh enrollment \
                     JWT from the admin UI:\n\n\
                     \tmeshharbord re-enroll --token <new-jwt>\n\n\
                     {after}"
                );
                match notify::raise_attention_machine_aware_with_reason(
                    notify::REASON_GOODBYE,
                    &body,
                ) {
                    Ok(path) => warn!(
                        path = %path.display(),
                        ?reason,
                        "wrote needs-attention sentinel for FatalGoodbye"
                    ),
                    Err(e) => warn!(
                        error = %e,
                        ?reason,
                        "failed to write needs-attention sentinel for FatalGoodbye"
                    ),
                }
                // Exit with the documented code so the SCM
                // supervisor's rc.53 code-7 fast-alarm fires on this
                // FIRST exit (not after 8). Operator sees the
                // structured error within <1 minute.
                // P5/A2 — a fatal goodbye is a PERMANENT stop (the row is gone);
                // no restart will run the boot reconciler, so drop any exit-node
                // split-default and kernel WG fast-lane now or the host stays
                // blackholed/leaked until reboot.
                crate::purge_exit_routes();
                let _ = crate::kwg_fastlane::shutdown_active_supervisor().await;
                std::process::exit(watchdog::AGENT_DELETED_EXIT_CODE);
            }
            Err(ConnectError::KeyRotated {
                secret_base64,
                key_epoch,
            }) => {
                // FR-40 — the handler already persisted the new key (persist
                // FIRST, or a restart would bring the retired key back). Adopt
                // it here, in the one snapshot `connect_once` reads, and go
                // straight back: this is one device re-joining, not a fleet
                // event, so no stagger. `overlay::maybe_start` sees the
                // fingerprint change (it includes the public key) and rebuilds
                // the runtime; the join carries the new key + epoch.
                cfg.overlay_wg_secret_key = Some(secret_base64);
                cfg.overlay_wg_key_epoch = key_epoch;
                info!(
                    org = %ctx.label,
                    key_epoch,
                    "overlay key rotated — reconnecting under the new identity"
                );
                tokio::select! {
                    _ = serving_delegated(tokio::time::sleep(Duration::from_millis(500)), &mut side) => {},
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            close_side(&mut side, ConnExit::Shutdown.label()).await;
                            return Ok(());
                        }
                    },
                }
            }
            Err(ConnectError::ReplacedByNewer { message }) => {
                let now = std::time::Instant::now();
                // Drop events older than the rolling window BEFORE pushing
                // the new one (so escalation depends only on what's actually
                // within the window). W4(d): 30 min, not 5 — the backoff
                // ladder below reaches 15 min, and a 5 min window would have
                // emptied mid-sleep and reset a live duel back to full speed.
                recent_replacements
                    .retain(|t| now.duration_since(*t) < Duration::from_secs(30 * 60));
                recent_replacements.push(now);
                let displacements = recent_replacements.len();
                warn!(
                    %message,
                    count = displacements,
                    "server signalled this connection was replaced; staggering reconnect to break the duel"
                );

                // Legacy escalation (`ws_replaced_exit = true`): sentinel +
                // process exit at the 3rd displacement, exactly as before
                // W4(d). Off by default — see below.
                if displacements >= 3 && cfg.ws_replaced_exit.unwrap_or(false) {
                    // Multi-org P1: a secondary org's duel terminates only
                    // its own loop (see the FatalGoodbye arm's rationale).
                    if !ctx.is_primary {
                        warn!(
                            org = %ctx.label,
                            displacements,
                            "duplicate-instance duel on this org — stopping its loop \
                             (other orgs unaffected)"
                        );
                        close_side(&mut side, "loop_ended").await;
                        return Err(anyhow::anyhow!(
                            "duplicate-instance duel: displaced {displacements}× in the \
                             window — another process is using this org's agent_id ({message})",
                        ));
                    }
                    write_replaced_sentinel(&message, displacements);
                    // P5/A2 — bypasses RAII; drop any exit-node split-default so
                    // a duel-losing instance doesn't leave the host blackholed.
                    crate::purge_exit_routes();
                    std::process::exit(watchdog::AGENT_DELETED_EXIT_CODE);
                }

                // W4(d) — NO process exit by default. Field (winhost-a, every
                // VPN transition): displacement storms on TLS-inspected paths
                // are ZOMBIE half-open WSes — self-limiting once the server's
                // receive-liveness reaps them — and each exit tore down the
                // WHOLE overlay (carriers, TUN, routes) for an event that
                // needed none of it. A TRUE duplicate-instance duel (copied
                // config.toml on another machine) isn't fixed by exiting
                // either: the supervisor respawns straight back into the
                // duel. Instead the operator sentinel is raised once per
                // storm and the ladder parks the loser at 15 min; the
                // overlay keeps running on its last netmap throughout.
                if displacements == 3 && ctx.is_primary {
                    write_replaced_sentinel(&message, displacements);
                }

                // 60 s minimum — long enough that two duelling instances
                // stagger out of phase and one wins; sustained duels climb
                // the ladder instead of escalating to an exit.
                tokio::select! {
                    _ = serving_delegated(tokio::time::sleep(replaced_backoff_for(displacements)), &mut side) => {},
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            close_side(&mut side, ConnExit::Shutdown.label()).await;
                            return Ok(());
                        }
                    },
                }
                // Reset the transient backoff — the next reconnect
                // attempt is paced by the 60 s above, not by the
                // exponential ladder.
                backoff = Duration::from_secs(1);
            }
            Err(ConnectError::Transient(e)) => {
                // A5 — first failure of this outage stamps the clock the
                // reconnect-recovery update check keys off.
                let started_outage = ctx.note_ws_down();
                // #2221 — a session that lived ends with a 1 s first retry.
                // The ladder used to survive a successful reconnect, so every
                // later drop waited out the PREVIOUS outage's step (8 s in the
                // field after a pod roll; up to 60 s).
                backoff = ladder_after_drop(backoff, started_outage, attempt_started.elapsed());
                // rc.58: log the full `source()` chain alongside the
                // top-level Display — `tokio_tungstenite::Error`'s top
                // message is just "ws connect" / "ws read" without the
                // underlying TLS / DNS / ECONNREFUSED detail. Field
                // repro 2026-05-24: a flaky WSS handshake produced
                // identical-looking `error=ws connect` lines for
                // every failure mode, blocking root-cause analysis.
                let cause = error_chain(e.as_ref());
                warn!(error = %e, %cause, "signaling connect failed; backing off");
                // FR-130 — the wait serves what the last connection kept: a
                // deadline closes on time, and the person's Disconnect or the
                // idle limit ends a kept session at once. While anything is
                // kept the redial is flat (`kept_redial_wait`): a claim the
                // server has not answered by the deadline is a claim refused,
                // and the ladder's later steps are longer than the window.
                let has_kept = table.has_kept() || side_holds_any(&side);
                let wait = tokio::time::sleep(jittered_reconnect_wait(backoff, has_kept));
                tokio::pin!(wait);
                loop {
                    let kept = table.has_kept() || side_holds_any(&side);
                    tokio::select! {
                        _ = &mut wait => {
                            let cap = if kept {
                                Duration::from_secs(60)
                            } else {
                                UNKEPT_BACKOFF_MAX
                            };
                            backoff = (backoff * 2).min(cap);
                            break;
                        },
                        // netstate PR-2b — the network moved: retry NOW with a
                        // reset ladder instead of waiting out a backoff sized
                        // for the network that no longer exists.
                        _ = next_major_netchange(&mut ladder_net_rx) => {
                            info!("network changed during reconnect backoff — retrying immediately");
                            backoff = Duration::from_secs(1);
                            // New network = new throttle regime: the slowness
                            // treadmill re-earns its verdict from scratch.
                            slowness_cycles = 0;
                            break;
                        },
                        // M1 — OS wake from sleep: reset backoff ladder and
                        // retry control-WS reconnect immediately instead of
                        // sitting through a pre-sleep exponential delay.
                        Ok(()) = ladder_wake_rx.changed() => {
                            info!("OS wake detected during reconnect backoff — retrying immediately");
                            backoff = Duration::from_secs(1);
                            slowness_cycles = 0;
                            break;
                        },
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                let live_rc_ids = table.live_session_ids();
                                if !live_rc_ids.is_empty() {
                                    if let Err(e) =
                                        crate::rc_continuity::save_active_for_restart(&live_rc_ids)
                                    {
                                        warn!(%e, "fr141: failed to persist rc-continuity during backoff shutdown");
                                    }
                                    let to_ver = crate::ssh_persist::pending_update_version();
                                    table
                                        .notify_restart_before_shutdown(
                                            5_000,
                                            to_ver.as_deref(),
                                            Duration::from_millis(120),
                                        )
                                        .await;
                                }
                                table.close_all(ConnExit::Shutdown.label()).await;
                                close_side(&mut side, ConnExit::Shutdown.label()).await;
                                return Ok(());
                            }
                            break;
                        },
                        event = table.next_event() => table.serve(event).await,
                        // FR-130 P2b (B4) — and the worker's delegated side.
                        event = next_side(&mut side) => serve_side(&mut side, event).await,
                        Some((sid, end)) = device_end(&mut kill_rx, &mut idle_rx), if kept => {
                            end_in_gap(&mut table, &mut side, sid, end, &indicator).await;
                        },
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveProfileMatch {
    Matched(String),
    NoManifestOrUnbound,
    ActiveBelongsToOtherProfile,
}

fn resolve_active_profile_id_for_agent(
    config_path: &std::path::Path,
    server_url: &str,
    tenant_id: &str,
    agent_id: &str,
) -> ActiveProfileMatch {
    let Ok(manifest) = meshharbor_node_core::profiles::load_manifest_for_config(config_path) else {
        return ActiveProfileMatch::NoManifestOrUnbound;
    };
    let Some(active_id) = manifest.active_profile_id.as_deref() else {
        return ActiveProfileMatch::NoManifestOrUnbound;
    };
    let canonical_server = meshharbor_node_core::profiles::canonicalize_server_url(server_url);
    let matched = manifest
        .profiles
        .iter()
        .find(|p| p.profile_id == active_id)
        .is_some_and(|p| {
            if let Some(nid) = p.node_id.as_deref().filter(|s| !s.trim().is_empty()) {
                nid == agent_id
            } else {
                p.tenant_id == tenant_id
                    && meshharbor_node_core::profiles::canonicalize_server_url(&p.server_url)
                        == canonical_server
            }
        });
    if matched {
        ActiveProfileMatch::Matched(active_id.to_string())
    } else {
        ActiveProfileMatch::ActiveBelongsToOtherProfile
    }
}

/// FR-130 — how long the org loop waits before its next dial while it holds a
/// kept session: flat and short, whatever the ladder says.
const KEPT_REDIAL: Duration = Duration::from_secs(5);

/// FR-130 — the wait before the next dial. While a session is kept, its claim
/// must be answered before its deadline, which no reconnect moves, and the
/// ladder's later steps (16 s, 32 s, 60 s) are a large part of any window the
/// server announces: a server that is back 20 s after it went would be dialled
/// again at 31 s, and one back at 35 s only at 63 s, after a 60 s window. So
/// with something kept the wait is capped at [`KEPT_REDIAL`]; with nothing
/// kept it is the ladder's, as it always was. Only a device holding a live
/// session redials this fast, and only until that session's deadline.
fn kept_redial_wait(backoff: Duration, kept: bool) -> Duration {
    if kept {
        backoff.min(KEPT_REDIAL)
    } else {
        backoff
    }
}

/// Auth-rejection backoff ladder. Tuned for "transient server JWT
/// cache miss recovers fast; persistent revocation gets surfaced to
/// the operator without burning CPU on retry storms."
///
/// 1st failure → 30 s (server might just be deploying)
/// 2nd → 60 s
/// 3rd → 5 min (sentinel raises here too)
/// 4th and beyond → 1 hour (stable steady-state)
pub(crate) fn auth_backoff_for(consecutive_failures: u32) -> Duration {
    match consecutive_failures {
        0 | 1 => Duration::from_secs(30),
        2 => Duration::from_secs(60),
        3 => Duration::from_secs(5 * 60),
        _ => Duration::from_secs(60 * 60),
    }
}

/// Only reap a temporary enrollment on WS `AuthRejected` when BOTH:
/// 1. the server has rejected the token at least 3 consecutive times (same
///    threshold as the attention sentinel, ruling out a transient blip), AND
/// 2. every locally recorded temporary grant on that enrollment is past its
///    `access_until_ms` deadline.
pub(crate) fn should_reap_expired_temporary_on_auth_rejected(
    auth_failures: u32,
    marker: Option<&meshharbor_node_core::device_invite::TemporaryInfo>,
    now_ms: i64,
) -> bool {
    auth_failures >= 3 && marker.is_some_and(|m| m.is_expired_at(now_ms))
}

/// Run bounded self-auth confirmation (`/api/agent/self/temporary` +
/// `/api/agent/self/renew`) on HTTP 401 (`AuthRejected`) whenever a temporary
/// guest enrollment is flagged in `temporary.json` or unpromoted `invites.json`
/// history — even when its local `access_until_ms` deadline is still in the
/// future (e.g. host revoked the invite while this device was offline).
pub(crate) fn should_confirm_temporary_on_auth_rejected(
    auth_failures: u32,
    marker: Option<&meshharbor_node_core::device_invite::TemporaryInfo>,
    known_unpromoted_history: bool,
) -> bool {
    auth_failures >= 1 && (marker.is_some() || known_unpromoted_history)
}

/// W4(d) — ReplacedByNewer backoff ladder (displacements counted over a
/// 30 min rolling window). Zombie half-open WSes self-limit once the
/// server reaps them, so early rungs stay quick; a sustained TRUE duel
/// parks the loser at the 15 min cap with the operator sentinel raised —
/// it never exits the process (the overlay keeps carrying traffic on its
/// last netmap; `ws_replaced_exit = true` restores the legacy exit).
///
/// 1st/2nd → 60 s (stagger two live dialers out of phase)
/// 3rd → 2 min, 4th → 4 min, 5th → 8 min, 6th+ → 15 min
pub(crate) fn replaced_backoff_for(displacements: usize) -> Duration {
    match displacements {
        0..=2 => Duration::from_secs(60),
        3 => Duration::from_secs(120),
        4 => Duration::from_secs(240),
        5 => Duration::from_secs(480),
        _ => Duration::from_secs(900),
    }
}

/// The ReplacedByNewer operator sentinel — written once per storm (at the
/// 3rd displacement in the window), whether or not the legacy exit is on.
fn write_replaced_sentinel(message: &str, displacements: usize) {
    let body = format!(
        "MeshHarbor agent: duplicate-instance duel detected.\n\n{message}\n\n\
         This connection has been displaced {displacements} times in the current \
         window — another process (different physical host with a copy of this \
         config.toml, or a stale half-open connection through a TLS-inspecting \
         middlebox) is using the same agent_id. The agent stays up and backs \
         off; if this persists, stop the duplicate or re-enrol THIS host with \
         a fresh enrollment JWT to mint a new agent_id."
    );
    match notify::raise_attention_machine_aware_with_reason(notify::REASON_DUPLICATE, &body) {
        Ok(path) => warn!(
            path = %path.display(),
            displacements,
            "wrote needs-attention sentinel for ReplacedByNewer escalation"
        ),
        Err(e) => warn!(
            error = %e,
            "failed to write needs-attention sentinel for ReplacedByNewer escalation"
        ),
    }
}

/// #1750 — a SECONDARY org's loop ended because that org's server refuses this
/// enrollment for good (`AgentDeleted` / `PolicyRejected`).
///
/// Typed so the supervisors in `run_cmd` can tell it from a fault by
/// [`is_secondary_goodbye`] — never by the text — and log it ONCE: before, a
/// dead secondary org cost two ERRORs and a WARN on every daemon start, for a
/// machine whose primary was perfectly healthy (field: a MacBook carried three
/// such enrollments for a month). The text is also what `mh status`
/// shows for the org, so it names every way out.
///
/// Nothing here removes the enrollment: `AgentDeleted` also covers a
/// QUARANTINED row (`auth_agent::refusal_reason`), which an admin can lift, so
/// dropping the org is the owner's call.
#[derive(Debug, thiserror::Error)]
#[error(
    "server goodbye ({reason:?}): {message} — org {label:?} refuses this machine \
     (removed, quarantined or refused by policy there). Re-enroll it with \
     `meshharbord re-enroll --org {label} --token <new-jwt>`, or stop serving it: \
     `meshharbord org disable {label}` (kept; `meshharbord org enable {label}` restores it) \
     or `meshharbord org rm {label}`. Restart the daemon to apply"
)]
pub struct SecondaryGoodbye {
    pub label: String,
    pub reason: AgentCloseReason,
    pub message: String,
}

/// A temporary enrollment's planned end (its last invitation ended): the org
/// was removed from the config already, nothing for anyone to fix. What
/// `mh status` shows for it until the next start.
#[derive(Debug, thiserror::Error)]
#[error("the invitation access for org {label:?} ended; it was removed from this machine")]
pub struct InvitationEnded {
    pub label: String,
}

/// Whether an org loop ended on a [`SecondaryGoodbye`] (or a temporary
/// enrollment's planned [`InvitationEnded`]) — an outcome the loop has
/// already reported, not a fault. Sees through `anyhow::Context` layers.
pub fn is_secondary_goodbye(e: &anyhow::Error) -> bool {
    e.downcast_ref::<SecondaryGoodbye>().is_some() || e.downcast_ref::<InvitationEnded>().is_some()
}

#[derive(Debug, thiserror::Error)]
enum ConnectError {
    #[error("auth rejected")]
    AuthRejected,
    /// rc.53: server explicitly told us to stop reconnecting (row
    /// deleted, policy refused, or any unknown future-variant reason
    /// which `AgentCloseReason::Deserialize` rounds to
    /// `PolicyRejected`). The outer `run()` loop responds with a
    /// needs-attention sentinel + `process::exit(AGENT_DELETED_EXIT_CODE)`
    /// so the SCM supervisor's code-7 fast-alarm fires immediately.
    #[error("fatal goodbye: {reason:?}: {message}")]
    FatalGoodbye {
        reason: AgentCloseReason,
        message: String,
        /// Exact token that authenticated the WS session receiving `Goodbye`.
        session_token: String,
    },
    /// rc.53: server told us a newer WS connection displaced us
    /// (duplicate-instance duel). The outer loop backs off ≥60 s on
    /// the first 1-2 events (so two duelling instances stagger out
    /// of phase and one wins); escalates to fatal +
    /// process::exit(AGENT_DELETED_EXIT_CODE) on the 3rd event
    /// within a 5 min rolling window.
    #[error("replaced by newer connection: {message}")]
    ReplacedByNewer { message: String },
    /// FR-40 — the `rc:agent.key_rotate` handler minted + PERSISTED a new
    /// overlay key for this org. The outer `run()` loop adopts it in its
    /// config snapshot (the only copy `connect_once` ever reads) and
    /// reconnects at once: the overlay runtime's fingerprint includes the
    /// public key, so the reconnect rebuilds it and joins under the new
    /// identity. Carries the secret in-process only — it never crosses a
    /// socket.
    #[error("overlay key rotated (epoch {key_epoch}); reconnecting under the new identity")]
    KeyRotated {
        secret_base64: String,
        key_epoch: u32,
    },
    #[error(transparent)]
    Transient(#[from] anyhow::Error),
}

/// FR-128 — one candidate's bound when the plan has more than one: long enough for a TLS
/// handshake across a slow line (15 s timed out once on a cross-border entry whose next try took
/// 3 s), short enough that the next path is tried within half a minute.
const MANAGEMENT_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(25);

/// Whether a WebSocket dial error is an authentication/authorization refusal from the centre
/// (HTTP 401/403). Only auth rejections should terminate the management-path candidate walk and
/// record the path as reached; non-auth HTTP failures (e.g. 500/502/503/504 from an edge where
/// `/health` answered 200 but `/ws` failed) must fall through to remaining candidates without
/// calling `management_path::note_connected` or resetting direct-fallback backoff.
fn ws_dial_error_is_auth_rejection(err: &tokio_tungstenite::tungstenite::Error) -> bool {
    matches!(
        err,
        tokio_tungstenite::tungstenite::Error::Http(resp)
            if matches!(resp.status().as_u16(), 401 | 403)
    )
}

enum CandidateAttempt<T> {
    Connected(T),
    Failed(tokio_tungstenite::tungstenite::Error),
    EntryUnreachable {
        reason: String,
        err: tokio_tungstenite::tungstenite::Error,
    },
    TimedOut,
}

async fn dial_plan_candidates<T, F, Fut, N>(
    label: &str,
    order: Vec<meshharbor_node_core::management_path::Candidate>,
    last_resort: bool,
    bound: Duration,
    mut dial_one: F,
    mut on_connected: N,
) -> Result<Result<T, tokio_tungstenite::tungstenite::Error>, ()>
where
    F: FnMut(meshharbor_node_core::management_path::Candidate) -> Fut,
    Fut: std::future::Future<Output = CandidateAttempt<T>>,
    N: FnMut(meshharbor_node_core::management_path::Candidate, bool),
{
    use meshharbor_node_core::management_path as mp;
    let last_index = order.len().saturating_sub(1);
    let mut last: Result<Result<T, tokio_tungstenite::tungstenite::Error>, ()> = Err(());
    for (i, c) in order.into_iter().enumerate() {
        let has_next = i < last_index;
        match dial_one(c).await {
            CandidateAttempt::Connected(pair) => {
                let as_last_resort = last_resort && c == mp::Candidate::Direct && i == last_index;
                if as_last_resort {
                    warn!(org = %label, "management path: every entry failed; connected to the centre directly as a last resort");
                } else if c != mp::Candidate::Direct {
                    info!(org = %label, path = %c, "management path: connected to the centre through an entry");
                }
                on_connected(c, as_last_resort);
                return Ok(Ok(pair));
            }
            CandidateAttempt::Failed(e) => {
                if ws_dial_error_is_auth_rejection(&e) {
                    on_connected(c, false);
                    return Ok(Err(e));
                }
                if has_next {
                    warn!(org = %label, path = %c, error = %e, "management path: failed, trying the next");
                }
                last = Ok(Err(e));
            }
            CandidateAttempt::EntryUnreachable { reason, err } => {
                if has_next {
                    warn!(org = %label, path = %c, %reason, "management path: entry unreachable, trying the next");
                }
                last = Ok(Err(err));
            }
            CandidateAttempt::TimedOut => {
                if has_next {
                    warn!(org = %label, path = %c, secs = bound.as_secs(), "management path: timed out, trying the next");
                }
                last = Err(());
            }
        }
    }
    last
}

/// FR-128 — dial the centre along the management path (the primary org only; a secondary
/// enrollment's centre is dialed directly): each candidate of the plan in turn, the WebSocket
/// through an entry carrying the entry's attestation of this device's address. The shape is
/// `timeout(connect)`'s, so the caller's refusal handling is unchanged: the last failure, or
/// `Err(())` when the last one timed out. An HTTP auth rejection from the centre (401/403) ends
/// the walk: another path would only hear it again. Non-auth HTTP failures (e.g. 500/502/503/504)
/// continue to remaining candidates without calling `note_connected` so a broken direct edge never
/// strands the host or resets direct-fallback backoff.
async fn dial_centre(
    ctx: &OrgCtx,
    cfg: &AgentConfig,
    url: &str,
) -> Result<
    Result<
        (
            crate::ws_connect::Ws,
            tokio_tungstenite::tungstenite::http::Response<Option<Vec<u8>>>,
        ),
        tokio_tungstenite::tungstenite::Error,
    >,
    (),
> {
    use meshharbor_node_core::management_path as mp;
    if !ctx.is_primary || mp::disabled() {
        return tokio::time::timeout(WS_CONNECT_TIMEOUT, crate::ws_connect::connect(url))
            .await
            .map_err(|_| ());
    }
    let host = crate::ws_connect::host_port(url)
        .map(|(h, _)| h)
        .unwrap_or_default();
    let pushed = mp::load_effective(&host);
    let (order, last_resort) = mp::plan(
        &pushed,
        &cfg.management_entries,
        mp::last_connected().map(|(c, _)| c),
    );
    let bound = if order.len() > 1 {
        MANAGEMENT_CANDIDATE_TIMEOUT
    } else {
        WS_CONNECT_TIMEOUT
    };
    dial_plan_candidates(
        &ctx.label,
        order,
        last_resort,
        bound,
        |c| async move {
            let attempt = match c {
                mp::Candidate::Direct => {
                    tokio::time::timeout(bound, crate::ws_connect::connect(url)).await
                }
                mp::Candidate::Entry(entry) => {
                    use crate::mgmt_entry::AttestFailure;
                    let attested = match crate::mgmt_entry::request_attestation(
                        entry,
                        Duration::from_secs(5),
                    )
                    .await
                    {
                        Ok(t) => format!("{url}&entry={}", urlencode(&t)),
                        Err(AttestFailure::Refused(reason)) => {
                            // Still dial: the centre then gives this connection no address (and so
                            // no zone) rather than the entry's, which is the safe way to be wrong.
                            warn!(%entry, %reason, "management entry: no attestation; connecting without one");
                            url.to_string()
                        }
                        Err(AttestFailure::Unreachable(reason)) => {
                            let err = tokio_tungstenite::tungstenite::Error::Io(
                                std::io::Error::other(format!(
                                    "entry {entry} unreachable: {reason}"
                                )),
                            );
                            return CandidateAttempt::EntryUnreachable { reason, err };
                        }
                    };
                    tokio::time::timeout(bound, crate::ws_connect::connect_via(&attested, entry))
                        .await
                }
            };
            match attempt {
                Ok(Ok(pair)) => CandidateAttempt::Connected(pair),
                Ok(Err(e)) => CandidateAttempt::Failed(e),
                Err(_) => CandidateAttempt::TimedOut,
            }
        },
        |c, as_last_resort| mp::note_connected(&host, c, as_last_resort),
    )
    .await
}

/// Connection-scoped background driver that probes whether the centre is directly reachable while
/// this primary control socket is riding a valid management entry.
///
/// - When `retry_after()` returns `Some(delay)` (entry fallback under `direct = true`), sleeps
///   `delay` before probing and repeats on `retry_after()` until direct answers, `retry_after()`
///   returns `None` (e.g. policy flips back to `entries_only`), or the task is aborted on
///   connection exit.
/// - When `retry_after()` returns `None` (started under `direct = false`), stays parked until
///   `trigger` is notified (on a `direct: false -> true` policy transition), immediately probes
///   once, and if that probe fails continues retrying periodically on `retry_after()` for the
///   lifetime of the connection while `retry_after()` remains `Some(_)`.
/// - Both `direct_back` and `trigger` are strictly scoped to the owning connection, and the
///   spawned task is wrapped in [`AbortOnDrop`], so a slow probe from an old connection can never
///   wake or disconnect a replacement socket.
async fn run_direct_recovery_probe<R, P, PFut>(
    direct_back: Arc<tokio::sync::Notify>,
    trigger: Arc<tokio::sync::Notify>,
    mut retry_after: R,
    mut probe: P,
) where
    R: FnMut() -> Option<Duration>,
    P: FnMut() -> PFut,
    PFut: std::future::Future<Output = bool>,
{
    loop {
        let triggered_immediately = match retry_after() {
            Some(delay) => {
                tokio::select! {
                    biased;
                    _ = trigger.notified() => true,
                    _ = tokio::time::sleep(delay) => false,
                }
            }
            None => {
                trigger.notified().await;
                true
            }
        };

        // Re-check policy before probing: a `direct: false` update may have arrived while
        // sleeping or racing with the trigger.
        if retry_after().is_none() {
            continue;
        }

        if probe().await {
            // Re-check policy after the async probe completes so we never wake the live entry
            // socket if policy flipped back to `entries_only` while the probe was in flight.
            if retry_after().is_some() {
                if triggered_immediately {
                    info!("management path: direct path answers after policy update");
                } else {
                    info!("management path: direct path to centre answers again");
                }
                direct_back.notify_one();
            }
        } else if triggered_immediately {
            info!(
                "management path: direct path newly allowed but currently unreachable; \
                 staying on active entry and retrying periodically"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_once(
    ctx: &OrgCtx,
    cfg: &AgentConfig,
    // Remote config — the live `exec_enabled` and the persist path.
    remote_cfg: &crate::remote_config::RemoteConfigServices,
    encoder_preference: crate::encode::EncoderPreference,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    indicator: ViewerIndicator,
    consent_broker: crate::consent::ConsentBroker,
    connected: Arc<AtomicBool>,
    overlay_view_tx: tokio::sync::watch::Sender<OverlayView>,
    // B1 — this connection publishes its downgraded overlay event sender
    // here (the RTT prober bridge reads it).
    rtt_sample_slot: RttSampleSlot,
    // rc.307 (B) — process-scope DERP admission-ticket cache (see run()).
    derp_ticket_slot: crate::relay_probe::DerpTicketSlot,
    tunnel_hub: crate::tunnel::client_mgr::TunnelClientHub,
    // Slowness-cycle treadmill counter (see [`WS_SLOWNESS_TREADMILL_CAP`]) —
    // lives in `run`'s loop so it spans reconnects; reset on a clean close
    // and on a netstate Major (new network = new regime).
    slowness_cycles: &mut u32,
    // FR-43 P2b — this process's part in delegation: the daemon's channel, the
    // worker's two ends, or neither.
    delegation: &mut crate::delegate::Delegation,
    // Overlay "Disconnect" → session ObjectId to tear down. Borrowed
    // (not owned) so the same receiver survives across reconnects.
    kill_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
    // FR-27 — Approve/Deny from a NATIVE consent panel.
    consent_rx: &mut mpsc::Receiver<(String, bool)>,
    // #1754 — the tunnel-peer reap channel: the sender every new tunnel
    // peer gets a clone of, and the receiver the reap arm drains. Both
    // borrowed from `run` so they span reconnects (see the channel's doc).
    tunnel_reap_tx: &crate::tunnel::reap::ReapSender,
    tunnel_reap_rx: &mut mpsc::Receiver<crate::tunnel::reap::TunnelReap>,
    // #1761 — the QUIC-setup outcome channel: the sender each spawned
    // TURN-relayed setup reports on, and the receiver the outcome arm
    // drains. Both borrowed from `run` so they span reconnects.
    quic_setup_tx: &crate::tunnel::quic_setup::QuicSetupSender,
    quic_setup_rx: &mut crate::tunnel::quic_setup::QuicSetupReceiver,
    // FR-101 P4b-2 — the idle-limit channel: the sender each live session's
    // watcher gets a clone of, and the receiver the device-end arm drains
    // beside `kill_rx`. Both borrowed from `run` so they span reconnects.
    idle_tx: &mpsc::Sender<meshharbor_id::ObjectId>,
    idle_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
    // FR-102 P9d — handed (cloned) to every live session's peer so its carrier
    // observation can signal this loop, and the receiver the `carrier_ready_rx`
    // arm drains. Both borrowed from `run` so they span reconnects (see the
    // channel's doc).
    carrier_ready_tx: &mpsc::Sender<meshharbor_id::ObjectId>,
    carrier_ready_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
    // FR-130 P2a — the org's sessions, borrowed from `run` so a kept one
    // outlives this connection. Every exit below detaches or closes them.
    peers: &mut SessionTable,
    // FR-130 P2b (B1) — on a GUI worker, the delegated sessions the daemon
    // will claim. Borrowed from `run` so they outlive the worker's own
    // connection.
    side: &mut Option<DelegatedSide>,
) -> Result<(), ConnectError> {
    // S6 — `tid` is the tenant-affinity key the server-front LB hashes
    // on, co-locating this agent's WS with its tenant's controllers on
    // one pod (the rc-hub is pod-local). Server validates it against
    // the JWT's tenant claim; pre-S6 servers just ignore the param.
    // FR-103 — the token as of THIS connect, never the startup copy.
    // P1.2 — captured once per connection and threaded into FatalGoodbye so
    // retirement compares against the exact token this socket authenticated with.
    let token = ctx.token.get();
    // P1.8 — reset live post-connect netmap readiness on connect AND on every
    // exit of this connection so AccessReady never trusts a stale cached IP.
    let _live_netmap_guard = LiveNetmapResetGuard::enter(ctx.live_netmap_applied.clone());
    if ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
        return Ok(());
    }
    let url = format!(
        "{}?token={}&role=agent&tid={}",
        cfg.ws_url(),
        urlencode(&token),
        urlencode(&cfg.tenant_id)
    );
    // Log the endpoint WITHOUT the token: the URL carries the long-lived agent
    // JWT (a 1-year credential), and this line lands in the rolling log a user
    // might paste into a chat / issue (field 2026-07-25 — a controller shared a
    // log with the full token in it). The token itself never adds diagnostic
    // value here; `{server}/ws (role=agent)` is enough to see WHERE we dial.
    if ctx.unenrolled {
        info!("unenrolled GUI worker: control connection is a loopback sink (FR-43 P3)");
    } else {
        info!(server = %cfg.ws_url(), "connecting to signaling server (role=agent)");
    }

    // rc.58: wrap `connect_async` in a hard timeout. A hung TLS
    // handshake (rustls refusing renegotiation against an LB that
    // requests it mid-stream is one observed mode) would otherwise
    // sit here indefinitely, never giving the outer backoff loop a
    // chance to fire. The timeout becomes another `Transient` so the
    // backoff handles it like any other connection failure.
    // #2187 — the server's address comes from `ctl_dns`: a name resolved
    // before never waits on a resolver that has stopped answering (an exit
    // whose DNS died kept a dropped control WS from ever reconnecting).
    let mut ws = if ctx.unenrolled {
        local_control_sink()
            .await
            .map_err(|e| ConnectError::Transient(e.context("loopback control sink")))?
    } else {
        // FR-130 — the dial (FR-128's ladder of paths to the centre
        // included) serves what the last connection kept meanwhile.
        let dial = dial_centre(ctx, cfg, &url);
        let dial_res = {
            let mut dial_shutdown = shutdown.clone();
            tokio::select! {
                res = serving_kept(dial, peers, side, kill_rx, idle_rx, &indicator) => Some(res),
                _ = wait_shutdown(&mut dial_shutdown) => None,
            }
        };
        let Some(dial_res) = dial_res else {
            return Ok(());
        };
        let (ws, response) = match dial_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    if let tokio_tungstenite::tungstenite::Error::Http(ref resp) = e
                        && resp.status().as_u16() == 401
                    {
                        // #2512 — the server refuses this token: say so on the
                        // slot, so the DERP dialer and the log uploader stop
                        // spending requests it will only 401, until a new token
                        // or the next accepted upgrade.
                        if ctx.token.mark_refused(&token) {
                            info!(
                                org = %ctx.label,
                                "agent token refused; DERP dials and log uploads for this \
                                 enrollment wait until it is accepted again or replaced"
                            );
                        }
                        return Err(ConnectError::AuthRejected);
                    }
                    return Err(ConnectError::Transient(
                        anyhow::Error::new(e).context("ws connect"),
                    ));
                }
                Err(_elapsed) => {
                    return Err(ConnectError::Transient(anyhow::anyhow!(
                        "ws connect timed out after {}s",
                        WS_CONNECT_TIMEOUT.as_secs()
                    )));
                }
            };
        debug!(status = ?response.status(), "ws upgrade complete");
        ws
    };

    // rc.58: now that the WS handshake is done, flip the watchdog's
    // `signaling` pump on for the lifetime of this connection. The
    // RAII guard ensures EVERY return path (Ok, ?-propagated Err,
    // explicit `return Err(...)`) also flips it back off, so the next
    // backoff-reconnect cycle isn't counted against the 90 s stall
    // threshold. See the type-level comment on `SignalingPumpGuard`.
    let _pump_guard = SignalingPumpGuard::activate(ctx.pump);
    // #2551 — the setup below awaits too (the hello, the overlay start) while
    // the pump already counts: name it, so a stall here is not blamed on the
    // select loop. Dropped where the loop starts; its arms name their own.
    let setup_stage = watchdog::enter(ctx.pump, "setup");
    if ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
        return Ok(());
    }
    // Unification P1 — mark the daemon connected for the LocalAPI; the guard
    // clears it on every return path (like `_pump_guard`). Sentinel clearing
    // is primary-only (see `ConnectedGuard::mark`).
    let _connected_guard = ConnectedGuard::mark(connected, ctx.is_primary);

    // Fleet RPC — teach the redactor THIS org's agent token before any exec
    // can run. Registered per-org (the registry is process-wide) so a command
    // asked for by org A can never leak org B's token in its output.
    // FR-43 P3 — an unenrolled worker has no token, and no server accepted one.
    if !ctx.unenrolled {
        crate::exec::register_secret(&token);
        // FR-103 — the server accepted this token: the renewal task looks now.
        ctx.renewal_connected.notify_one();
        // #2512 — and the loops that held their requests on its refusal resume.
        if ctx.token.mark_accepted(&token) {
            info!(
                org = %ctx.label,
                "agent token accepted again; DERP dials and log uploads resume"
            );
        }
    }

    // Say hello.
    // FR-130 — the switch, read once for this connection: with it on, the
    // hello says `rc-resume` and claims what the last connection kept (P2b:
    // including a supervised Mac daemon's keepable delegated sessions). An
    // unenrolled worker speaks to no server at all.
    let survive = crate::session_table::connection_keeps(
        crate::session_table::survive_enabled() && !ctx.unenrolled,
        delegation.host().is_some(),
    );
    let kept_sessions = peers.begin_connection(survive).await;
    let default_route_vpn_initial = crate::egress_probe::default_route_vpn();
    let mut hello_caps = stub_caps(
        cfg.overlay_multi_org,
        ctx.is_primary,
        crate::mgmt_entry::allowed_port(cfg).is_some(),
        default_route_vpn_initial,
        ctx.cleanup_wake().is_some(),
    );
    crate::session_table::apply_resume_word(&mut hello_caps.rpc, survive);
    // FR-94 — `exec-system` on exactly the connection of the device this
    // machine's SYSTEM service is anchored for, and the heartbeat re-announces
    // when that changes (an anchor written or removed while connected).
    let mut last_announced_exec_system = crate::exec_service::advertised_for(&cfg.agent_id);
    crate::exec_service::apply_word(&mut hello_caps.rpc, last_announced_exec_system);
    // FR-105 — `ssh-system` the same way: the service serves SSH for exactly
    // this device, and the person's `ssh_enabled` has this worker carry its
    // port.
    let mut last_announced_ssh_system =
        crate::ssh_service::advertised_for(&cfg.agent_id, cfg.ssh_enabled);
    crate::ssh_service::apply_word(&mut hello_caps.rpc, last_announced_ssh_system);
    // FR-85 P1e-mac — a supervised Mac's hello already knows what its attached
    // worker can record. Saying the root daemon's own list (nothing) would
    // strip RECORD for the 30 s until the first heartbeat corrects it, after
    // every reconnect. Primary org only, like the heartbeat.
    if ctx.is_primary
        && let Some(record) = delegation.host().and_then(|d| d.effective_record())
    {
        hello_caps.record = record;
    }
    // FR-85 P3b — what the hello told the server about remote recording, so
    // the heartbeat re-announces the moment the owner's gate changes it.
    let mut last_announced_record: Vec<String> = hello_caps.record.clone();
    // FR-92 — and whether the hello advertised keep-busy, so a flipped
    // `keep_busy_enabled` reaches the server within a beat.
    let mut last_announced_keep_busy = hello_caps.input.iter().any(|w| w == "keep-busy");
    // FR-97 P4a — and whether it advertised the real Ctrl+Alt+Del, so a
    // policy a GPO refresh changes reaches the server within a beat, instead
    // of a viewer sending a sequence the host may no longer send.
    let mut last_announced_sas = hello_caps.input.iter().any(|w| w == "sas");
    // FR-93 P2b — and the desktop brief it carried, so a login, a logout or
    // the greeter reaches the server within a beat.
    let mut last_announced_desktop = hello_caps.desktop.clone();
    // FR-99 P1b — and the privacy words it carried, read off the hello itself
    // so a switch flipped since `stub_caps` ran is still news on the next beat.
    let mut last_announced_privacy = privacy_words_in(&hello_caps.rpc);
    // FR-101 P2b — and the owner's session-policy floor it carried, likewise.
    let mut last_announced_session_policy = hello_caps.session_policy;
    let mut last_announced_relay_server = hello_caps.rpc.iter().any(|word| word == "relay-server");
    // FR-142 — the bridge arms a moment after the listener (it needs the
    // primary org's `/derp` mux), so the hello often says no; the beat must
    // carry the change or the server never offers the bridge at all.
    let mut last_announced_relay_derp = hello_caps.rpc.iter().any(|word| word == "org-relay-derp");
    let mut last_announced_mgmt_entry_port = hello_caps.management_entry_port;
    let mut last_announced_default_route_vpn = hello_caps.default_route_vpn;
    // A session's verdict on the software VP9 4:4:4 cell, as the hello carried it.
    let mut last_announced_sw = hello_caps
        .video_cells
        .iter()
        .find(|c| c.codec == "vp9" && c.backend == "libvpx")
        .and_then(|c| c.sustain_fps);
    // FR-43 P3 — an unenrolled worker introduces itself to nobody: there is no
    // device row for it, and building the hello would mint keys (the peer-auth
    // device key, the SSH host key) for an identity that does not exist.
    if !ctx.unenrolled {
        let (arch, arch_emulated) = crate::arch::native();
        let hello = ClientMsg::AgentHello {
            machine_name: if ctx.is_primary {
                remote_cfg
                    .names
                    .snapshot()
                    .map(|s| s.0)
                    .unwrap_or_else(|| cfg.machine_name.clone())
            } else {
                cfg.machine_name.clone()
            },
            os: detect_os(),
            // FR-97 P0d — the hardware's architecture, not this build's.
            arch,
            arch_emulated,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            displays: stub_displays(),
            caps: Box::new(hello_caps),
            // Tunnel mesh subnet-router: advertise the CIDRs this host offers to
            // route — explicit `advertise_routes` config unioned with auto-detected
            // local subnets. Admin-gated server-side (untrusted until an admin
            // approves them into this agent's `routes`).
            advertised_routes: crate::subnet_detect::local_advertised_routes(cfg),
            // Multi-region relay PoPs: advertise the probe capability so the
            // server may push `rc:relay.regions` (it never sends the variant to
            // an agent that didn't flag it — our deserializer would error).
            supports_relay_regions: crate::relay_probe::probing_enabled(),
            // P6 — publish the host key's PUBLIC half so a caller can verify what
            // it dialled. Empty here is meaningful ("this device cannot prove
            // itself"), never "trust anything".
            ssh_host_pubkey: ssh_host_pubkey_for(cfg),
            // FR-90 P3-3a — the vault key's public half, made on this first ask
            // and held in memory for the life of the process: the primary
            // enrollment's connection only, and only while the owner's
            // `vault_enabled` is on.
            // FR-100 P1a — THIS enrollment's device key, on every org's
            // connection (one key per org, never shared): made on the first
            // hello, kept beside the config, and offered only once it is on disk.
            peer_auth_key: crate::peer_auth::hello_key(remote_cfg.config_path(), &cfg.tenant_id),
            // FR-130 — the sessions kept through the last socket's loss, claimed
            // back. Empty unless the switch is on and a window was announced.
            kept_sessions,
        };
        // FR-130 P2a-2 (L8) — the send can take `WS_SEND_TIMEOUT`, and what the
        // last connection kept is served meanwhile: its deadlines, its ends.
        serving_kept(
            send_msg(&mut ws, &hello),
            peers,
            side,
            kill_rx,
            idle_rx,
            &indicator,
        )
        .await
        .context("sending hello")?;
        // rc.58: explicit tick on hello — the 25 s keepalive timer hasn't
        // fired yet, and a slow first server response (no inbound frame
        // for 30+ s) would otherwise leave the pump's `last_tick` at the
        // gate-activation instant. Belt-and-suspenders: the gate already
        // reset the timer, so this only matters when the server stalls
        // immediately after upgrade.
        watchdog::tick(ctx.pump);
        info!("rc:agent.hello sent");
        // FR-138 — fire non-blocking physical-path egress probe on connect.
        if ctx.is_primary {
            crate::egress_probe::spawn_probe(
                cfg.server_url.clone(),
                ctx.token.get(),
                cfg.management_entries.clone(),
            );
        }
        // A5 — if this connect ended a ≥1 h outage, the fleet may have shipped a
        // fix (or a forced update push) we never saw; check now, not in ≤4 h.
        ctx.note_ws_up_and_maybe_recheck_update();
    }

    // Outbound channel shared by all per-session peers. Peers push their
    // locally-gathered ICE candidates and state-change terminates here;
    // the main loop flushes them to the WS.
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<ClientMsg>(PEER_OUTBOUND_CAP);
    if ctx.is_primary && !ctx.unenrolled {
        remote_cfg
            .names
            .reconcile(cfg.clone(), ctx.token.get(), outbound_tx.clone());
    }
    // Multi-region relay probing: the server's last region push (per
    // connection) + the periodic re-prober (exits with the connection —
    // its sends fail once `outbound_rx` drops).
    let relay_regions_slot: crate::relay_probe::RegionSlot = Default::default();
    if crate::relay_probe::probing_enabled() {
        tokio::spawn(crate::relay_probe::periodic_reprobe(
            relay_regions_slot.clone(),
            outbound_tx.clone(),
        ));
    }
    // MeshHarbor #19 — the host's read-only network inventory, from the
    // primary enrollment of a single-org device only; it exits with the
    // connection, like the re-prober.
    // MeshHarbor #20 — this connection's managed-forward runner; its
    // forwards stop with the connection.
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    let managed_forward_dial = crate::overlay::managed_forward_dialer(cfg);
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let managed_forward_dial = None;
    let managed_forward_tx = crate::managed_forward::spawn_agent(
        outbound_tx.clone(),
        ctx.is_primary,
        managed_forward_dial,
    );
    let _ = crate::net_inventory::spawn_reporter(
        outbound_tx.clone(),
        ctx.is_primary && !ctx.unenrolled,
        cfg.orgs.iter().filter(|o| o.enabled).count(),
    );
    // P3b-2 PR-C: publish this connection's egress so tunnel-client flow
    // supervisors can open sessions over it; the guard clears it to `None` on
    // every exit path (like `_connected_guard`), so a supervisor holding the
    // dead egress re-waits for the next connection's sink.
    // FR-40 P1c — if the PREVIOUS session of this org ended in a key
    // rotation, say so again on this healthy socket: the copy sent on the
    // dying session can be lost (it was, in the second field run).
    let org_key = cfg.org_runtime_key();
    drain_pending_rotation_report(&org_key, &outbound_tx);
    // FR-130 — and what the device ended while no socket was up.
    peers.connected(&outbound_tx);
    // M5 — replay any buffered `rc:rpc.result` completions queued while the
    // control WS was disconnected so durable `mh exec` never drops outcomes.
    {
        let tx = outbound_tx.clone();
        tokio::spawn(async move {
            let replayed = crate::exec::shared_outbox()
                .replay_results(|item| {
                    let tx = tx.clone();
                    async move {
                        tx.send(ClientMsg::RpcResult {
                            request_id: item.request_id,
                            exit_code: item.outcome.exit_code,
                            stdout: item.outcome.stdout,
                            stderr: item.outcome.stderr,
                            truncated: item.outcome.truncated,
                            duration_ms: item.outcome.duration_ms,
                            error: item.outcome.error,
                            process_outcome: Some(item.outcome.process_outcome),
                            containment_status: Some(item.outcome.containment_status),
                            output_drain_status: Some(item.outcome.output_drain_status),
                            truncated_stdout_bytes: item.outcome.truncated_stdout_bytes,
                            truncated_stderr_bytes: item.outcome.truncated_stderr_bytes,
                        })
                        .await
                        .map_err(|_| ())
                    }
                })
                .await;
            if replayed > 0 {
                info!(
                    replayed,
                    "exec outbox: replayed buffered rc:rpc.result completions after reconnect"
                );
            }
        });
    }
    // FR-99 P1d — the curtains the previous process died holding, reported as
    // `worker_exit` on the first healthy connection of the org each belonged to.
    crate::privacy::drain_leftovers(&org_key, &outbound_tx);
    let _sink_guard = tunnel_hub.publish_sink(outbound_tx.clone());
    // Durable `mh exec` cancellation — bind this primary WS connection's
    // explicit `rc:rpc.cancel` dispatch channel and auto-clear on disconnect.
    let (rpc_cancel_tx, mut rpc_cancel_rx) = mpsc::channel::<RpcCancelDispatch>(32);
    let _rpc_cancel_guard =
        (ctx.is_primary && !ctx.unenrolled).then(|| register_rpc_cancel_sink(rpc_cancel_tx));
    // Unified Smart Mesh VPN — bind this primary WS connection's outbound channel
    // so active Entry/Exit ingress servers can emit periodic `rc:vpn.usage_report`
    // accounting deltas, and auto-clear on disconnect.
    let _vpn_sink_guard = (ctx.is_primary && !ctx.unenrolled)
        .then(|| ctx.vpn.as_ref().map(|v| v.attach_ws_sink(outbound_tx.clone())))
        .flatten();
    // Public Ingress — bind this primary WS connection's outbound channel so
    // an active Edge Ingress node flushes batched `rc:ingress.telemetry` deltas
    // every 15s (zero-cost `None` on non-edge hosts).
    let _public_ingress_sink_guard = (ctx.is_primary && !ctx.unenrolled)
        .then(|| {
            ctx.public_ingress
                .as_ref()
                .map(|sup| sup.attach_ws_sink(outbound_tx.clone()))
        })
        .flatten();
    // Org-Relay backbone bridge outcome reporting (BUG-03 / Codex R1 #5, P2-7).
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    let _relay_outcome_sink_guard = (ctx.is_primary && !ctx.unenrolled).then(|| {
        crate::relay_server::attach_ws_sink(
            meshharbor_id::ObjectId::parse_str(&cfg.agent_id).ok(),
            outbound_tx.clone(),
        )
    });
    // FR-139 — GPU telemetry & host-load reporting belong strictly to the
    // primary organization (data is host-global; secondary orgs must neither
    // read host Linux usernames/processes nor inject desktop tray alerts).
    let _gpu_guard = (ctx.is_primary && !ctx.unenrolled).then(|| {
        remote_cfg
            .gpu()
            .register_org_guard(&cfg.tenant_id, outbound_tx.clone())
    });
    // MeshHarbor v7.9.0 (P0-3) — bind this control WS connection's outbound channel
    // so both Origin and Destination Bulk V3 brokers can execute authoritative
    // `rc:bulk_v3.revalidate` lease renewals (`<= 15s`) and resume checks, and auto-clear
    // (failing closed) when this control WS disconnects!
    let _bulk_v3_ws_guard = (!ctx.unenrolled)
        .then(|| crate::bulk_v3_broker::register_signaling_sink(&cfg.tenant_id, outbound_tx.clone()));
    // Serialized SSH Directory Publisher forwarding (`P1 #4`): drain authenticated
    // `DirectoryEnvelope`s onto `outbound_tx` while this primary WS is connected,
    // aborting cleanly on disconnect so the next reconnect resumes without dropping frames.
    struct DirForwardGuard(tokio::task::JoinHandle<()>);
    impl Drop for DirForwardGuard {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    struct RemoteSshStreamsGuard(Arc<dashmap::DashMap<String, mpsc::Sender<Vec<u8>>>>);
    impl Drop for RemoteSshStreamsGuard {
        fn drop(&mut self) {
            self.0.clear();
        }
    }
    let _remote_ssh_streams_guard = RemoteSshStreamsGuard(Arc::clone(&ctx.remote_ssh_streams));
    let _directory_forward_guard = if ctx.is_primary && !ctx.unenrolled {
        if let (Some(dir_pub), Some(dir_rx)) =
            (ctx.directory_publisher.clone(), ctx.directory_out_rx.clone())
        {
            let is_reconnect = ctx
                .directory_connected_once
                .swap(true, Ordering::AcqRel);
            let tx = outbound_tx.clone();
            Some(DirForwardGuard(tokio::spawn(async move {
                // Concurrently trigger `on_reconnect()` while actively draining `dir_rx`
                // so a saturated 256-slot offline queue can NEVER deadlock reconnect
                // (`Board A F3`, `Board B #3`). Once `on_reconnect()` returns the new
                // `publisher_epoch`, skip any stale pre-reconnect envelopes remaining in
                // the channel so the fresh `InventorySnapshot` is delivered immediately.
                let mut reconnect_handle = if is_reconnect {
                    Some(tokio::spawn(async move { dir_pub.on_reconnect().await }))
                } else {
                    None
                };
                let mut min_epoch: u64 = 0;
                let mut guard = dir_rx.lock().await;
                loop {
                    let env = if let Some(ref mut rh) = reconnect_handle {
                        tokio::select! {
                            res = rh => {
                                reconnect_handle = None;
                                if let Ok(Ok(new_epoch)) = res {
                                    min_epoch = new_epoch;
                                }
                                continue;
                            }
                            maybe_env = guard.recv() => {
                                match maybe_env {
                                    Some(env) => env,
                                    None => break,
                                }
                            }
                        }
                    } else {
                        match guard.recv().await {
                            Some(env) => env,
                            None => break,
                        }
                    };
                    if env.publisher_epoch < min_epoch {
                        continue;
                    }
                    match serde_json::to_value(&env) {
                        Ok(val) => {
                            if tx
                                .send(ClientMsg::SshDirectoryEnvelope { envelope: val })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(%e, "ssh-directory: failed serializing outbound DirectoryEnvelope");
                        }
                    }
                }
            })))
        } else {
            None
        }
    } else {
        None
    };
    // FR-43 P2b — point the delegation channel at THIS connection's outbound
    // queue, so a worker's `SdpAnswer` / `Ice` reach the server.
    //
    // Re-set on every reconnect, deliberately: the sender belongs to the
    // connection, not the daemon. A worker reply that arrives while no WS is
    // up is dropped rather than queued, because a session without a control
    // plane is a session the server has already forgotten — queueing it would
    // deliver an answer to a question nobody is still asking.
    // Cloned FIRST so its borrow of `delegation` ends here — the worker's
    // receiver below is borrowed for the whole connection, and a process is
    // one role or the other, so only one of these is ever `Some`.
    let delegate = delegation.host().cloned();
    if let Some(delegate) = delegate.as_ref()
        && ctx.is_primary
    {
        delegate.set_outbound(outbound_tx.clone());
    }
    // FR-43 P2b-2 — the WORKER's ends. The receiver is borrowed for this
    // connection; the sender is cloned so a delegated session can hold it.
    // FR-43 P2c — what we last told the server about our permissions.
    //
    // Per CONNECTION, not per process: a reconnect sends a fresh `rc:agent.hello`
    // carrying our own caps, so the server's view resets and our memory of it
    // must reset too — otherwise a worker that attached before a reconnect would
    // never be re-announced, and the row would sit wrong until the worker
    // happened to change.
    let mut last_announced_permissions: Option<(Vec<String>, bool)> = None;
    let (mut delegated_in, delegated_out) = match delegation.worker_mut() {
        Some((rx, tx)) => (Some(rx), Some(tx.clone())),
        None => (None, None),
    };
    // Phase 3b: if overlay is enabled, start the node runtime (relay mode)
    // and capture the channel its `rc:overlay.*` events flow into. The
    // runtime sends its `ClientMsg`s back through `outbound_tx`, like any
    // peer, and tears down when this connection's `overlay_evt_tx` drops.
    // #2551 — a re-attach to a persistent runtime awaits that runtime's
    // event channel, unbounded. FR-130 P2a-2 (L8) — so what the last
    // connection kept is served meanwhile, as at the dial.
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    watchdog::stage(ctx.pump, "setup.overlay");
    // FR-43 P3 — never in an unenrolled worker: the mesh is the root daemon's.
    // P1.1 — never start or retain the overlay runtime once this enrollment
    // has been retired (or shutdown was signalled) during setup.
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    let mut overlay_evt_tx = if ctx.unenrolled {
        None
    } else if ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
        crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
        peers.end_connection(ConnExit::Shutdown).await;
        close_side(side, ConnExit::Shutdown.label()).await;
        return Ok(());
    } else {
        let start = crate::overlay::maybe_start(
            cfg,
            remote_cfg,
            ctx.token.clone(),
            outbound_tx.clone(),
            overlay_view_tx.clone(),
            derp_ticket_slot.clone(),
            crate::ssh::SessionServices {
                power_activity: Some(crate::power::shared_activity().clone()),
                asker: crate::ssh::Asker::Here {
                    broker: consent_broker.clone(),
                    indicator: indicator.clone(),
                },
                activity: crate::ssh::ActivitySink::new(cfg, outbound_tx.clone()),
                lifecycle: Some(crate::ssh::ActivitySink::always(outbound_tx.clone())),
            },
        );
        // FR-130 P2a-2 (L8) — a re-attach to a persistent runtime awaits that
        // runtime's event channel, unbounded, so what the last connection
        // kept is served meanwhile, as at the dial.
        let mut setup_shutdown = shutdown.clone();
        let started = tokio::select! {
            tx = serving_kept(start, peers, side, kill_rx, idle_rx, &indicator) => Some(tx),
            _ = wait_shutdown(&mut setup_shutdown) => None,
        };
        if started.is_none() || ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
            drop(started);
            crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
            peers.end_connection(ConnExit::Shutdown).await;
            close_side(side, ConnExit::Shutdown.label()).await;
            return Ok(());
        }
        started.flatten()
    };
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    watchdog::stage(ctx.pump, "setup");
    // B1 — install THIS connection's RTT-sample sink: a hook wrapping a
    // WEAK handle to the runtime's event channel. `None` when overlay is
    // off; a stale hook is harmless (weak upgrade fails once the runtime
    // is gone).
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        *rtt_sample_slot.write().unwrap_or_else(|e| e.into_inner()) =
            overlay_evt_tx.as_ref().map(|t| {
                let weak = t.downgrade();
                let hook: crate::localapi_state::RttSampleHook =
                    Arc::new(move |node_hex: &str, rtt_ms: u32| {
                        let Ok(node_id) = meshharbor_id::ObjectId::parse_str(node_hex) else {
                            return;
                        };
                        if let Some(tx) = weak.upgrade() {
                            let _ = tx.try_send(
                                tunnel_core::overlay::runtime::OverlayEvent::RttSample {
                                    node_id,
                                    rtt_ms,
                                },
                            );
                        }
                    });
                hook
            });
    }
    // Without an overlay surface nothing publishes the view; keep the params
    // used so the LocalAPI wiring stays feature-agnostic in `run_cmd`.
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let _ = (&overlay_view_tx, &rtt_sample_slot);
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let overlay_evt_tx: Option<()> = None;
    let mut shared_leases = crate::shared_lease::SharedLeases::default();
    let mut shared_ssh = crate::ssh_shared_bridge::SharedSshTargets::default();
    // 2026-07-27 — this connect iteration starts with only what the last one
    // kept (FR-130); release any GPU-clock pin a previous iteration left
    // engaged for sessions that have since ended.
    crate::gpu_clock::on_sessions_changed(peers.len());
    // Codec selected for each pending session (computed from the
    // browser∩agent intersection when `rc:session.request` arrives, read
    // at `rc:sdp.offer` time to drive the track + encoder). Entries are
    // removed when the peer is built; orphaned entries (session
    // cancelled before SDP) get cleaned when the session is terminated.
    let mut pending_codecs: HashMap<meshharbor_id::ObjectId, String> = HashMap::new();
    // Y.3: same lifecycle as `pending_codecs` but for the negotiated
    // video transport. Inserted when `rc:session.request` arrives,
    // consumed when `rc:sdp.offer` builds the AgentPeer + media pump.
    // `Some("data-channel-vp9-444")` flips the pump into DC mode;
    // None is the legacy WebRTC track.
    let mut pending_transports: HashMap<meshharbor_id::ObjectId, Option<String>> = HashMap::new();
    // rc.62: same lifecycle as `pending_transports` but for the
    // per-session VP9 chroma override forwarded from the controller's
    // `rc:session.request.chroma_pref`. `None` → fall back to the
    // agent's `MESHHARBORD_VP9_CHROMA` env-var default.
    let mut pending_chroma: HashMap<meshharbor_id::ObjectId, Option<String>> = HashMap::new();
    // FR-17 — whether THIS controller can parse the framed DataChannel wire
    // format. Same lifecycle as `pending_chroma`: stashed by the Request
    // handler, consumed when the peer is built, cleared on WS teardown.
    let mut pending_chunk_framing: HashMap<meshharbor_id::ObjectId, bool> = HashMap::new();
    let mut pending_wire_caps: HashMap<meshharbor_id::ObjectId, crate::peer::SessionWireCaps> =
        HashMap::new();
    // Same lifecycle as `pending_transports`/`pending_chroma` but for the
    // opt-in system-audio flag forwarded from the controller's
    // `rc:session.request.audio_enabled`. `false`/missing → no audio
    // track. Inserted when `rc:request` arrives, consumed at
    // `rc:sdp.offer` time where the AgentPeer + (optional) audio pump
    // are built.
    let mut pending_audio: HashMap<meshharbor_id::ObjectId, bool> = HashMap::new();
    // Clipboard-v2 hardening: session permission bitfield from
    // `rc:request`, consumed at `rc:sdp.offer` time so the AgentPeer's
    // DC handlers can enforce it (today: the clipboard handler).
    // Missing entry (test harness skipped rc:request) → the
    // `Permissions` default (VIEW | INPUT | CLIPBOARD), which matches
    // pre-v2 behavior.
    let mut pending_permissions: HashMap<
        meshharbor_id::ObjectId,
        meshharbor_remote_control::permissions::Permissions,
    > = HashMap::new();
    // P6 — (controller display name, device-policy input mode) from
    // `rc:request`, consumed at `rc:sdp.offer` so AgentPeer can register
    // the session with the InputArbiter (participants rail + mode seed).
    let mut pending_session_meta: HashMap<meshharbor_id::ObjectId, SessionMeta> = HashMap::new();
    // T2.10d: one `AgentTunnelPeer` per active `meshharbor`
    // session. Distinct map from `peers` (remote-control sessions)
    // because the namespaces don't overlap and the lifecycles
    // differ — tunnel peers live until `TunnelTerminate` /
    // disconnect; rc peers live until session-end.
    let mut tunnel_peers: HashMap<meshharbor_id::ObjectId, Arc<crate::tunnel::peer::AgentTunnelPeer>> =
        HashMap::new();
    // Phase 1d (quic-v1): one `AgentQuicPeer` per active tunnel session
    // negotiated onto the QUIC transport. Separate map from
    // `tunnel_peers` (WebRTC DC) because a session uses exactly one
    // data plane — `TcpForwardForward` dispatch checks this map first
    // and falls back to the WebRTC `tunnel_peers` map. Same lifecycle:
    // live until `TunnelTerminate` / WS disconnect.
    // R3 — reclaim any QUIC peers stashed by a prior session's TRANSIENT exit
    // (empty unless `tunnel_peers_survive_reattach` is on ⇒ pre-R3 identical).
    let mut tunnel_quic_peers = reclaim_survived_quic_peers(&org_key);
    // #1761 — the TURN-relayed QUIC setups this connection has in flight,
    // each on its own task, with the candidates that arrived meanwhile and
    // a cancel flag. Fresh per connection like the maps above: a setup
    // that outlives the connection reports to the next one, which holds no
    // entry for it and closes what it built.
    let mut pending_quic_setups = crate::tunnel::quic_setup::PendingQuicSetups::default();

    // Keepalive. nginx + K8s ingress commonly idle-close WSes at 60-120s of
    // silence; send an application-level Ping every 25s so the connection
    // survives quiet periods between sessions.
    let mut keepalive = tokio::time::interval(Duration::from_secs(25));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // Swallow the immediate first tick.

    // Phase 7: heartbeat telemetry. The server uses this to refresh
    // `agents.last_seen_at` so a quiet but connected agent doesn't
    // appear "online forever" if its WS dies silently. 30 s cadence
    // pairs with a "online if last_seen_at > now - 90 s" rule on the
    // server side. active_sessions comes straight from the peer map.
    // Stats PR-5: the promised sysinfo follow-up — every heartbeat now
    // carries an `AgentSysStats` block (process rss/cpu, host net
    // counters, overlay carrier tallies + median peer RTT from the
    // published view). The legacy top-level rss/cpu fields are filled
    // too, but the server reads only the block.
    let mut heartbeat = tokio::time::interval(Duration::from_secs(30));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await; // Swallow the immediate first tick.
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    let mut relay_readiness = Some(crate::relay_server::readiness());
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let mut relay_readiness: Option<watch::Receiver<Option<u16>>> = None;
    if relay_server_ready() != last_announced_relay_server
        || relay_derp_bridge_ready() != last_announced_relay_derp
    {
        heartbeat.reset_immediately();
    }
    let mut sys_sampler = crate::telemetry::SysSampler::new();

    // Receive-liveness stamp: refreshed on EVERY inbound frame (the Pongs the
    // server auto-sends for our keepalive Pings count), checked against
    // `WS_RX_DEADLINE` on the keepalive tick. See the const's doc for why
    // send-success is not a liveness signal.
    let mut last_rx = std::time::Instant::now();
    // Pong-RTT detector state: pings stamp `ws_epoch`-relative millis into
    // their payload; the echoed pong yields an exact application-level RTT.
    let ws_epoch = std::time::Instant::now();
    let mut slow_pongs: u32 = 0;
    // Send time of the newest keepalive ping still awaiting its pong.
    // `None` once any stamped pong arrives (the RTT verdict then comes from
    // the stamp itself). Checked at each keepalive tick: still outstanding
    // past the degradation bound = a strike WITHOUT waiting for the late
    // pong to crawl back.
    let mut ping_tracker = KeepalivePingTracker::default();

    // A5 — resume detection. Every timer here runs on the MONOTONIC clock,
    // which excludes suspend on Windows/Linux — so after a sleep the RX
    // deadline picks up where it left off and a socket that died during
    // the nap stays trusted for up to ~80 more seconds. Wall-vs-monotonic
    // skew at the keepalive tick catches the nap (the overlay runtime and
    // the watchdog use the same trick) and cycles the WS immediately: a
    // fresh connect is cheap, a post-resume zombie socket is not.
    let mut skew_wall = std::time::SystemTime::now();
    let mut skew_mono = std::time::Instant::now();

    // netstate PR-2 — probe-then-cycle on Major network changes. `Some` =
    // a probe ping is out: (window start, missed windows so far); verdict
    // at the next keepalive tick (pulled forward to the deadline).
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    let mut net_rx: Option<NetDeltaRx> =
        tunnel_core::overlay::netstate::handle().map(|h| h.subscribe());
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    let mut net_rx: Option<NetDeltaRx> = None;
    let mut netchange_probe: Option<(std::time::Instant, u8)> = None;

    // FR-128 — a socket that fell to the direct path as a last resort keeps looking for a
    // working entry, and moves onto one once it answers (never ratchet: an entry that restarted
    // for an update is back a minute later).
    let entry_back = std::sync::Arc::new(tokio::sync::Notify::new());
    let mut mgmt_entry_port_rx = crate::mgmt_entry::subscribe_port_changes();
    let _entry_probe = match meshharbor_node_core::management_path::entry_retry_after() {
        Some(after) if ctx.is_primary => {
            let found = entry_back.clone();
            let local = cfg.management_entries.clone();
            let centre = meshharbor_node_core::management_path::centre_host(&cfg.server_url);
            Some(AbortOnDrop(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(after).await;
                    if let Some(entry) =
                        crate::mgmt_entry::first_reachable_entry(&local, &centre).await
                    {
                        info!(%entry, "management path: an entry answers again");
                        found.notify_one();
                        return;
                    }
                }
            })))
        }
        _ => None,
    };
    // Symmetric to `_entry_probe`: a socket riding a valid entry keeps a connection-scoped direct
    // recovery probe task alive for the lifetime of this connection. Under `direct = true`, it
    // probes periodically on `direct_retry_after`; under `direct = false`, it stays parked until
    // `direct_probe_trigger` fires on a `direct: false -> true` policy push, runs an immediate
    // check, and if that fails continues retrying periodically while direct remains allowed.
    let direct_back = std::sync::Arc::new(tokio::sync::Notify::new());
    let direct_probe_trigger = std::sync::Arc::new(tokio::sync::Notify::new());
    let _direct_probe = if ctx.is_primary
        && !ctx.unenrolled
        && matches!(
            meshharbor_node_core::management_path::last_connected(),
            Some((meshharbor_node_core::management_path::Candidate::Entry(_), _))
        ) {
        let found = direct_back.clone();
        let trigger = direct_probe_trigger.clone();
        let local = cfg.management_entries.clone();
        let server_url = cfg.server_url.clone();
        let centre = meshharbor_node_core::management_path::centre_host(&cfg.server_url);
        Some(AbortOnDrop(tokio::spawn(run_direct_recovery_probe(
            found,
            trigger,
            move || meshharbor_node_core::management_path::direct_retry_after(&local, &centre),
            move || {
                let url = server_url.clone();
                async move {
                    crate::mgmt_entry::direct_centre_reachable(&url, Duration::from_secs(5)).await
                }
            },
        ))))
    } else {
        None
    };

    // #2551 — setup is done: from here each arm names its own stage.
    drop(setup_stage);
    // P1.8 — armed right before forwarding a live `ServerMsg::OverlayNetmap` to
    // the overlay runtime; resolves once `OverlayRuntime` publishes a fresh
    // post-netmap `OverlayView` with `self_ip.is_some()`.
    let mut pending_live_netmap_rx: Option<watch::Receiver<OverlayView>> = None;
    let mut wake_rx = crate::sleep_notice::subscribe_wake();
    loop {
        tokio::select! {
            Ok(()) = wake_rx.changed() => {
                let _stage = watchdog::enter(ctx.pump, "sleep_wake");
                info!("OS wake detected on live signaling connection — triggering overlay reprobe and immediate keepalive check");
                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                if let Some(ref tx) = overlay_evt_tx {
                    let _ = tx.send_reliable(
                        tunnel_core::overlay::runtime::OverlayEvent::RebuildDirect,
                    );
                }
                // Fire the keepalive arm immediately so suspend-skew detection
                // and a fresh WS ping run right away without waiting 25 s.
                keepalive.reset_immediately();
            }
            applied = wait_live_netmap_applied(&mut pending_live_netmap_rx) => {
                if applied && !ctx.retired.load(Ordering::SeqCst) {
                    ctx.live_netmap_applied.store(true, Ordering::SeqCst);
                    pending_live_netmap_rx = None;
                }
            }
            _ = entry_back.notified() => {
                return Err(ConnectError::Transient(anyhow::anyhow!(
                    "management path: moving back onto an entry"
                )));
            }
            _ = crate::mgmt_entry::entry_back_notify().notified(), if ctx.is_primary => {
                if matches!(
                    meshharbor_node_core::management_path::last_connected(),
                    Some((meshharbor_node_core::management_path::Candidate::Direct, true))
                ) {
                    return Err(ConnectError::Transient(anyhow::anyhow!(
                        "management path: newly pushed entry answers, moving off last-resort direct"
                    )));
                }
            }
            _ = direct_back.notified() => {
                let centre = meshharbor_node_core::management_path::centre_host(&cfg.server_url);
                if matches!(
                    meshharbor_node_core::management_path::last_connected(),
                    Some((meshharbor_node_core::management_path::Candidate::Entry(_), _))
                ) && !meshharbor_node_core::management_path::entries_only(
                    &cfg.management_entries,
                    &centre,
                ) {
                    return Err(ConnectError::Transient(anyhow::anyhow!(
                        "management path: direct path answers again, moving off entry"
                    )));
                }
            }
            Ok(()) = mgmt_entry_port_rx.changed(), if ctx.is_primary => {
                // FR-134 — the management entry listener just started or stopped live; re-announce
                // `caps.management_entry_port` on the heartbeat immediately.
                heartbeat.reset_immediately();
            }
            _ = remote_cfg.names.changed.notified(), if ctx.is_primary => {
                remote_cfg.names.reconcile(cfg.clone(), ctx.token.get(), outbound_tx.clone());
            }
            changed = relay_listener_changed(&mut relay_readiness) => {
                if changed {
                    // Reuse the existing authenticated heartbeat/caps path,
                    // without waiting 30s or cycling this control connection.
                    heartbeat.reset_immediately();
                }
            }
            _ = wait_overlay_immediate_respawn(&org_key, &overlay_evt_tx) => {
                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                if !ctx.retired.load(Ordering::SeqCst) && !*shutdown.borrow() {
                    let _stage = watchdog::enter(ctx.pump, "overlay.fallback_respawn");
                    warn!(
                        "overlay runtime exited after latching Windows netstack fallback — rebuilding immediately"
                    );
                    overlay_evt_tx = crate::overlay::maybe_start(
                        cfg,
                        remote_cfg,
                        ctx.token.clone(),
                        outbound_tx.clone(),
                        overlay_view_tx.clone(),
                        derp_ticket_slot.clone(),
                        crate::ssh::SessionServices {
                            power_activity: Some(crate::power::shared_activity().clone()),
                            asker: crate::ssh::Asker::Here {
                                broker: consent_broker.clone(),
                                indicator: indicator.clone(),
                            },
                            activity: crate::ssh::ActivitySink::new(cfg, outbound_tx.clone()),
                            lifecycle: Some(crate::ssh::ActivitySink::always(outbound_tx.clone())),
                        },
                    )
                    .await;
                    if ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
                        overlay_evt_tx = None;
                        crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
                    }
                }
            }
            _ = shutdown.changed() => {
                // #2551 — every arm names its stage, so a stall says where.
                let _stage = watchdog::enter(ctx.pump, "shutdown");
                if *shutdown.borrow() {
                    info!("shutdown signalled; closing ws");
                    if ctx.is_primary {
                        crate::mgmt_entry::stop();
                    }
                    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                    if ctx.retired.load(Ordering::SeqCst) {
                        overlay_evt_tx = None;
                        crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
                    }
                    // FR-141 — persist short-lived sealed continuity records for
                    // live non-external RC sessions and announce the graceful
                    // restart peer-to-peer BEFORE closing WebRTC peers so the
                    // viewer keeps the last painted frame and auto-reconnects.
                    let live_rc_ids = peers.live_session_ids();
                    if !live_rc_ids.is_empty() {
                        if let Err(e) = crate::rc_continuity::save_active_for_restart(&live_rc_ids)
                        {
                            warn!(%e, "fr141: failed to persist rc-continuity records");
                        }
                        let to_ver = crate::ssh_persist::pending_update_version();
                        peers
                            .notify_restart_before_shutdown(
                                5_000,
                                to_ver.as_deref(),
                                Duration::from_millis(120),
                            )
                            .await;
                    }
                    peers.end_connection(ConnExit::Shutdown).await;
                    close_side(side, ConnExit::Shutdown.label()).await;
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    // Terminal: a daemon shutdown must tear peers down, never
                    // stash them (the process is going away).
                    close_all_tunnel_quic_peers(&mut tunnel_quic_peers).await;
                    let _ = send_frame(&mut ws, Message::Close(None)).await;
                    return Ok(());
                }
            }
            due = keepalive.tick() => {
                // FR-130 P2a-2 (M2) — how late this tick came: for at least
                // that long the loop did not run, whatever the network did.
                // Read at the RX deadline below.
                let late = due.elapsed();
                let _stage = watchdog::enter(ctx.pump, "keepalive");
                // W4(a) — TUN-death self-heal & F1 backoff retry. The overlay
                // runtime EXITS when its TUN dies, and if a WS reconnect
                // happened while in failure backoff `overlay_evt_tx` is `None`.
                // `should_poll_start` handles both a closed channel (`Some(true)`)
                // and a backoff-suppressed `None` once the retry window expires.
                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                if !ctx.retired.load(Ordering::SeqCst)
                    && !*shutdown.borrow()
                    && crate::overlay_supervision::should_poll_start(
                        cfg,
                        overlay_evt_tx.as_ref().map(|t| t.is_closed()),
                    )
                {
                    warn!(
                        "overlay runtime exited or backoff expired — respawning now \
                         instead of waiting for the next reconnect"
                    );
                    overlay_evt_tx = crate::overlay::maybe_start(
                        cfg,
                        remote_cfg,
                        ctx.token.clone(),
                        outbound_tx.clone(),
                        overlay_view_tx.clone(),
                        derp_ticket_slot.clone(),
                        crate::ssh::SessionServices {
                            power_activity: Some(crate::power::shared_activity().clone()),
                            asker: crate::ssh::Asker::Here {
                                broker: consent_broker.clone(),
                                indicator: indicator.clone(),
                            },
                            activity: crate::ssh::ActivitySink::new(cfg, outbound_tx.clone()),
                            lifecycle: Some(crate::ssh::ActivitySink::always(outbound_tx.clone())),
                        },
                    )
                    .await;
                    if ctx.retired.load(Ordering::SeqCst) || *shutdown.borrow() {
                        overlay_evt_tx = None;
                        crate::overlay::drop_runtime_slot(&cfg.org_runtime_key());
                    }
                }
                let wall_gap = skew_wall.elapsed().unwrap_or_default();
                let mono_gap = skew_mono.elapsed();
                skew_wall = std::time::SystemTime::now();
                skew_mono = std::time::Instant::now();
                if wall_gap > mono_gap + RESUME_SKEW_MIN {
                    warn!(
                        napped_s = (wall_gap - mono_gap).as_secs(),
                        "suspend/resume detected at keepalive — cycling the control WS"
                    );
                    peers.end_connection(ConnExit::ResumeFromSuspend).await;
                    close_side(side, ConnExit::ResumeFromSuspend.label()).await;
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                    return Err(ConnectError::Transient(anyhow::anyhow!(
                        "resume-from-suspend (napped ~{} s)",
                        (wall_gap - mono_gap).as_secs()
                    )));
                }
                if last_rx.elapsed() > WS_RX_DEADLINE {
                    warn!(
                        silent_s = last_rx.elapsed().as_secs(),
                        "no inbound WS frames within the RX deadline — half-open socket \
                         (middlebox still ACKs our pings); reconnecting"
                    );
                    // FR-130 P2a-2 (M2) — where the monotonic clock counts a
                    // sleep (Windows'), a resume from suspend lands here, not
                    // in the wall-clock check above: a tick that late ends the
                    // connection as the resume it is, and nothing is kept.
                    peers
                        .end_connection(ConnExit::after_rx_deadline(Some(late)))
                        .await;
                    if ConnExit::after_rx_deadline(Some(late)) == ConnExit::ResumeFromSuspend {
                        close_side(side, ConnExit::ResumeFromSuspend.label()).await;
                    }
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                    return Err(ConnectError::Transient(anyhow::anyhow!(
                        "ws rx deadline: no inbound frames for {} s",
                        last_rx.elapsed().as_secs()
                    )));
                }
                // netstate PR-2 — the net-change probe verdict. Answered =
                // its pong cleared `outstanding_ping`, or ANY frame arrived
                // after the probe went out (both prove the socket survived
                // the transition). Unanswered past the tight deadline =
                // cycle NOW, single strike — the network moved under the
                // socket and every second of blind trust stalls the whole
                // grants/netmap plane behind a dead WS.
                if let Some((probed, misses)) = netchange_probe {
                    if !ping_tracker.is_in_flight() || last_rx.elapsed() < probed.elapsed() {
                        netchange_probe = None;
                    } else if probed.elapsed() >= WS_NETCHANGE_PROBE_DEADLINE {
                        let misses = misses + 1;
                        if misses >= WS_NETCHANGE_PROBE_STRIKES {
                            warn!(
                                unanswered_s = probed.elapsed().as_secs(),
                                misses,
                                "control WS unresponsive after a MAJOR network change — cycling now"
                            );
                            peers.end_connection(ConnExit::NetChangeProbe).await;
                            close_all_tunnel_peers(&mut tunnel_peers).await;
                            park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                            return Err(ConnectError::Transient(anyhow::anyhow!(
                                "net-change probe: {} windows of {} s unanswered after a \
                                 Major network change",
                                misses,
                                WS_NETCHANGE_PROBE_DEADLINE.as_secs()
                            )));
                        }
                        // One more chance: a throttled-but-alive corp path
                        // legitimately answers slower than one window.
                        warn!(
                            unanswered_s = probed.elapsed().as_secs(),
                            "net-change probe window missed once — re-probing (2-strike rule)"
                        );
                        let payload = ping_tracker.next_payload(ws_epoch);
                        if let Err(e) = send_frame(&mut ws, Message::Ping(payload.into())).await {
                            warn!(%e, "net-change re-probe ping failed — reconnecting");
                            peers.end_connection(ConnExit::NetChangeReprobe).await;
                            close_all_tunnel_peers(&mut tunnel_peers).await;
                            park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                            return Err(ConnectError::Transient(e.context("net-change re-probe")));
                        }
                        netchange_probe = Some((std::time::Instant::now(), misses));
                        keepalive.reset_after(WS_NETCHANGE_PROBE_DEADLINE);
                    }
                }
                // Missing-pong strike: a ping still unanswered past the
                // degradation bound is the SAME verdict as a late pong,
                // available one zombie round-trip sooner (field: 41 s RTT
                // priced conviction at ~90 s when every verdict waited for
                // its pong to crawl back). A ping still WITHIN its window
                // rides — sending a replacement would reset its clock and
                // the deadline could never accrue under the accelerated
                // cadence.
                let send_fresh_ping = match ping_tracker.in_flight_sent_at() {
                    Some(sent) if sent.elapsed() >= WS_PONG_RTT_DEGRADED => {
                        ping_tracker.mark_current_timed_out();
                        slow_pongs += 1;
                        warn!(
                            unanswered_s = sent.elapsed().as_secs(),
                            strikes = slow_pongs,
                            "control WS keepalive ping unanswered past the degradation bound"
                        );
                        if slow_pongs >= WS_PONG_RTT_STRIKES {
                            if slowness_treadmill_holds(slowness_cycles, ws_epoch.elapsed()) {
                                warn!(
                                    unanswered_s = sent.elapsed().as_secs(),
                                    treadmill_cycles = *slowness_cycles,
                                    "control WS degraded but HELD — fresh connections re-throttled repeatedly, cycling is not improving the path; keeping the alive-but-slow WS (deadness still convicts via the rx deadline)"
                                );
                                slow_pongs = 0;
                            } else {
                                peers.end_connection(ConnExit::KeepaliveUnanswered).await;
                                close_all_tunnel_peers(&mut tunnel_peers).await;
                                park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                                return Err(ConnectError::Transient(anyhow::anyhow!(
                                    "control WS degraded: keepalive ping unanswered for {} s \
                                     ({} strikes) — cycling to a fresh connection",
                                    sent.elapsed().as_secs(),
                                    slow_pongs
                                )));
                            }
                        }
                        true
                    }
                    Some(_) => false, // in flight and inside its window
                    None => true,
                };
                if send_fresh_ping {
                    let payload = ping_tracker.next_payload(ws_epoch);
                    if let Err(e) =
                        send_frame(&mut ws, Message::Ping(payload.clone().into())).await
                    {
                        warn!(%e, "keepalive ping failed — will reconnect");
                        peers.end_connection(ConnExit::KeepaliveSendFailed).await;
                        close_all_tunnel_peers(&mut tunnel_peers).await;
                        park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                        return Err(ConnectError::Transient(e.context("ws ping")));
                    }
                    ping_tracker.record_sent(std::time::Instant::now(), payload);
                }
                if slow_pongs > 0 {
                    // One strike in: check again quickly instead of waiting
                    // out the full keepalive interval (only the CADENCE
                    // accelerates; each ping keeps its full window).
                    keepalive.reset_after(WS_PING_RETRY_ACCEL);
                } else if netchange_probe.is_some() {
                    // A probe is out: pull the next tick to its deadline.
                    keepalive.reset_after(WS_NETCHANGE_PROBE_DEADLINE);
                }
                // Liveness: a successful keepalive proves the WS pump
                // is healthy even during long quiet periods between
                // sessions. Without this tick the watchdog would flag
                // a stall after 90 s of no inbound traffic.
                watchdog::tick(ctx.pump);
            }
            summary = next_major_netchange(&mut net_rx) => {
                let _stage = watchdog::enter(ctx.pump, "netchange");
                // FR-138 — re-probe physical egress on major network changes without blocking.
                if ctx.is_primary && !ctx.unenrolled {
                    crate::egress_probe::spawn_probe(
                        cfg.server_url.clone(),
                        ctx.token.get(),
                        cfg.management_entries.clone(),
                    );
                }
                // New network = new throttle regime — the slowness treadmill
                // re-earns its hold verdict from scratch.
                *slowness_cycles = 0;
                // netstate PR-2 — the network materially moved. Probe the
                // WS immediately (one ping, 5 s verdict at the pulled-
                // forward keepalive tick) instead of trusting a socket the
                // transition may have killed for another 45-90 s. A probe
                // already in flight rides — its verdict covers this change.
                if netchange_probe.is_none() {
                    info!(change = %summary, "MAJOR network change — probing the control WS now");
                    let payload = ping_tracker.next_payload(ws_epoch);
                    if let Err(e) =
                        send_frame(&mut ws, Message::Ping(payload.clone().into())).await
                    {
                        warn!(%e, "net-change probe ping failed — reconnecting");
                        peers.end_connection(ConnExit::NetChangePingFailed).await;
                        close_all_tunnel_peers(&mut tunnel_peers).await;
                        park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                        return Err(ConnectError::Transient(e.context("net-change probe ping")));
                    }
                    if !ping_tracker.is_in_flight() {
                        ping_tracker.record_sent(std::time::Instant::now(), payload);
                    }
                    netchange_probe = Some((std::time::Instant::now(), 0));
                    keepalive.reset_after(WS_NETCHANGE_PROBE_DEADLINE);
                }
            }
            _ = heartbeat.tick() => {
                let _stage = watchdog::enter(ctx.pump, "heartbeat");
                // Wave 3 — tunnel volume the server cannot see for itself
                // (the payload rides the P2P data channel). Cumulative for
                // each forward's life, so the server treats it like the
                // other byte counters: store per bucket, difference on read.
                let tunnel_bytes = tunnel_hub.flows_snapshot().iter().fold(
                    (0u64, 0u64),
                    |(rx, tx), f| {
                        (rx.saturating_add(f.bytes_in), tx.saturating_add(f.bytes_out))
                    },
                );
                // The borrow guards are dropped before the send await.
                let sys = sys_sampler.sample(&overlay_view_tx.borrow(), tunnel_bytes);
                // NAT-traversal health. `None` only while the overlay runtime
                // hasn't published a gather yet — once it has, a measured 0 is
                // reported as 0, which is the value the server actually needs
                // (it means this node can't hole-punch at all).
                let srflx_count = overlay_view_tx
                    .borrow()
                    .srflx
                    .as_ref()
                    .map(|s| s.candidates.len().min(u8::MAX as usize) as u8);
                // C4 stage 2 — advertise the live warm allocation's relayed
                // address so the server holds it pair-less: a peer whose
                // pair to this node dies can dial it WITHOUT a coordination
                // round-trip through this (possibly captured) WS.
                let warm_relay = overlay_view_tx
                    .borrow()
                    .warm_relay
                    .as_ref()
                    .filter(|w| w.state == "live")
                    .and_then(|w| w.relayed.clone());
                // FR-43 P2c — announce capabilities only when they have
                // CHANGED. Caps travel once in `rc:agent.hello`, which is too
                // early for a macOS daemon: it must say hello immediately, and
                // the GUI worker whose permissions it reports attaches later
                // (or never, when nobody is logged in).
                //
                // ⚠️ Sending them every beat would be ~200 bytes of nothing on
                // a frequent message. `None` means "no news", not "no caps".
                let caps_now = delegate.as_ref().and_then(|d| d.effective_permissions());
                // FR-85 P3b — the owner's remote-recording gate is live, so its
                // word is news too: an OFF must stop the hub granting RECORD
                // within a beat, not at the next reconnect.
                //
                // FR-85 P1e-mac — on a supervised Mac, the WORKER's word: a
                // delegated session records there, with the person's recorder
                // and gates, while this root daemon can record nothing. PRIMARY
                // ORG ONLY, like delegation itself: a secondary org's session is
                // never handed to the worker, so its row keeps our own caps.
                let record_now = ctx
                    .is_primary
                    .then(|| delegate.as_ref().and_then(|d| d.effective_record()))
                    .flatten()
                    .unwrap_or_else(record_caps);
                let keep_busy_now = crate::keep_busy::advertised();
                let sas_now = sas_advertised();
                let desktop_now = crate::desktop_brief::current();
                let exec_system_now = crate::exec_service::advertised_for(&cfg.agent_id);
                let ssh_system_now =
                    crate::ssh_service::advertised_for(&cfg.agent_id, cfg.ssh_enabled);
                // FR-99 P1b — the owner's privacy switch is live: an OFF must
                // stop the hub granting PRIVACY within a beat.
                let privacy_now: Vec<String> = crate::privacy::current_words()
                    .into_iter()
                    .map(|w| w.wire().to_string())
                    .collect();
                // FR-101 P2b — the owner's floor is live too: a new `off` must
                // reach the hub's strip (and its reason) within a beat.
                let session_policy_now = crate::session_policy::caps_policy();
                let relay_server_now = relay_server_ready();
                let relay_derp_now = relay_derp_bridge_ready();
                let mgmt_entry_port_now = if ctx.is_primary {
                    crate::mgmt_entry::listening_port()
                } else {
                    None
                };
                let default_route_vpn_now = crate::egress_probe::default_route_vpn();
                let sw_now = crate::encode::sw_capacity::libvpx_444_sustain_fps();
                let caps = if relay_server_now == last_announced_relay_server
                    && relay_derp_now == last_announced_relay_derp
                    && mgmt_entry_port_now == last_announced_mgmt_entry_port
                    && default_route_vpn_now == last_announced_default_route_vpn
                    && sw_now == last_announced_sw
                    && caps_now == last_announced_permissions
                    && record_now == last_announced_record
                    && keep_busy_now == last_announced_keep_busy
                    && sas_now == last_announced_sas
                    && desktop_now == last_announced_desktop
                    && exec_system_now == last_announced_exec_system
                    && ssh_system_now == last_announced_ssh_system
                    && privacy_now == last_announced_privacy
                    && session_policy_now == last_announced_session_policy
                {
                    None
                } else {
                    last_announced_relay_server = relay_server_now;
                    last_announced_relay_derp = relay_derp_now;
                    last_announced_mgmt_entry_port = mgmt_entry_port_now;
                    last_announced_default_route_vpn = default_route_vpn_now;
                    last_announced_permissions = caps_now.clone();
                    last_announced_record = record_now.clone();
                    last_announced_keep_busy = keep_busy_now;
                    last_announced_sas = sas_now;
                    last_announced_desktop = desktop_now;
                    last_announced_exec_system = exec_system_now;
                    last_announced_ssh_system = ssh_system_now;
                    last_announced_privacy = privacy_now;
                    last_announced_session_policy = session_policy_now;
                    last_announced_sw = sw_now;
                    // Our own caps AS THE HELLO BUILT THEM — the server replaces
                    // its stored blob with this, so anything the hello carried
                    // (`multi_org` `tun`, `record`) must be here too — with the
                    // worker's permissions substituted: codecs and encoders
                    // stay OURS, because we are the half that answers
                    // `rc:session.request` (the P2b-3 lesson).
                    let mut c = stub_caps(
                        cfg.overlay_multi_org,
                        ctx.is_primary,
                        crate::mgmt_entry::allowed_port(cfg).is_some(),
                        default_route_vpn_now,
                        ctx.cleanup_wake().is_some(),
                    );
                    crate::exec_service::apply_word(&mut c.rpc, exec_system_now);
                    crate::ssh_service::apply_word(&mut c.rpc, ssh_system_now);
                    crate::session_table::apply_resume_word(&mut c.rpc, survive);
                    c.record = record_now;
                    if let Some((perms, has_input)) = caps_now {
                        c.permissions = Some(perms);
                        c.has_input_permission = has_input;
                    }
                    info!(
                        permissions = ?c.permissions,
                        record = ?c.record,
                        desktop = ?c.desktop,
                        "announcing changed capabilities on the heartbeat (FR-43 P2c)"
                    );
                    Some(Box::new(c))
                };
                let hb = ClientMsg::AgentHeartbeat {
                    rss_mb: sys.rss_mb,
                    cpu_pct: sys.cpu_pct,
                    active_sessions: peers.len().min(u8::MAX as usize) as u8,
                    sys: Some(sys),
                    srflx_count,
                    warm_relay,
                    // Live companion version reported by the companion itself
                    // over the LocalAPI (`CompanionHello`), or `None` when no
                    // companion is connected (never read from a file on disk).
                    companion_version: crate::companion::connected_version(),
                    caps,
                    // FR-92 P5b — where keep busy runs, for the device list.
                    keep_busy: crate::keep_busy::brief(),
                };
                if let Err(e) = send_msg(&mut ws, &hb).await {
                    warn!(%e, "heartbeat send failed — will reconnect");
                    peers.end_connection(ConnExit::HeartbeatSendFailed).await;
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                    return Err(ConnectError::Transient(e.context("heartbeat send")));
                }
                // Wave 2 — one `rc:session.stats` per LIVE session, on the
                // heartbeat's own 30 s tick (no extra timer, and it stops
                // by construction when the session map empties). The
                // server folds these into `remote_sessions.stats`, which
                // recorded zeros for every session before this.
                for (session_id, peer) in peers.iter() {
                    // FR-102 P9d — one helper, shared with the carrier-ready
                    // arm, and it queues on EACH PEER'S OWN sender (the FR-43
                    // seam), never on this loop's WS: a delegated session's
                    // sample must reach the server under the daemon's
                    // identity, the one its row carries. Peers may therefore
                    // hold different senders, so one peer's full or closed
                    // queue — or its telemetry timing out — skips that peer
                    // and never stops the others.
                    send_one_session_stats(*session_id, peer, ctx.pump).await;
                }
                // FR-130 P2b (B7) — and the delegated table's, each on its link.
                if let Some(s) = side.as_ref() {
                    for (session_id, peer) in s.table.iter() {
                        send_one_session_stats(*session_id, peer, ctx.pump).await;
                    }
                }
                watchdog::tick(ctx.pump);
            }
            Some(cancel_req) = rpc_cancel_rx.recv(), if _rpc_cancel_guard.is_some() => {
                let _stage = watchdog::enter(ctx.pump, "rpc_cancel");
                let json = encode_rpc_cancel_frame(
                    &cancel_req.request_id,
                    &cancel_req.target,
                    cancel_req.force,
                );
                match send_frame(&mut ws, Message::text(json)).await {
                    Ok(()) => {
                        info!(
                            request_id = %cancel_req.request_id,
                            target = %cancel_req.target,
                            force = cancel_req.force,
                            "rc:rpc.cancel sent over signaling"
                        );
                        let _ = cancel_req.ack_tx.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = cancel_req.ack_tx.send(Err(format!(
                            "failed to send rc:rpc.cancel over signaling: {e}"
                        )));
                        Err(e).context("sending rc:rpc.cancel")?;
                    }
                }
            }
            Some(mut outbound_msg) = outbound_rx.recv() => {
                let _stage = watchdog::enter(ctx.pump, "outbound");
                // FR-52 P4 — the choke point for answers this process did not
                // build itself: a GUI worker's (FR-43), relayed up by the
                // delegation host. An external session's answer is sealed
                // here; one that cannot be sealed is replaced by the
                // session's end — never sent bare.
                if !crate::extauth::seal_outbound(remote_cfg, &mut outbound_msg)
                    && let ClientMsg::SdpAnswer { session_id, .. } = outbound_msg
                {
                    crate::extauth::end_session(remote_cfg, session_id);
                    outbound_msg = ClientMsg::Terminate {
                        session_id,
                        reason: EndReason::AgentHangup,
                        limit: None,
                    };
                }
                // FR-100 P1b — and an in-org answer is signed here, with the
                // device key the worker never holds, against the offer the
                // daemon noted before delegating it. Whatever the worker put
                // in `peer_auth` is replaced. (A Terminate passes untouched.)
                crate::peer_auth::sign_outbound(
                    remote_cfg.peer_auth_offers(),
                    remote_cfg.config_path(),
                    &cfg.tenant_id,
                    &cfg.agent_id,
                    remote_cfg.peer_auth_policy(),
                    &mut outbound_msg,
                );
                let mut rc_quic_grant: Option<crate::rc_quic_host::RcQuicSessionGrant> = None;
                match &outbound_msg {
                    ClientMsg::Consent {
                        session_id,
                        granted: true,
                        ..
                    } => {
                        if let Some(quic_host) = ctx.effective_rc_quic_host() {
                            let perms = pending_permissions
                                .get(session_id)
                                .copied()
                                .unwrap_or_default();
                            let (controller_name, input_mode, silent_monitor, session_tenant_id) =
                                pending_session_meta
                                    .get(session_id)
                                    .map(|m| {
                                        (
                                            m.0.clone(),
                                            m.1.map(|im| match im {
                                                meshharbor_remote_control::models::InputMode::Free => {
                                                    crate::input::arbiter::Mode::Free
                                                }
                                                meshharbor_remote_control::models::InputMode::Exclusive => {
                                                    crate::input::arbiter::Mode::Exclusive
                                                }
                                            }),
                                            m.9,
                                            m.10.clone(),
                                        )
                                    })
                                    .unwrap_or_else(|| {
                                        ("Controller".to_string(), None, false, cfg.tenant_id.clone())
                                    });
                            let bridge_ctx = crate::rc_quic_host::RcQuicSessionBridgeContext {
                                session_id: *session_id,
                                permissions: perms,
                                controller_name,
                                input_mode,
                                silent_monitor,
                                tenant_id: if session_tenant_id.is_empty() {
                                    cfg.tenant_id.clone()
                                } else {
                                    session_tenant_id
                                },
                                encoder_preference,
                                signaling_outbound: Some(outbound_tx.clone()),
                            };
                            rc_quic_grant =
                                Some(quic_host.register_live_rc_session_with_context(bridge_ctx));
                        }
                    }
                    ClientMsg::Consent {
                        session_id,
                        granted: false,
                        ..
                    }
                    | ClientMsg::Terminate { session_id, .. } => {
                        if let Some(quic_host) = ctx.effective_rc_quic_host() {
                            quic_host.revoke_session(&session_id.to_hex());
                        }
                        clear_pending_session(
                            session_id,
                            &mut pending_codecs,
                            &mut pending_transports,
                            &mut pending_chroma,
                            &mut pending_chunk_framing,
                            &mut pending_wire_caps,
                            &mut pending_audio,
                            &mut pending_permissions,
                            &mut pending_session_meta,
                        );
                    }
                    _ => {}
                }
                let sent = if let Some(ref grant) = rc_quic_grant {
                    send_msg_with_rc_quic_grant(&mut ws, &outbound_msg, grant).await
                } else {
                    send_msg(&mut ws, &outbound_msg).await
                };
                if let Err(e) = sent {
                    match outbound_msg {
                        ClientMsg::VpnUsageReport { records, .. } => {
                            if let Some(vpn) = ctx.vpn.as_ref() {
                                vpn.requeue_usage_records(records);
                            }
                        }
                        ClientMsg::PublicIngressTelemetry { reports } => {
                            if let Some(sup) = ctx.public_ingress.as_ref() {
                                sup.requeue_telemetry(reports);
                            }
                        }
                        ClientMsg::PublicIngressDial { stream_id, .. } => {
                            if let Some(sup) = ctx.public_ingress.as_ref() {
                                sup.handle_dial_error(
                                    &stream_id,
                                    "control_ws_disconnected".to_string(),
                                    "control websocket disconnected while dialing target".to_string(),
                                );
                            }
                        }
                        ClientMsg::RpcResult {
                            request_id,
                            exit_code,
                            stdout,
                            stderr,
                            truncated,
                            duration_ms,
                            error,
                            process_outcome,
                            containment_status,
                            output_drain_status,
                            truncated_stdout_bytes,
                            truncated_stderr_bytes,
                        } => {
                            let stdout_bytes = stdout.as_bytes().to_vec();
                            let stderr_bytes = stderr.as_bytes().to_vec();
                            crate::exec::shared_outbox().enqueue_result(
                                request_id,
                                crate::exec::ExecOutcome {
                                    exit_code,
                                    stdout,
                                    stderr,
                                    stdout_bytes,
                                    stderr_bytes,
                                    truncated,
                                    duration_ms,
                                    error,
                                    process_outcome: process_outcome.unwrap_or_default(),
                                    containment_status: containment_status.unwrap_or_default(),
                                    output_drain_status: output_drain_status.unwrap_or_default(),
                                    truncated_stdout_bytes,
                                    truncated_stderr_bytes,
                                    ..Default::default()
                                },
                            );
                        }
                        _ => {}
                    }
                    // A failed control-WS write means the connection is
                    // done — warn-and-continue only deferred the cycle to
                    // the RX deadline (~80 s of dead air), and a WEDGED
                    // send never surfaces on the read side at all. Same
                    // teardown as every other fatal arm.
                    warn!(%e, "failed to flush peer-originated message — will reconnect");
                    peers.end_connection(ConnExit::OutboundFlushFailed).await;
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                    return Err(ConnectError::Transient(e.context("outbound flush")));
                }
                watchdog::tick(ctx.pump);
            }
            Some(sid) = carrier_ready_rx.recv() => {
                let _stage = watchdog::enter(ctx.pump, "carrier_ready");
                // FR-102 P9d — the carrier observation for a LIVE session just
                // landed (`session_carrier::observe` set the OnceLock and
                // signalled). Send ONE `rc:session.stats` for it NOW, by the
                // SAME road the 30 s tick uses: this loop's `peers` to find
                // the peer, and the peer's OWN sender (the FR-43 seam) to
                // carry the sample — this loop's `outbound_tx`, which the arm
                // above flushes to the WS one hop later, or the delegation
                // channel for a delegated session, relayed by the daemon
                // under its own identity. So a session that ends before the
                // next tick still records its carrier. The 30 s tick is
                // unchanged and keeps re-sending it (the server's `$set` is
                // idempotent).
                //
                // A session already gone — ended between the signal and here —
                // is no longer in `peers`: nothing to send, which is exactly
                // the weak-handle property P9c kept. A full or closed sender
                // is logged by the shared helper, never fatal, and the next
                // tick retries.
                if let Some(peer) = peers
                    .get(&sid)
                    .or_else(|| side.as_ref().and_then(|s| s.table.get(&sid)))
                {
                    send_one_session_stats(sid, peer, ctx.pump).await;
                }
                watchdog::tick(ctx.pump);
            }
            Some((session_hex, allow)) = consent_rx.recv() => {
                let _stage = watchdog::enter(ctx.pump, "consent");
                // FR-27 — an Approve/Deny from the NATIVE panel. Routed
                // through the broker, not applied here, so it passes the same
                // live-prompt gate as a LocalAPI or CLI decision: an answer
                // only counts for a question the broker is actively asking,
                // which is what makes pre-approval unrepresentable.
                let recorded = consent_broker.record_decision(&session_hex, allow);
                info!(
                    session = %session_hex, allow, recorded,
                    "native consent panel decision"
                );
                // Take the panel down either way. If the broker refused it,
                // the prompt it belonged to is already over, and a panel left
                // on screen for a resolved session is its own bug.
                indicator.hide_prompt(&session_hex);
                watchdog::tick(ctx.pump);
            }
            // FR-130 — what the last connection kept waits for its claim here:
            // a deadline, a kept peer's own end, a net change's close.
            event = peers.next_event() => {
                let _stage = watchdog::enter(ctx.pump, "kept_sessions");
                peers.serve(event).await;
                crate::gpu_clock::on_sessions_changed(peers.len());
                watchdog::tick(ctx.pump);
            }
            // FR-130 P2b (B4) — the daemon's orders about the delegated
            // sessions it will claim, and their table's events.
            event = next_side(side) => {
                let _stage = watchdog::enter(ctx.pump, "delegated_sessions");
                serve_side(side, event).await;
                watchdog::tick(ctx.pump);
            }
            Some((sid, end)) = device_end(kill_rx, idle_rx) => {
                let _stage = watchdog::enter(ctx.pump, "device_end");
                // FR-130 P2b (B7) — a session of the worker's delegated table:
                // its end, and the audit's last sample before it, go up the
                // channel through that table, which never waits (F3). The road
                // comes from the table, never from the peer's sender, which is
                // its link's.
                if let Some(s) = side.as_mut()
                    && s.table.holds(&sid)
                {
                    end_delegated_by_device(&mut s.table, sid, end, true).await;
                    clear_pending_session(
                        &sid,
                        &mut pending_codecs,
                        &mut pending_transports,
                        &mut pending_chroma,
                        &mut pending_chunk_framing,
                        &mut pending_wire_caps,
                        &mut pending_audio,
                        &mut pending_permissions,
                        &mut pending_session_meta,
                    );
                    crate::extauth::end_session(remote_cfg, sid);
                    watchdog::tick(ctx.pump);
                    continue;
                }
                // FR-101 P4b-2 — a hand-back from an idle watcher races the
                // session's own end; one this connection no longer holds has
                // nothing left to end (a disconnect closed every peer).
                if end == DeviceEnd::Idle && !peers.holds(&sid) {
                    debug!(session_id = %sid, "idle limit reached for a session no longer held — nothing to end");
                    continue;
                }
                // Viewee clicked "Disconnect" in the on-screen overlay: the
                // Windows badge, or the companion banner over LocalAPI. Or
                // (P4b-2) the session sat idle past its limit: the same end,
                // said the same way, under its own reason.
                //
                // FR-27 P10 — SAY it first, then close. The hub forwards the
                // Terminate to the controller before it echoes it back here
                // (the echo handler is idempotent), so the viewer learns that
                // the person at the device ended the session BEFORE its peer
                // dies, closes as such, and does not reconnect on its own.
                // Closing first made the browser read a plain drop and come
                // back within 3 s, hanging the old session up itself — which
                // is why the audit used to say `controller_hangup` (the P10
                // field log). The peer closes after a short grace, in a task
                // of its own, so this loop is never held.
                match end {
                    DeviceEnd::HostDisconnect => {
                        info!(session_id = %sid, "viewee requested disconnect via overlay badge")
                    }
                    DeviceEnd::Idle => {
                        info!(session_id = %sid, "idle limit reached — ending the session")
                    }
                }
                // FR-130 — a session the last connection kept, its claim not
                // answered yet: it ends as in a gap, and its end goes out here.
                if peers.end_kept_by_device(sid, end.terminate(sid), end.label(), host_disconnect_grace()) {
                    crate::gpu_clock::on_sessions_changed(peers.len());
                    watchdog::tick(ctx.pump);
                    continue;
                }
                // FR-85 P3b-3 — the person at the device sent the controller
                // away: a recording of this session STOPS now, rather than
                // wait for the controller to come back (a drop does wait). An
                // idle end is final in the same way: the viewer does not
                // reconnect from it.
                #[cfg(feature = "recording")]
                crate::recording::remote::host_ended(sid);
                // Control ends at the click, not after the grace: no input,
                // clipboard, files or frames from here on, while the bare
                // connection waits for the viewer to hear why.
                let peer = peers.take(&sid, "device_end");
                if let Some(peer) = &peer {
                    peer.stop_serving();
                    // FR-101 P3 — the audit's last sample, while the server
                    // still holds the session live (the terminate follows).
                    //
                    // ⚠️ Deliberately NOT the per-peer road the live samples
                    // take (`send_one_session_stats`, FR-102 P9d): this one
                    // must land BEFORE the terminate directly below it, and
                    // the server drops a sample once `ended_at` is set — on
                    // the peer's queue, the direct terminate write would
                    // overtake it. Pre-existing follow-up, out of P9d's
                    // scope: `delegated_out` is connection-wide, so on a
                    // supervised Mac a worker's OWN session (its own row)
                    // goes up the delegation channel here too, under the
                    // daemon's identity, and the server drops it as another
                    // device's. A fix needs the terminate on the same queue
                    // as the sample, or a per-session delegation marker.
                    if let Some(stats) = final_session_stats(sid, peer).await
                        && let Err(e) =
                            reply_for_session(&mut ws, delegated_out.as_ref(), &stats).await
                    {
                        debug!(session_id = %sid, %e, "final session stats send failed");
                    }
                }
                // A delegated session (a supervised Mac) speaks through the
                // daemon's WS, the way its answer and its ICE did.
                let grace = match reply_for_session(
                    &mut ws,
                    delegated_out.as_ref(),
                    &end.terminate(sid),
                )
                .await
                {
                    Ok(()) => host_disconnect_grace(),
                    Err(e) => {
                        warn!(
                            session_id = %sid, %e, reason = end.label(),
                            "host disconnect: could not tell the server — closing the peer now"
                        );
                        Duration::ZERO
                    }
                };
                // The FR-27 field logs key on the host-disconnect line as it
                // reads; the idle end says its own.
                let grace_ms = grace.as_millis() as u64;
                match end {
                    DeviceEnd::HostDisconnect => info!(
                        session_id = %sid,
                        reason = end.label(),
                        grace_ms,
                        "host disconnect: told the server; the peer closes after the grace"
                    ),
                    DeviceEnd::Idle => info!(
                        session_id = %sid,
                        reason = end.label(),
                        grace_ms,
                        "idle limit: told the server; the peer closes after the grace"
                    ),
                }
                if let Some(peer) = peer {
                    let label = end.label();
                    tokio::spawn(async move {
                        tokio::time::sleep(grace).await;
                        close_within_budget(peer.close(), sid, label).await;
                    });
                }
                crate::gpu_clock::on_sessions_changed(peers.len());
                if let Some(quic_host) = ctx.effective_rc_quic_host() {
                    quic_host.revoke_session(&sid.to_hex());
                }
                clear_pending_session(
                    &sid,
                    &mut pending_codecs,
                    &mut pending_transports,
                    &mut pending_chroma,
                    &mut pending_chunk_framing,
                    &mut pending_wire_caps,
                    &mut pending_audio,
                    &mut pending_permissions,
                    &mut pending_session_meta,
                );
                crate::extauth::end_session(remote_cfg, sid);
                indicator.hide_session(sid.to_hex());
                notify_rc_session_lifecycle_changed();
                watchdog::tick(ctx.pump);
            }
            Some(reap) = tunnel_reap_rx.recv() => {
                let _stage = watchdog::enter(ctx.pump, "tunnel_reap");
                // #1754 — a tunnel peer reports its client gone (a pool DC
                // closed, the peer connection Failed, the QUIC connection
                // ended). Until now only `rc:tunnel.terminate` and the WS
                // ending removed a peer, so a client that never sent its
                // terminate left its sockets in these maps for the life of
                // the connection.
                //
                // Both maps at once: a session is on exactly one data plane,
                // and the helper says which. A report for a session neither
                // map holds is the ordinary case, not an error — a peer
                // closed by the terminate arm reports its OWN close (the
                // DCs' EOF, then `Closed`), and a parked QUIC peer's report
                // can arrive after the reclaim already dropped it.
                let sid = reap.session_id;
                let Some(held) = take_reaped_tunnel_peer(sid, &mut tunnel_peers, &mut tunnel_quic_peers) else {
                    debug!(session_id = %sid, signal = %reap.signal, "tunnel reap for a session no map holds — already gone");
                    continue;
                };
                info!(
                    session_id = %sid,
                    signal = %reap.signal,
                    transport = held.transport(),
                    "tunnel peer's client is gone — reaping the session (#1754)"
                );
                match held {
                    ReapedTunnelPeer::WebRtc(peer) => {
                        // Same bound as every other close site: a webrtc
                        // close on a captured network must not stall this
                        // loop into the watchdog.
                        close_within_budget(peer.close(), sid, "tunnel_remote_gone").await;
                    }
                    ReapedTunnelPeer::Quic(peer) => peer.close(),
                }
                shared_ssh.end(sid);
                shared_leases.end(sid);
                // Tell the server, which relays it to the client if one is
                // somehow still registered (the server does not clean the
                // session up on our word — the client's own terminate does
                // that, and its echo back to us finds an empty map).
                let _ = send_msg(
                    &mut ws,
                    &ClientMsg::TunnelTerminate {
                        session_id: sid,
                        reason: CloseReason::IoError,
                    },
                )
                .await;
                watchdog::tick(ctx.pump);
            }
            Some(outcome) = quic_setup_rx.recv() => {
                let _stage = watchdog::enter(ctx.pump, "quic_setup");
                // #1761 — a TURN-relayed QUIC setup finished on its task.
                // `settle` decides against this connection's in-flight
                // entries: the attempt still held and not cancelled is
                // inserted; a cancelled or late one (a terminate arrived
                // meanwhile, or the setup outlived the connection that
                // started it) has been closed inside `settle` — never
                // inserted, never merely dropped (#1754). The candidates
                // that arrived while the peer was being built are
                // permitted BEFORE the ready goes out, so the client's
                // opening Initials meet their TURN permission.
                let sid = outcome.session_id;
                match pending_quic_setups.settle(outcome) {
                    Settled::Ready { peer, candidates } => {
                        crate::tunnel::quic_setup::permit_candidates(&peer, sid, &candidates).await;
                        let ready = ClientMsg::TunnelQuicReady {
                            session_id: sid,
                            cert_fingerprint: peer.cert_fingerprint().to_string(),
                            addrs: peer.addrs(),
                            derp_pubkey: None,
                        };
                        if let Some(displaced) = tunnel_quic_peers.insert(sid, peer) {
                            // Only an R3-reclaimed peer could already sit
                            // here. One peer per session: closed, so its
                            // accept task cannot later reap the new one.
                            warn!(session_id = %sid, "tunnel quic: a peer already held this session — closing the displaced one");
                            displaced.close();
                        }
                        let _ = outbound_tx.send(ready).await;
                        info!(session_id = %sid, buffered_candidates = candidates.len(), "agent QUIC peer ready; rc:tunnel.quic.ready sent");
                    }
                    Settled::Failed(QuicSetupError::Allocate(e)) => {
                        warn!(session_id = %sid, %e, "tunnel quic: TURN allocate failed — no QUIC relay this session");
                    }
                    Settled::Failed(QuicSetupError::Setup(e)) => {
                        warn!(session_id = %sid, %e, "tunnel quic: AgentQuicPeer setup failed");
                    }
                    Settled::Closed { verdict, had_peer } => {
                        info!(session_id = %sid, ?verdict, had_peer, "tunnel quic: setup result not inserted — closed (#1761)");
                    }
                }
                watchdog::tick(ctx.pump);
            }
            // FR-43 P2b-2 — an rc message the root daemon delegated to us.
            //
            // It runs through the SAME `handle_server_msg` with the SAME
            // session state as our own sessions: the session ids come from the
            // daemon's device row and cannot collide with ours, and everything
            // downstream differs only in the sender the peer is built with.
            //
            // The argument list is duplicated from the `ws.next()` arm below
            // rather than hoisted, because hoisting it would mean restructuring
            // that arm's nested parse/intercept chain — a bigger change than
            // this feature. Divergence is a compile error, so the duplication
            // cannot rot silently.
            Some(inbound) = next_delegated(&mut delegated_in) => {
                let _stage = watchdog::enter(ctx.pump, "delegated");
                watchdog::tick(ctx.pump);
                let delegated_msg = match inbound {
                    // The parameters the daemon resolved, arriving ahead of the
                    // offer that consumes them. Populating the SAME maps the
                    // `Request` arm would have means the `SdpOffer` handler
                    // needs no delegation-specific branch at all.
                    crate::delegate::WorkerInbound::Params(p) => {
                        match meshharbor_id::ObjectId::parse_str(&p.session_id) {
                            Ok(sid) => {
                                if !shared_leases.note_optional(sid, p.shared_lease.as_ref()) {
                                    continue;
                                }
                                pending_codecs.insert(sid, p.codec);
                                pending_transports.insert(sid, p.transport);
                                pending_chroma.insert(sid, p.chroma);
                                pending_chunk_framing.insert(sid, p.chunk_framing);
                                pending_wire_caps.insert(sid, p.wire_caps);
                                pending_audio.insert(sid, p.audio);
                                pending_permissions.insert(sid, p.permissions);
                                // FR-130 P2b (B2) — the daemon will claim this
                                // one: its messages go to the delegated table.
                                if let Some(s) = side.as_mut() {
                                    s.note_params(sid, p.keepable);
                                }
                                // FR-85 P1e-mac — the record context the daemon
                                // resolved. This worker is the half that records:
                                // it owns the peer, and its recorder runs as the
                                // person, in their GUI session. None from an older
                                // daemon (or an unparseable id): the channel then
                                // refuses `unavailable`, as before.
                                let record = p.record.and_then(|r| {
                                    Some(RecordMeta {
                                        controller_user_id: meshharbor_id::ObjectId::parse_str(
                                            &r.controller_user_id,
                                        )
                                        .ok()?,
                                        prompt_window: r.prompt_window_ms.map(Duration::from_millis),
                                        owner_side_approved: false,
                                        approved_ask_bits: 0,
                                    })
                                });
                                // #1882 — the daemon's overlay decision, with its
                                // overlay blocks: this worker runs no overlay to
                                // read them from. An older daemon sends none,
                                // which is the default — off.
                                pending_session_meta.insert(
                                    sid,
                                    (
                                        p.controller_name,
                                        p.input_mode,
                                        p.asking_org,
                                        record,
                                        p.rc_overlay.unwrap_or_default(),
                                        // FR-101 P4b-2 — the idle limit is
                                        // this worker's to keep: it owns the
                                        // peer, the input and the screen. An
                                        // older daemon sends none.
                                        p.idle_secs,
                                        // FR-99 P3b — and so is the lock ask.
                                        p.lock_on_end,
                                        None,
                                        p.initial_resolution,
                                        p.silent_monitor,
                                        p.tenant_id,
                                    ),
                                );
                                info!(session_id = %sid, "delegation: session params received");
                            }
                            Err(e) => {
                                warn!(%e, sid = %p.session_id, "delegation: unparseable session id");
                            }
                        }
                        continue;
                    }
                    crate::delegate::WorkerInbound::Msg(m) => *m,
                };
                info!(
                    kind = crate::delegate::server_msg_kind(&delegated_msg),
                    "delegation: serving a delegated rc message"
                );
                // FR-130 P2b (B2) — a session the daemon will claim is served
                // on the delegated table; everything else as today.
                let on_side = side.as_ref().is_some_and(|s| s.serves(&delegated_msg));
                let served_id = crate::delegate::server_session_id(&delegated_msg);
                let ended = matches!(delegated_msg, ServerMsg::Terminate { .. });
                let table: &mut SessionTable = match side.as_mut() {
                    Some(s) if on_side => &mut s.table,
                    _ => &mut *peers,
                };
                let default_attest = ServerFrameAttestation::default();
                handle_server_msg(
                    ctx,
                    &cfg.tenant_id,
                    &mut ws,
                    delegated_msg,
                    &default_attest,
                    &mut shared_leases,
                    &mut shared_ssh,
                    table,
                    &mut pending_codecs,
                    &mut pending_transports,
                    &mut pending_chroma,
                    &mut pending_chunk_framing,
                    &mut pending_wire_caps,
                    &mut pending_audio,
                    &mut pending_permissions,
                    &mut pending_session_meta,
                    &mut tunnel_peers,
                    &mut tunnel_quic_peers,
                    &outbound_tx,
                    tunnel_reap_tx,
                    &mut pending_quic_setups,
                    quic_setup_tx,
                    idle_tx,
                    encoder_preference,
                    &indicator,
                    &consent_broker,
                    &cfg.effective_forward_acl(),
                    &relay_regions_slot,
                    &derp_ticket_slot,
                    cfg,
                    remote_cfg,
                    delegate.as_ref(),
                    delegated_out.as_ref(),
                    carrier_ready_tx,
                    &direct_probe_trigger,
                )
                .await?;
                if on_side
                    && let Some(s) = side.as_mut()
                    && let Some(sid) = served_id
                {
                    s.served(sid, ended);
                }
            }
            maybe_msg = ws.next() => match maybe_msg {
                Some(Ok(Message::Text(text))) => {
                    let _stage = watchdog::enter(ctx.pump, "ws.text");
                    last_rx = std::time::Instant::now();
                    watchdog::tick(ctx.pump);
                    let frame_attest = extract_server_frame_attestation(&text);
                    match serde_json::from_str::<ServerMsg>(&text) {
                        Ok(parsed) => {
                            // #2551 — which message this arm is handling: the
                            // dispatch below awaits per message.
                            watchdog::stage(
                                ctx.pump,
                                format!("ws.text:{}", server_msg_tag(&text).unwrap_or("?")),
                            );
                            let parsed = match parsed {
                                // Only an authenticated connection may nudge its own enrollment.
                                // Never dispatch forwarded desktop messages as host cleanup.
                                ServerMsg::InviteCleanupRetry { invite_id, expected_revision } => {
                                    if let Some(wake) = ctx.cleanup_wake() {
                                        wake.request(&ctx.token, &cfg.server_url, &cfg.tenant_id,
                                            &cfg.agent_id, &invite_id, expected_revision);
                                    }
                                    continue;
                                }
                                // MeshHarbor — the owner's account request. Off the
                                // pump (it may run useradd/dscl) and always answered,
                                // because the owner's request is parked on it.
                                ServerMsg::LocalAccountsRequest { request_id, op } => {
                                    let cfg = cfg.clone();
                                    let tx = outbound_tx.clone();
                                    tokio::spawn(async move {
                                        // FR-129 — creating a login account is a way in no
                                        // code protects: a two-factor device creates none.
                                        let refused = matches!(
                                            op,
                                            meshharbor_remote_control::signaling::LocalAccountOp::Create { .. }
                                        ) && meshharbor_node_core::two_factor::active();
                                        let result = if refused {
                                            Err("two-factor is on: create accounts on the device itself"
                                                .to_string())
                                        } else {
                                            tokio::task::spawn_blocking(move || {
                                                crate::local_accounts::handle(&cfg, &op)
                                            })
                                            .await
                                            .unwrap_or_else(|e| {
                                                Err(format!("account task failed: {e}"))
                                            })
                                        };
                                        let (accounts, error) = match result {
                                            Ok(a) => (a, None),
                                            Err(e) => {
                                                warn!(%e, "local accounts: request refused");
                                                (Vec::new(), Some(e))
                                            }
                                        };
                                        let _ = tx
                                            .send(ClientMsg::LocalAccountsResult { request_id, accounts, error })
                                            .await;
                                    });
                                    continue;
                                }
                                ServerMsg::ManagedForwardSet { forwards } => {
                                    if managed_forward_tx
                                        .try_send(crate::managed_forward::Cmd::Set(forwards))
                                        .is_err()
                                    {
                                        warn!("managed forward: runner busy; this set is dropped, the next push supersedes it");
                                    }
                                    continue;
                                }
                                ServerMsg::ManagedForwardConfirm { generation } => {
                                    // Awaited, not dropped: a lost confirm
                                    // would roll a good change back.
                                    let _ = managed_forward_tx
                                        .send(crate::managed_forward::Cmd::Confirm(generation))
                                        .await;
                                    continue;
                                }
                                other => other,
                            };
                            // M2 — explicit fatal goodbye or receive-only containment
                            // immediately revokes daemon-level managed forwards
                            // (whereas transient WS disconnects preserve them across
                            // reconnect grace and reconcile diff-only).
                            if matches!(
                                &parsed,
                                ServerMsg::Goodbye {
                                    reason: AgentCloseReason::AgentDeleted
                                        | AgentCloseReason::PolicyRejected,
                                    ..
                                }
                            ) {
                                let _ = managed_forward_tx
                                    .try_send(crate::managed_forward::Cmd::Revoke);
                            }
                            if let ServerMsg::OverlayNetmap { network, .. } = &parsed
                                && network.self_receive_only
                            {
                                let _ = managed_forward_tx
                                    .try_send(crate::managed_forward::Cmd::Revoke);
                            }
                            // Phase 3b: route `rc:overlay.*` to the node
                            // runtime; everything else falls through to the
                            // normal dispatch below.
                            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                            if let ServerMsg::OverlayJoinRefused { reason, .. } = &parsed
                                && !reason.is_retryable()
                            {
                                // FR-139 — terminal join refusal revokes local offline cache.
                                let org_key = cfg.org_runtime_key();
                                crate::overlay_cache::delete_cache(
                                    remote_cfg.config_path(),
                                    &org_key,
                                );
                                crate::overlay::drop_runtime_slot(&org_key);
                                if let Ok(tid_oid) = meshharbor_id::ObjectId::parse_str(&cfg.tenant_id)
                                    && let Some(hub) = crate::local_http_api::primary_hub()
                                {
                                    hub.session_stream
                                        .clear_authorized_remote_peers_for_tenant(tid_oid);
                                }
                            }
                            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                            if let ServerMsg::OverlayNetmap { network, .. } = &parsed {
                                let org_key = cfg.org_runtime_key();
                                if network.self_receive_only {
                                    if crate::overlay_cache::accept_containment_revision(
                                        &org_key,
                                        network.auth_revision,
                                        true,
                                    ) {
                                        crate::p2pctl::set_org_receive_only(&org_key, true);
                                        crate::p2pctl::purge_all_offline_caps();
                                        crate::overlay_cache::purge_and_suspend_receive_only(
                                            remote_cfg.config_path(),
                                            &org_key,
                                            &cfg.tenant_id,
                                        );
                                        crate::kwg_fastlane::engage_receive_only_containment();
                                        crate::bulk_v3_broker::engage_receive_only_containment();
                                        if let Ok(tid_oid) =
                                            meshharbor_id::ObjectId::parse_str(&cfg.tenant_id)
                                            && let Some(hub) = crate::local_http_api::primary_hub()
                                        {
                                            hub.session_stream
                                                .clear_authorized_remote_peers_for_tenant(tid_oid);
                                        }
                                    }
                                } else if overlay_evt_tx.is_none()
                                    && crate::overlay_cache::accept_containment_revision(
                                        &org_key,
                                        network.auth_revision,
                                        false,
                                    )
                                {
                                    // When `OverlayRuntime` IS running (`overlay_evt_tx.is_some()`),
                                    // lifting containment happens ONLY after `OverlayRuntime` validates
                                    // `accept_netmap_version`, identity, and ingress rules and emits
                                    // its authoritative `NetmapSnapshot` in `overlay.rs` (R3-#7).
                                    crate::p2pctl::set_org_receive_only(&org_key, false);
                                    crate::overlay_cache::clear_receive_only_for_org(
                                        remote_cfg.config_path(),
                                        &org_key,
                                    );
                                    if !crate::overlay_cache::is_any_receive_only(
                                        remote_cfg.config_path(),
                                    ) {
                                        crate::bulk_v3_broker::clear_receive_only_containment();
                                    }
                                    crate::overlay_cache::reconcile_receive_only_markers_from_config(
                                        remote_cfg.config_path(),
                                    );
                                }
                            }
                            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                            let parsed = match &overlay_evt_tx {
                                Some(tx) => {
                                    if matches!(parsed, ServerMsg::OverlayNetmap { .. })
                                        && !ctx.live_netmap_applied.load(Ordering::SeqCst)
                                        && pending_live_netmap_rx.is_none()
                                    {
                                        let mut rx = overlay_view_tx.subscribe();
                                        rx.borrow_and_update();
                                        pending_live_netmap_rx = Some(rx);
                                    }
                                    match crate::overlay::intercept(tx, parsed, ctx.is_primary, &cfg.agent_id, &cfg.tenant_id) {
                                        Some(p) => p,
                                        None => continue,
                                    }
                                }
                                None => parsed,
                            };
                            // P3b-2 PR-C: route client-bound tunnel replies to
                            // this daemon's originated flows; everything else
                            // (incl. the target-side tunnel messages) falls
                            // through to `handle_server_msg` unchanged.
                            let parsed = match crate::tunnel::client_mgr::intercept_server_msg(
                                &tunnel_hub,
                                parsed,
                            ) {
                                Some(p) => p,
                                None => continue,
                            };
                            match handle_server_msg(
                                ctx,
                                &cfg.tenant_id,
                                &mut ws,
                                parsed,
                                &frame_attest,
                                &mut shared_leases,
                                &mut shared_ssh,
                                peers,
                                &mut pending_codecs,
                                &mut pending_transports,
                                &mut pending_chroma,
                                &mut pending_chunk_framing,
                                &mut pending_wire_caps,
                                &mut pending_audio,
                                &mut pending_permissions,
                                &mut pending_session_meta,
                                &mut tunnel_peers,
                                &mut tunnel_quic_peers,
                                &outbound_tx,
                                tunnel_reap_tx,
                                &mut pending_quic_setups,
                                quic_setup_tx,
                                idle_tx,
                                encoder_preference,
                                &indicator,
                                &consent_broker,
                                &cfg.effective_forward_acl(),
                                &relay_regions_slot,
                                &derp_ticket_slot,
                                cfg,
                                remote_cfg,
                                delegate.as_ref(),
                                // A message off our OWN control WS is never a
                                // delegated one — its replies belong here.
                                None,
                                carrier_ready_tx,
                                &direct_probe_trigger,
                            )
                            .await
                            {
                                Ok(()) => {}
                                Err(ConnectError::FatalGoodbye {
                                    reason,
                                    message,
                                    ..
                                }) => {
                                    return Err(ConnectError::FatalGoodbye {
                                        reason,
                                        message,
                                        session_token: token.clone(),
                                    });
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        // A parse failure has TWO causes that this arm used to
                        // report as one, and the difference is the difference
                        // between noise and an outage.
                        //
                        // Something that is not ours at all (a proxy's keepalive,
                        // a future frame family) is genuinely ignorable — debug.
                        //
                        // But a frame whose `t` starts with `rc:` IS ours and
                        // failed to decode, which means the server sent
                        // something this build cannot read and the frame is
                        // being dropped whole. For an `rc:overlay.netmap` that
                        // is the entire mesh: no address, no peers, and — at
                        // debug — no sign of it. That is not hypothetical: a
                        // REQUIRED field the client never reads (`epoch`) is
                        // enough to trigger it, and the message would have
                        // claimed the frame was "non-rc:*" while naming an
                        // `rc:` tag in its own payload.
                        //
                        // Deliberately not fatal: dropping one frame is still
                        // better than exiting, and an old agent meeting a new
                        // frame family must keep running. It just has to SAY so.
                        Err(e) => {
                            let tag = serde_json::from_str::<serde_json::Value>(&text)
                                .ok()
                                .and_then(|v| v.get("t")?.as_str().map(str::to_string));
                            match tag {
                                Some(t) if t.starts_with("rc:") => warn!(
                                    %e, %t,
                                    "DROPPED a meshharbor frame this build cannot decode — the \
                                     server sent a shape we do not understand; anything it \
                                     carried (a netmap, a session) did not arrive"
                                ),
                                _ => debug!(%e, text = %text.as_str(), "ignoring non-rc:* frame"),
                            }
                        }
                    }
                }
                Some(Ok(Message::Ping(data))) => {
                    let _stage = watchdog::enter(ctx.pump, "ws.ping");
                    last_rx = std::time::Instant::now();
                    if let Err(e) = send_frame(&mut ws, Message::Pong(data)).await {
                        warn!(%e, "pong reply failed — will reconnect");
                        peers.end_connection(ConnExit::PongReplyFailed).await;
                        close_all_tunnel_peers(&mut tunnel_peers).await;
                        park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                        return Err(ConnectError::Transient(e.context("ws pong")));
                    }
                    watchdog::tick(ctx.pump);
                }
                Some(Ok(Message::Close(_))) | None => {
                    let _stage = watchdog::enter(ctx.pump, "ws.close");
                    info!("ws closed by peer");
                    peers.end_connection(ConnExit::ServerClosed).await;
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                    return Ok(());
                }
                Some(Err(e)) => {
                    let _stage = watchdog::enter(ctx.pump, "ws.error");
                    peers.end_connection(ConnExit::ReadError).await;
                    close_all_tunnel_peers(&mut tunnel_peers).await;
                    park_survived_quic_peers(&mut tunnel_quic_peers, &org_key).await;
                    return Err(ConnectError::Transient(anyhow::Error::new(e).context("ws read")));
                }
                Some(Ok(Message::Pong(payload))) => {
                    let _stage = watchdog::enter(ctx.pump, "ws.pong");
                    last_rx = std::time::Instant::now();
                    // Zombie-slow WS detector (see [`WS_PONG_RTT_DEGRADED`]):
                    // match the echoed payload to its ping so a late pong from
                    // an already-timed-out ping neither clears the newer probe
                    // nor double-books a second strike.
                    match ping_tracker.on_pong(&payload, ws_epoch) {
                        PongVerdict::LateAlreadyCounted => {
                            debug!(
                                "late pong for already-timed-out control WS ping received; keeping replacement ping in flight"
                            );
                        }
                        PongVerdict::Foreign => {}
                        PongVerdict::Measured(rtt) => {
                            if rtt >= WS_PONG_RTT_DEGRADED {
                                slow_pongs += 1;
                                warn!(
                                    rtt_s = rtt.as_secs(),
                                    strikes = slow_pongs,
                                    "control WS pong RTT degraded"
                                );
                                if slow_pongs >= WS_PONG_RTT_STRIKES {
                                    if slowness_treadmill_holds(slowness_cycles, ws_epoch.elapsed())
                                    {
                                        warn!(
                                            rtt_s = rtt.as_secs(),
                                            treadmill_cycles = *slowness_cycles,
                                            "control WS degraded but HELD — fresh connections re-throttled repeatedly, cycling is not improving the path; keeping the alive-but-slow WS (deadness still convicts via the rx deadline)"
                                        );
                                        slow_pongs = 0;
                                    } else {
                                        peers.end_connection(ConnExit::PongRttDegraded).await;
                                        close_all_tunnel_peers(&mut tunnel_peers).await;
                                        park_survived_quic_peers(
                                            &mut tunnel_quic_peers,
                                            &org_key,
                                        )
                                        .await;
                                        return Err(ConnectError::Transient(anyhow::anyhow!(
                                            "control WS degraded: pong rtt {} s ({} consecutive over \
                                             the {} s bound) — cycling to a fresh connection",
                                            rtt.as_secs(),
                                            slow_pongs,
                                            WS_PONG_RTT_DEGRADED.as_secs()
                                        )));
                                    }
                                }
                            } else {
                                slow_pongs = 0;
                            }
                        }
                    }
                    watchdog::tick(ctx.pump);
                }
                // Binary / raw frames — any inbound frame proves the link
                // is alive.
                Some(Ok(_)) => {
                    let _stage = watchdog::enter(ctx.pump, "ws.other");
                    last_rx = std::time::Instant::now();
                }
            }
        }
    }
}

/// Tell the server what this device did with a pushed desired-config
/// (`docs/remote-config.md`).
///
/// Fire-and-forget, mirroring `ssh::ActivitySink::report` and for the same
/// reason: a full outbound queue means the connection is already struggling,
/// and losing a status line must never be allowed to stall the WS receive path
/// that produced it. The daemon log always has the same information.
///
/// `detail` is redacted and capped BEFORE it leaves the host — it is an error
/// string we did not compose, so it gets the same treatment as any other text
/// this daemon ships off the machine.
fn report_config_status(
    outbound_tx: &mpsc::Sender<ClientMsg>,
    revision: u64,
    outcome: meshharbor_remote_control::models::ConfigOutcome,
    detail: Option<&str>,
) {
    use meshharbor_remote_control::models::ConfigReport;

    let detail = detail.map(|d| {
        let mut s = crate::exec::redactor().apply(d);
        if s.chars().count() > ConfigReport::MAX_DETAIL {
            s = s.chars().take(ConfigReport::MAX_DETAIL).collect();
            s.push('…');
        }
        s
    });
    let msg = ClientMsg::ConfigStatus {
        revision,
        outcome,
        live: Vec::new(),
        needs_restart: Vec::new(),
        detail,
    };
    if outbound_tx.try_send(msg).is_err() {
        debug!("rc:agent.config_status dropped (outbound queue full or closed)");
    }
}

/// FR-40 — the device's answer to `rc:agent.key_rotate`, on every outcome.
/// Same fire-and-forget rule as [`report_config_status`]; `detail` is
/// redacted and capped before it leaves the host. Only PUBLIC keys are ever
/// passed here — the frame has no field for anything else, by construction.
fn report_key_rotated(
    outbound_tx: &mpsc::Sender<ClientMsg>,
    request_id: &str,
    outcome: meshharbor_remote_control::models::KeyRotationOutcome,
    old_public_key: Option<&str>,
    new_public_key: Option<&str>,
    key_epoch: u32,
    detail: Option<&str>,
) {
    use meshharbor_remote_control::models::KeyRotationReport;

    let detail = detail.map(|d| {
        let mut s = crate::exec::redactor().apply(d);
        if s.chars().count() > KeyRotationReport::MAX_DETAIL {
            s = s.chars().take(KeyRotationReport::MAX_DETAIL).collect();
            s.push('…');
        }
        s
    });
    let msg = ClientMsg::KeyRotated {
        request_id: request_id.to_string(),
        outcome,
        old_public_key: old_public_key.map(str::to_string),
        new_public_key: new_public_key.map(str::to_string),
        key_epoch,
        detail,
    };
    if outbound_tx.try_send(msg).is_err() {
        debug!("rc:agent.key_rotated dropped (outbound queue full or closed)");
    }
}

/// FR-40 P1c — a `rotated` report to re-send on the NEXT session of the org
/// that rotated. The first copy rides the session that is about to end and
/// can be lost — in the second field run the server never received it and
/// resolved `delivered` for a rotation it had itself verified at the join.
/// The re-send rides a healthy socket; the server's conditional write makes
/// the duplicate harmless.
struct PendingRotationReport {
    request_id: String,
    old_public_key: Option<String>,
    new_public_key: String,
    key_epoch: u32,
}

/// Keyed per org (tenant id): every org loop lives in this one daemon and
/// must only re-send its OWN rotation.
fn pending_rotation_reports() -> &'static std::sync::Mutex<HashMap<String, PendingRotationReport>> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<HashMap<String, PendingRotationReport>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn drain_pending_rotation_report(tenant_id: &str, outbound_tx: &mpsc::Sender<ClientMsg>) {
    let pending = pending_rotation_reports()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(tenant_id);
    if let Some(p) = pending {
        info!(
            request_id = %p.request_id,
            key_epoch = p.key_epoch,
            "rc:agent.key_rotated — re-sending the rotation report on the new session"
        );
        report_key_rotated(
            outbound_tx,
            &p.request_id,
            meshharbor_remote_control::models::KeyRotationOutcome::Rotated,
            p.old_public_key.as_deref(),
            Some(&p.new_public_key),
            p.key_epoch,
            None,
        );
    }
}

/// FR-40 — the device's own floor between two rotations of ONE org's key.
/// The server enforces the same ceiling; this one survives a server that
/// does not.
const KEY_ROTATION_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// `true` (and stamps now) when no rotation for `tenant_id` ran inside
/// [`KEY_ROTATION_MIN_INTERVAL`]. Process-wide, keyed per org, since every
/// org loop lives in this one daemon.
fn key_rotation_ceiling_ok(tenant_id: &str) -> bool {
    static LAST: std::sync::OnceLock<std::sync::Mutex<HashMap<String, std::time::Instant>>> =
        std::sync::OnceLock::new();
    let m = LAST.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut last = m.lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if let Some(prev) = last.get(tenant_id)
        && now.duration_since(*prev) < KEY_ROTATION_MIN_INTERVAL
    {
        return false;
    }
    last.insert(tenant_id.to_string(), now);
    true
}

/// Server-attested sovereignty flags extracted ONLY from an authenticated
/// control-plane WebSocket JSON frame (never from peer/user-controlled channels).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ServerFrameAttestation {
    /// Server-attested Super-Admin sovereignty override permitting secondary-org
    /// VPN control/panel frames to route to the host's singleton `DeviceVpnService`
    /// / `VpnRuntimeManager` while keeping ordinary secondary-org admins blocked.
    superadmin_override: bool,
    /// Optional server-attested authorization basis (`"superadmin"` unlocks
    /// secondary-enrollment Universal Clipboard & Quick Drop delivery).
    auth_basis: Option<String>,
    /// Server-attested override permitting `PublicIngressAccept` on contained,
    /// guest, or ephemeral devices while still rejecting retired/unenrolled hosts.
    allow_contained: bool,
}

impl ServerFrameAttestation {
    fn is_superadmin_auth_basis(&self) -> bool {
        self.auth_basis
            .as_deref()
            .is_some_and(|b| b.eq_ignore_ascii_case("superadmin"))
    }

    /// Authorize VPN topology/config/probe/panel/command dispatch on this enrollment.
    /// Retired or unenrolled hosts ALWAYS fail closed regardless of superadmin attestation.
    fn allows_vpn_on_enrollment(
        &self,
        is_primary: bool,
        host_retired: bool,
        host_unenrolled: bool,
    ) -> bool {
        if host_retired || host_unenrolled {
            return false;
        }
        is_primary || self.superadmin_override || self.is_superadmin_auth_basis()
    }

    /// Authorize account-relay frames (`AccountClipboardSync`, `QuickDropSignal`).
    /// Retired or unenrolled hosts ALWAYS fail closed regardless of superadmin attestation.
    fn allows_account_relay_on_enrollment(
        &self,
        is_primary: bool,
        host_retired: bool,
        host_unenrolled: bool,
    ) -> bool {
        if host_retired || host_unenrolled {
            return false;
        }
        is_primary || self.is_superadmin_auth_basis()
    }
}

fn extract_server_frame_attestation(raw_json: &str) -> ServerFrameAttestation {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return ServerFrameAttestation::default();
    };
    extract_server_frame_attestation_value(&val)
}

fn extract_server_frame_attestation_value(val: &serde_json::Value) -> ServerFrameAttestation {
    let top_override = val
        .get("superadmin_override")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let env_override = val
        .get("envelope")
        .and_then(|e| e.get("superadmin_override"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let auth_basis = val
        .get("auth_basis")
        .or_else(|| val.get("envelope").and_then(|e| e.get("auth_basis")))
        .or_else(|| val.get("item").and_then(|i| i.get("auth_basis")))
        .or_else(|| val.get("payload").and_then(|p| p.get("auth_basis")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let allow_contained = val
        .get("allow_contained")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    ServerFrameAttestation {
        superadmin_override: top_override || env_override,
        auth_basis,
        allow_contained,
    }
}

fn resolve_vpn_for_frame(
    ctx: &OrgCtx,
    frame_attest: &ServerFrameAttestation,
) -> Option<Arc<crate::vpn::VpnRuntimeManager>> {
    let host_retired = ctx.retired.load(Ordering::Acquire);
    let host_unenrolled = ctx.unenrolled;
    if !frame_attest.allows_vpn_on_enrollment(ctx.is_primary, host_retired, host_unenrolled) {
        return None;
    }
    ctx.vpn.clone().or_else(crate::vpn::primary_vpn_manager)
}

fn authorize_vpn_command_frame(
    ctx: &OrgCtx,
    frame_attest: &ServerFrameAttestation,
    envelope: &serde_json::Value,
) -> bool {
    let host_retired = ctx.retired.load(Ordering::Acquire);
    let host_unenrolled = ctx.unenrolled;
    if host_retired || host_unenrolled {
        return false;
    }
    let env_superadmin = envelope
        .get("superadmin_override")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || envelope
            .get("auth_basis")
            .and_then(|v| v.as_str())
            .is_some_and(|b| b.eq_ignore_ascii_case("superadmin"));
    frame_attest.allows_vpn_on_enrollment(ctx.is_primary, host_retired, host_unenrolled)
        || env_superadmin
}

fn authorize_account_relay_frame(
    ctx: &OrgCtx,
    frame_attest: &ServerFrameAttestation,
    body: &serde_json::Value,
) -> bool {
    let host_retired = ctx.retired.load(Ordering::Acquire);
    let host_unenrolled = ctx.unenrolled;
    if host_retired || host_unenrolled {
        return false;
    }
    let body_superadmin = body
        .get("auth_basis")
        .and_then(|v| v.as_str())
        .is_some_and(|b| b.eq_ignore_ascii_case("superadmin"));
    frame_attest.allows_account_relay_on_enrollment(
        ctx.is_primary,
        host_retired,
        host_unenrolled,
    ) || body_superadmin
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_msg(
    ctx: &OrgCtx,
    // R4 — this org's tenant id (OrgCtx carries only the label); the
    // quic-derp-v1 setup arm resolves its DERP mux by tenant.
    tenant_id: &str,
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    msg: ServerMsg,
    frame_attest: &ServerFrameAttestation,
    shared_leases: &mut crate::shared_lease::SharedLeases,
    shared_ssh: &mut crate::ssh_shared_bridge::SharedSshTargets,
    peers: &mut SessionTable,
    pending_codecs: &mut HashMap<meshharbor_id::ObjectId, String>,
    pending_transports: &mut HashMap<meshharbor_id::ObjectId, Option<String>>,
    pending_chroma: &mut HashMap<meshharbor_id::ObjectId, Option<String>>,
    pending_chunk_framing: &mut HashMap<meshharbor_id::ObjectId, bool>,
    pending_wire_caps: &mut HashMap<meshharbor_id::ObjectId, crate::peer::SessionWireCaps>,
    pending_audio: &mut HashMap<meshharbor_id::ObjectId, bool>,
    pending_permissions: &mut HashMap<
        meshharbor_id::ObjectId,
        meshharbor_remote_control::permissions::Permissions,
    >,
    pending_session_meta: &mut HashMap<meshharbor_id::ObjectId, SessionMeta>,
    tunnel_peers: &mut HashMap<meshharbor_id::ObjectId, Arc<crate::tunnel::peer::AgentTunnelPeer>>,
    tunnel_quic_peers: &mut HashMap<
        meshharbor_id::ObjectId,
        Arc<crate::tunnel::quic_peer::AgentQuicPeer>,
    >,
    outbound_tx: &mpsc::Sender<ClientMsg>,
    // #1754 — handed (cloned) to every tunnel peer built here, so it can
    // report its client gone to the reap arm.
    tunnel_reap_tx: &crate::tunnel::reap::ReapSender,
    // #1761 — this connection's TURN-relayed QUIC setups in flight, and the
    // per-org channel their tasks report on.
    pending_quic_setups: &mut crate::tunnel::quic_setup::PendingQuicSetups,
    quic_setup_tx: &crate::tunnel::quic_setup::QuicSetupSender,
    // FR-101 P4b-2 — handed (cloned) to every live session with an idle
    // limit, so its watcher can hand the session back to this org loop's
    // `idle_rx` arm to be ended.
    idle_tx: &mpsc::Sender<meshharbor_id::ObjectId>,
    encoder_preference: crate::encode::EncoderPreference,
    indicator: &ViewerIndicator,
    consent_broker: &crate::consent::ConsentBroker,
    forward_acl: &crate::tunnel::acl::AgentForwardAcl,
    relay_regions_slot: &crate::relay_probe::RegionSlot,
    derp_ticket_slot: &crate::relay_probe::DerpTicketSlot,
    // Multi-org: this loop's OWN enrollment — the server_url + machine
    // identity a pushed `rc:agent.join_org` enrolls with. Never a value
    // taken off the wire.
    agent_cfg: &AgentConfig,
    remote_cfg: &crate::remote_config::RemoteConfigServices,
    // FR-43 P2b — the macOS GUI-worker channel, when one is attached. `None`
    // on every other platform and whenever no worker has attached, and the
    // delegation branch below is then unreachable.
    delegate: Option<&crate::delegate::DelegateHost>,
    // FR-43 P2b-2 — set when THIS message was delegated to us by the root
    // daemon, in which case the session's replies belong on the delegation
    // channel and not on our own control WS. `None` is every ordinary session.
    delegated: Option<&mpsc::Sender<ClientMsg>>,
    // FR-102 P9d — handed to every peer built here so its carrier observation
    // can signal this loop (the `carrier_ready_rx` arm) to send one
    // `rc:session.stats` the moment the carrier is known. This is THIS loop's
    // sender, so the signal reaches the loop whose `peers` map holds the peer
    // — the daemon's, a standalone agent's, or the GUI worker's for a
    // delegated session. The sample itself then leaves through the PEER's
    // own sender, the seam chosen at `AgentPeer::new` below (`delegated` or
    // `outbound_tx`), never through this loop's WS: on a worker that would be
    // the wrong identity for a delegated session, and `delegated` is
    // per-message, not per-connection, because the worker serves its own
    // sessions under its own row as well.
    carrier_ready_tx: &mpsc::Sender<meshharbor_id::ObjectId>,
    // Connection-scoped wake for `_direct_probe` when policy flips `direct: false -> true`.
    direct_probe_trigger: &tokio::sync::Notify,
) -> Result<(), ConnectError> {
    // Do not send a child through the ordinary offer's Off/Audit policy,
    // delegation, or ordinary peer construction.
    if let ServerMsg::FileSdpOffer {
        session_id,
        child_id,
        transfer_id,
        direction,
        sdp,
        ..
    } = &msg
    {
        let admission = check_file_child_offer(
            peers
                .get(session_id)
                .map(AgentPeer::file_child_authorization),
            &msg,
        );
        if let Err(why) = admission {
            debug!(
                %session_id,
                %child_id,
                ?why,
                "file child offer rejected by parent authorization"
            );
            return Ok(());
        }
        if let Some(peer) = peers.get(session_id) {
            match peer
                .accept_file_child_offer_for_direction(
                    *child_id,
                    transfer_id.clone(),
                    *direction,
                    sdp.clone(),
                )
                .await
            {
                Ok(answer_sdp) => {
                    reply_for_session(
                        ws,
                        delegated,
                        &ClientMsg::FileSdpAnswer {
                            session_id: *session_id,
                            child_id: *child_id,
                            transfer_id: transfer_id.clone(),
                            sdp: answer_sdp,
                        },
                    )
                    .await?;
                }
                Err(e) => {
                    peer.complete_file_child(*child_id, transfer_id).await;
                    warn!(%session_id, %child_id, %e, "file child accept_file_child_offer failed");
                }
            }
        }
        return Ok(());
    }
    if let ServerMsg::FileIce {
        session_id,
        child_id,
        transfer_id,
        candidate,
    } = &msg
    {
        if let Some(peer) = peers.get(session_id)
            && let Err(e) = peer
                .add_file_child_ice(*child_id, transfer_id, candidate.clone())
                .await
        {
            debug!(%session_id, %child_id, %e, "file child ICE candidate rejected");
        }
        return Ok(());
    }
    if let ServerMsg::FileChildComplete {
        session_id,
        child_id,
        transfer_id,
    } = &msg
    {
        if let Some(peer) = peers.get(session_id) {
            peer.complete_file_child(*child_id, transfer_id).await;
        }
        return Ok(());
    }
    if let ServerMsg::FileChildRevoke { session_id, reason } = &msg {
        if let Some(pending) = pending_session_meta
            .get(session_id)
            .and_then(|meta| meta.7.as_ref())
        {
            pending.close();
        }
        let _ = crate::files::abort_session_child_uploads(*session_id).await;
        let (closed_children, in_flight_buffered_bytes) = match peers.get(session_id) {
            Some(peer) => peer.revoke_file_children().await,
            None => (0, 0),
        };
        info!(
            %session_id,
            %reason,
            closed_children,
            in_flight_buffered_bytes,
            "file child capability revoked by hub; child transports closed"
        );
        reply_for_session(
            ws,
            delegated,
            &ClientMsg::FileChildRevokeAck {
                session_id: *session_id,
                closed_children,
                in_flight_buffered_bytes,
            },
        )
        .await?;
        return Ok(());
    }
    if let ServerMsg::TunnelTerminate { session_id, .. } = &msg {
        shared_leases.end(*session_id);
        shared_ssh.end(*session_id);
    }
    // FR-129 — on a two-factor device only a session this daemon admitted on its own check (a
    // right code in its `rc:request`) gets a peer. Ahead of the delegation gate below, so a GUI
    // worker never builds one either: a centre that skips the request, and the check with it,
    // gets nothing.
    if let ServerMsg::SdpOffer { session_id, .. } = &msg
        && meshharbor_node_core::two_factor::active()
        && !meshharbor_node_core::two_factor::admitted(&session_id.to_hex())
    {
        warn!(%session_id, "two-factor: an offer for a session this device did not admit — refused");
        reply_for_session(
            ws,
            delegated,
            &ClientMsg::Terminate {
                session_id: *session_id,
                reason: EndReason::AgentHangup,
                limit: None,
            },
        )
        .await?;
        return Ok(());
    }
    let shared_sid = match &msg {
        ServerMsg::SdpOffer { session_id, .. }
        | ServerMsg::SharedLeaseRenewal { session_id, .. }
        | ServerMsg::Terminate { session_id, .. }
        | ServerMsg::Ice { session_id, .. }
        | ServerMsg::SdpAnswer { session_id, .. }
        | ServerMsg::SessionCreated { session_id, .. } => Some(*session_id),
        _ => None,
    };
    let shared_message = shared_sid.is_some_and(|sid| shared_leases.contains(sid))
        || matches!(
            &msg,
            ServerMsg::SdpOffer {
                shared_lease: Some(_),
                ..
            }
        );
    // #1632 — a Terminate takes any consent prompt still standing for its
    // session down with it, and does so AHEAD of the delegation gate below:
    // the prompt is this daemon's (`Request` is never delegated — consent is
    // the enrolled identity's decision), so on a host whose session media was
    // handed to the GUI worker the local `Terminate` arm never runs here, and
    // the prompt would stand for its full window. Not in the arm, then.
    //
    // The broker resolves the prompt task `Cancelled` (which sends no
    // `rc:consent` — the server has already forgotten the session) and its
    // guard removes the `.pending` marker the companion polls. The native
    // panel is hidden here directly rather than waiting for that task to be
    // scheduled; both calls are idempotent and the task hides again anyway.
    if let ServerMsg::Terminate { session_id, .. } = &msg {
        if let Some(pending) = pending_session_meta
            .get(session_id)
            .and_then(|meta| meta.7.as_ref())
        {
            pending.close();
        }
        let session_hex = session_id.to_hex();
        if let Some(quic_host) = ctx.effective_rc_quic_host() {
            quic_host.revoke_session(&session_hex);
        }
        if consent_broker.cancel(&session_hex) {
            info!(%session_id, "consent prompt withdrawn — the session was terminated while awaiting consent");
        }
        indicator.hide_prompt(&session_hex);
    }
    // FR-52 P4 — an EXTERNAL session's offer is judged HERE, ahead of the
    // delegation below: its binding lives in this process, and a GUI worker
    // that received the offer would have nothing to check it against. An
    // ordinary session's offer passes untouched. A refused one ends the
    // session rather than being dropped — a controller left waiting for an
    // answer that never comes learns nothing, and neither does the audit.
    if let ServerMsg::SdpOffer {
        session_id,
        sdp,
        extauth_mac,
        ..
    } = &msg
        && let Err(why) =
            crate::extauth::check_offer(remote_cfg, *session_id, sdp, extauth_mac.as_deref())
    {
        warn!(%session_id, why, "external session: offer refused; ending the session");
        crate::extauth::end_session(remote_cfg, *session_id);
        let _ = reply_for_session(
            ws,
            delegated,
            &ClientMsg::Terminate {
                session_id: *session_id,
                reason: EndReason::AgentHangup,
                limit: None,
            },
        )
        .await;
        return Ok(());
    }
    // FR-100 P1b — every offer's ask (a nonce) is noted HERE too, ahead of
    // the delegation below: the daemon signs the answer, whichever process
    // builds it, against the offer that passed through the daemon. Not in a
    // GUI worker handling a delegated offer: it holds no key, and the daemon
    // has already noted this one.
    if delegated.is_none()
        && let ServerMsg::SdpOffer {
            session_id,
            sdp,
            peer_auth,
            ..
        } = &msg
    {
        remote_cfg
            .peer_auth_offers()
            .note_offer(*session_id, sdp, peer_auth.as_ref());
        // FR-100 P1c — and the browser behind it is judged HERE, for the same
        // reason: the pins are the daemon's, and a GUI worker holds none.
        remote_cfg.peer_auth_offers().judge_offer(
            *session_id,
            sdp,
            peer_auth.as_ref(),
            &crate::peer_auth::OfferCheck {
                policy: remote_cfg.peer_auth_policy(),
                config_path: remote_cfg.config_path(),
                tenant_id,
                agent_id: &agent_cfg.agent_id,
            },
        );
    }
    // …and a session's end ends its binding HERE, for the same reason: a
    // delegated `Terminate` never reaches the arm below. (A no-op for every
    // session that was not external.) FR-100 P1b's notes end with it.
    // FR-130 P2b (A7, review HIGH-1) — and for a delegated session the daemon
    // keeps a record of, the record goes here too and its worker is ordered to
    // end it on the lane it serves even while its own socket is down.
    if let ServerMsg::Terminate {
        session_id,
        reason,
        limit,
    } = &msg
    {
        shared_leases.end(*session_id);
        crate::share_files::forget(*session_id);
        crate::extauth::end_session(remote_cfg, *session_id);
        remote_cfg.peer_auth_offers().forget(*session_id);
        peers.drop_record(session_id, reason, limit.as_deref());
    }

    // FR-43 P2b — hand a remote-desktop session to the GUI worker, if there is
    // one. This sits ahead of the whole dispatch rather than inside each of
    // the five handlers: one place to read, one place to audit, and no way for
    // a handler to be added later that quietly forgets to check.
    //
    // ⚠️ `send_to_worker` returning false is NOT an error — it means no worker
    // is attached (or its queue is full), and the message then falls through
    // to the local handlers exactly as before. On a root macOS daemon that
    // local path cannot serve pixels, which is the whole reason P2 exists; but
    // failing SOFT is still right, because the alternative is a session that
    // vanishes rather than one that fails the way it always has.
    //
    // ⚠️ PRIMARY ORG ONLY. The GUI worker is host-global — one screen, one
    // keyboard — while the server models policy per org, so a secondary org's
    // admin must not be able to drive it. Same rule, and the same reason, as
    // `rc:agent.update`, exec and the FR-19 relay: a host-global resource
    // belongs to the enrollment that owns the host.
    if shared_message
        && ctx.is_primary
        && delegated.is_none()
        && let Some(delegate) = delegate
        && shared_sid.is_some_and(|sid| delegate.has_shared_params(sid))
    {
        // No fallback after handing a scoped session over: a queue failure may
        // lose a renewal but can never create a second unscoped peer owner.
        let _ = delegate.send_to_worker(&msg);
        return Ok(());
    }
    // FR-130 P2b (A3, review LOW-1) — the attach generation is read BEFORE an
    // offer crosses: a channel that ends between the send and the record
    // leaves the record under the generation of the worker that got the offer,
    // which is gone, and so never claimed or counted. None off the host.
    let offer_generation = peers.live_generation();
    // FR-130 P2b (A1) — routing first, then delegation: while this loop keeps
    // (P4-0: a window open, or a session still kept), a session its own table
    // holds is served here, and its `Terminate` or `Ice` never crosses to a
    // worker that attached since. Otherwise the gate is today's.
    if let Some(delegate) = delegate
        && ctx.is_primary
        && !shared_message
        && crate::delegate::delegable_inbound(&msg)
        && !crate::delegate::served_by_daemon(
            peers.keeping(),
            crate::delegate::server_session_id(&msg).is_some_and(|s| peers.holds(&s)),
        )
        && delegate.send_to_worker(&msg)
    {
        tracing::debug!(
            kind = crate::delegate::server_msg_kind(&msg),
            "delegated an rc message to the GUI worker"
        );
        // FR-130 P2b (A3) — a keepable session's offer crossed: the daemon
        // keeps a record of it, to claim it through this socket's loss.
        if let ServerMsg::SdpOffer { session_id, .. } = &msg {
            peers.cross_offer(*session_id, offer_generation);
        }
        return Ok(());
    }

    // Service-typed ACKs cannot renew another service even with a matching SID.
    let msg = match msg {
        ServerMsg::SharedLeaseRenewal {
            session_id,
            grant_id,
            lease_epoch,
            challenge_id,
        } => match shared_leases.renew(session_id, grant_id, &lease_epoch, challenge_id) {
            Some(offer) => offer,
            None => return Ok(()),
        },
        ServerMsg::SharedSshLeaseRenewal {
            session_id,
            grant_id,
            lease_epoch,
            challenge_id,
        } => match shared_leases.renew_ssh(session_id, grant_id, &lease_epoch, challenge_id) {
            Some(offer) => offer,
            None => return Ok(()),
        },
        other => other,
    };
    if let ServerMsg::TunnelSdpOffer { session_id, .. } = &msg
        && !shared_leases.offer(*session_id, &msg, outbound_tx)
    {
        return Ok(());
    }
    if let ServerMsg::TunnelIce {
        session_id,
        candidate,
    } = &msg
        && shared_leases.hold_ice(*session_id, candidate)
    {
        return Ok(());
    }
    if let ServerMsg::SdpOffer { session_id, .. } = &msg
        && !shared_leases.offer(*session_id, &msg, delegated.unwrap_or(outbound_tx))
    {
        return Ok(());
    }
    if let ServerMsg::Ice {
        session_id,
        candidate,
    } = &msg
        && shared_leases.hold_ice(*session_id, candidate)
    {
        return Ok(());
    }
    let mut pending_file_child_parent = PendingFileChildParent::from_server_request(
        &msg,
        &agent_cfg.agent_id,
        delegated.is_some() || (ctx.is_primary && delegate.is_some()),
    );
    match msg {
        ServerMsg::SharedSshSetup { session_id, setup } => {
            // FR-129 — a share link's SSH has nobody with the device's authenticator app: a
            // two-factor device refuses it. Server-attested superadmin bridges bypass
            // two-factor ONLY when the device is active/enrolled and not protected.
            let host_inactive = !ctx.is_active_enrolled_host();
            let protected_refusal = setup.superadmin_override && agent_cfg.protected;
            let superadmin_bypass =
                !host_inactive && setup.superadmin_override && !agent_cfg.protected;
            let two_factor = !superadmin_bypass && meshharbor_node_core::two_factor::active();
            if host_inactive {
                warn!(%session_id, "retired or unenrolled device refused shared/superadmin SSH setup");
            } else if protected_refusal {
                warn!(%session_id, "protected device refused superadmin bridge SSH setup");
            } else if two_factor {
                info!(%session_id, "two-factor: a shared SSH session refused");
            }
            let accepted = !host_inactive && !protected_refusal && !two_factor && {
                #[cfg(feature = "ssh-server")]
                {
                    let descriptor = setup.shared_lease.clone();
                    let services = crate::ssh::SessionServices {
                        power_activity: Some(crate::power::shared_activity().clone()),
                        asker: crate::ssh::Asker::Here {
                            broker: consent_broker.clone(),
                            indicator: indicator.clone(),
                        },
                        activity: crate::ssh::ActivitySink::new(agent_cfg, outbound_tx.clone()),
                        lifecycle: Some(crate::ssh::ActivitySink::always(outbound_tx.clone())),
                    };
                    shared_ssh.note(session_id, setup, agent_cfg, services)
                        && shared_leases.note_ssh(session_id, descriptor)
                }
                #[cfg(not(feature = "ssh-server"))]
                {
                    let _ = setup;
                    false
                }
            };
            if !accepted {
                shared_ssh.end(session_id);
                shared_leases.end(session_id);
            }
            let _ = outbound_tx.try_send(ClientMsg::SharedSshPrepared {
                session_id,
                accepted,
            });
        }
        ServerMsg::SharedSshForward {
            session_id,
            flow_id,
        } => {
            if let Some(peer) = tunnel_peers.get(&session_id).cloned() {
                shared_ssh.forward(session_id, flow_id, peer, outbound_tx.clone());
            } else {
                let _ = outbound_tx.try_send(ClientMsg::TcpForwardReject {
                    session_id,
                    flow_id,
                    kind: meshharbor_remote_control::signaling::RejectKind::AclDenied,
                    reason: "Scoped SSH peer is not available".into(),
                });
            }
        }
        ServerMsg::Request {
            shared_lease,
            session_id,
            controller_user_id,
            controller_name,
            permissions,
            consent_timeout_secs,
            browser_caps,
            preferred_transport,
            chroma_pref,
            chunk_framing,
            audio_enabled,
            consent_mode,
            host_prompt_timeout_secs,
            input_mode,
            tenant_name,
            rc_overlay,
            zone_route,
            // FR-101 P2b — the org's policy; applied below with the device's
            // own floor, once the consent mode is resolved.
            session_policy,
            // FR-101 P4b-2 — the idle limit, kept here once the session is live.
            idle_secs,
            // FR-99 P3b — the device's lock ask, taken into the decision at
            // the session's start.
            lock_on_end,
            external,
            initial_resolution,
            two_factor_code,
            continues,
            silent_monitor,
            superadmin_override,
        } => {
            if !ctx.is_active_enrolled_host() {
                warn!(%session_id, %controller_user_id, "retired or unenrolled device refused rc:request");
                let _ = outbound_tx.try_send(ClientMsg::Consent {
                    session_id,
                    granted: false,
                    reason: Some("retired_or_unenrolled".to_string()),
                });
                return Ok(());
            }
            if superadmin_override && agent_cfg.protected {
                warn!(%session_id, %controller_user_id, "protected device refused superadmin remote desktop override");
                let _ = outbound_tx.try_send(ClientMsg::Consent {
                    session_id,
                    granted: false,
                    reason: Some("protected".to_string()),
                });
                return Ok(());
            }
            let superadmin_rc_bypass = superadmin_override && !agent_cfg.protected;
            // FR-130 — sessions kept through the last socket's loss hold the
            // device's capacity until their claim is answered: a new one is
            // refused as busy, never served beside a kept peer. Silent admin
            // monitors bypass this so monitoring can attach to a live host.
            if !silent_monitor && peers.full_beside_kept() {
                info!(
                    %session_id,
                    held = peers.len(),
                    "rc:session.request refused as busy: kept sessions hold this device's capacity (FR-130)"
                );
                // P2a-2 (L7) — never lost to a full queue.
                peers.queue_end(ClientMsg::Terminate {
                    session_id,
                    reason: EndReason::AgentHangup,
                    limit: None,
                });
                return Ok(());
            }
            // FR-141 — check whether this request continues a recently live
            // session interrupted by a graceful daemon restart (single-use,
            // <= 120 s, same org & controller, no permission/audio escalation,
            // identical 2FA enrollment assurance, and compatible consent authority).
            let current_two_factor_fp = meshharbor_node_core::two_factor::enrollment_fingerprint();
            let requires_owner_side_consent = matches!(
                consent_mode,
                Some(meshharbor_remote_control::models::ConsentMode::Email)
                    | Some(meshharbor_remote_control::models::ConsentMode::Push)
            );
            let matched_continuity = if let Some(prev_sid) = continues
                && shared_lease.is_none()
                && external.is_none()
            {
                let org_key = agent_cfg.org_runtime_key();
                let prior_ask_bits = crate::rc_continuity::peek_approved_ask_bits(
                    prev_sid,
                    &org_key,
                    controller_user_id,
                );
                let pre_mask = crate::session_policy::mask_with_prior_ask_approvals(
                    permissions,
                    audio_enabled,
                    session_policy,
                    crate::session_policy::device_policy(),
                    false,
                    prior_ask_bits,
                );
                let pre_audio = pre_mask.audio_enabled
                    && audio_enabled
                    && !crate::encode::caps::detect().audio.is_empty();
                crate::rc_continuity::take_matching(crate::rc_continuity::MatchRequest {
                    prev_sid,
                    org_id: &org_key,
                    controller_user_id,
                    requested_permissions_bits: pre_mask.permissions.bits(),
                    requested_audio: pre_audio,
                    current_two_factor_fp: current_two_factor_fp.as_deref(),
                    requires_owner_side_consent,
                })
            } else {
                None
            };
            let continued = matched_continuity.is_some();
            // FR-129 — a device with two-factor on asks for a code on every session, checked
            // HERE by the daemon before anything else: the centre only relayed it. A share
            // link's or an outsider's session has nobody with the device's authenticator app,
            // so it is refused outright; a person's session without a right code is refused
            // with the reason, so the viewer asks for one.
            if meshharbor_node_core::two_factor::active() {
                if shared_lease.is_some() || external.is_some() {
                    info!(%session_id, %controller_user_id, "two-factor: a shared or external session refused");
                    let _ = reply_for_session(
                        ws,
                        delegated,
                        &ClientMsg::Terminate {
                            session_id,
                            reason: EndReason::AgentHangup,
                            limit: None,
                        },
                    )
                    .await;
                    return Ok(());
                }
                let session_hex = session_id.to_hex();
                // A request the hub replays after this socket reconnected — or
                // a verified FR-141 restart continuation — was admitted already:
                // its code is used, and checking it again would end the person's session.
                if superadmin_rc_bypass {
                    meshharbor_node_core::two_factor::admit(&session_hex);
                    info!(%session_id, %controller_user_id, "two-factor: admitted via verified superadmin override");
                } else if continued {
                    meshharbor_node_core::two_factor::admit(&session_hex);
                    info!(%session_id, %controller_user_id, "two-factor: admitted via FR-141 restart continuity");
                } else if !meshharbor_node_core::two_factor::admitted(&session_hex) {
                    if let Err(r) = meshharbor_node_core::two_factor::check(
                        two_factor_code.as_ref().map(|c| c.as_str()),
                    ) {
                        info!(%session_id, %controller_user_id, reason = r.wire(), "two-factor: session refused");
                        let _ = outbound_tx.try_send(ClientMsg::Consent {
                            session_id,
                            granted: false,
                            reason: Some(r.wire().to_string()),
                        });
                        return Ok(());
                    }
                    meshharbor_node_core::two_factor::admit(&session_hex);
                    info!(%session_id, %controller_user_id, "two-factor: code accepted");
                }
            }
            if !shared_leases.note_optional(session_id, shared_lease.as_ref()) {
                let _ = reply_for_session(
                    ws,
                    delegated,
                    &ClientMsg::Terminate {
                        session_id,
                        reason: EndReason::AdminTerminated,
                        limit: None,
                    },
                )
                .await;
                return Ok(());
            }
            // #1882 — the device's overlay decision, resolved HERE, by the
            // daemon: it is the process whose overlay knows the blocks, and a
            // delegated session's worker gets this same value.
            // FR-121 — and the zone rule with it, so a delegated session's
            // worker filters the same addresses.
            let rc_overlay = crate::rc_overlay::RcOverlay::resolve(rc_overlay)
                .with_zone(zone_route.as_deref(), || {
                    crate::rc_local_turn::self_ice_server(&session_id.to_hex())
                });
            // FR-52 P4 — a controller from OUTSIDE the organization. Admitted
            // by THIS device or not at all: bound to a login it verified, under
            // its own ceiling and its own consent mode, never the server's. A
            // refusal ends the session as the device's own act (`AgentHangup`)
            // — reported as "a human refused you", it would be a lie.
            let (permissions, external_consent) = match &external {
                None => (permissions, None),
                Some(grant) => match crate::extauth::admit_session(
                    ctx.is_primary,
                    remote_cfg,
                    grant,
                    controller_user_id,
                    session_id,
                    permissions,
                )
                .await
                {
                    Ok(admitted) => (admitted.permissions, Some(admitted.consent)),
                    Err(why) => {
                        info!(%session_id, %controller_user_id, why, "external session refused by this device");
                        let _ = outbound_tx.try_send(ClientMsg::Terminate {
                            session_id,
                            reason: EndReason::AgentHangup,
                            limit: None,
                        });
                        return Ok(());
                    }
                },
            };
            // FR-100 P1b — an in-org session's controller, for the device's
            // signature over the answer. Noted here, in the daemon, because a
            // request is never delegated: whichever process builds the
            // answer, the daemon signs it. An outsider's session is bound by
            // FR-52's MAC instead, and is not noted.
            if external_consent.is_none() {
                remote_cfg
                    .peer_auth_offers()
                    .note_request(session_id, controller_user_id);
            }
            // Multi-org — WHICH organization is asking. The server's display
            // name when it sent one; otherwise this loop's own org label,
            // which at least distinguishes secondaries.
            //
            // Shown ONLY on a daemon that actually serves more than one
            // enrollment. The line exists to disambiguate, and on a
            // single-org device there is nothing to disambiguate — every
            // request necessarily comes from the one org, so an "On behalf
            // of …" row would be pure chrome on the majority of installs.
            // A secondary loop is multi-org by definition; the primary
            // checks whether any `[[orgs]]` entry rides alongside it (its
            // config keeps them — only the SYNTHESIZED per-org config has
            // `orgs` cleared).
            //
            // FR-52 P4 — an external controller is ALWAYS labelled, single-org
            // device or not: "which org" has an answer everywhere, and it is
            // "none of yours".
            let multi_org = !ctx.is_primary || !agent_cfg.orgs.is_empty();
            let asking_org: Option<String> = if external_consent.is_some() {
                Some(crate::extauth::OUTSIDE_THE_ORG.to_string())
            } else {
                multi_org
                    .then(|| {
                        tenant_name
                            .clone()
                            .or_else(|| (!ctx.is_primary).then(|| ctx.label.clone()))
                    })
                    .flatten()
            };
            // Pick the best codec for this session from the
            // intersection of (browser-advertised, agent-supported).
            // Stashed per session_id so the rc:sdp.offer handler can
            // read it back when building the peer: that's where the
            // track codec + encoder backend are actually bound.
            let our_caps = crate::encode::caps::detect();

            // Phase Y.3: figure out which video transport this
            // session will use. Honour `preferred_transport` only if
            // the agent's own AgentCaps.transports advertises it
            // (browser × agent intersection). Otherwise fall back to
            // the WebRTC video track silently — older agents had no
            // transports field at all.
            let negotiated_transport = preferred_transport.as_deref().and_then(|t| {
                if our_caps.transports.iter().any(|s| s == t) {
                    Some(t.to_string())
                } else {
                    None
                }
            });
            // On the WebRTC track, only a codec the track can encode on this
            // build (`rtp_track_codecs`): a Linux host advertises `av1` for
            // its DataChannel pump, and a track pinned to it ships nothing.
            let chosen = if negotiated_transport.is_none() {
                crate::encode::caps::pick_best_codec(
                    &browser_caps,
                    &crate::encode::caps::rtp_track_codecs(&our_caps.codecs),
                )
            } else {
                crate::encode::caps::pick_best_codec(&browser_caps, &our_caps.codecs)
            };
            pending_codecs.insert(session_id, chosen.clone());
            // Stash for the upcoming SdpOffer handler — that's where
            // AgentPeer::new is called and the media pump is built.
            // Without this stash the negotiation result was logged but
            // not actually applied (the bug Y.3's media-pump branch
            // surfaces).
            pending_transports.insert(session_id, negotiated_transport.clone());
            // rc.62 — stash per-session chroma override so the
            // SdpOffer handler can pass it into `AgentPeer::new` and
            // ultimately into the VP9-444 media pump. Only meaningful
            // when negotiated_transport == data-channel-vp9-444;
            // ignored otherwise.
            pending_chroma.insert(session_id, chroma_pref.clone());
            pending_chunk_framing.insert(session_id, chunk_framing.unwrap_or(false));
            let wire_caps = negotiate_wire_caps(
                negotiated_transport.is_some(),
                chunk_framing.unwrap_or(false),
                &browser_caps,
                &our_caps,
            );
            pending_wire_caps.insert(session_id, wire_caps);
            // Opt-in system audio. Only honour the controller's request
            // when the agent actually advertises an audio codec
            // (`AgentCaps.audio` non-empty ⇒ the `audio` feature is
            // compiled in and cpal/opus are available). Otherwise store
            // `false` so the SdpOffer handler never tries to add a track
            // this build can't feed — matches the transport intersection
            // above.
            //
            // FR-52 P4 — and an EXTERNAL session hears the machine only when
            // its grant carries AUDIO. A ceiling the org or this device set has
            // to bound everything that leaves the host, and system audio does;
            // an ordinary session keeps the historical opt-in unchanged.
            let audio_negotiated = !silent_monitor
                && audio_enabled
                && !our_caps.audio.is_empty()
                && (external_consent.is_none()
                    || permissions
                        .contains(meshharbor_remote_control::permissions::Permissions::AUDIO));
            pending_audio.insert(session_id, audio_negotiated);
            // Clipboard-v2 hardening — stash the session's permission
            // bitfield so the SdpOffer handler can hand it to the
            // AgentPeer's DC handlers for enforcement. Silent monitors are
            // strictly clamped to VIEW | INPUT.
            let permissions = if silent_monitor {
                permissions
                    & (meshharbor_remote_control::permissions::Permissions::VIEW
                        | meshharbor_remote_control::permissions::Permissions::INPUT)
            } else {
                permissions
            };
            pending_permissions.insert(session_id, permissions);
            // P6 — controller name (participants rail / ghost labels) +
            // the device policy's input arbitration mode.
            pending_session_meta.insert(
                session_id,
                (
                    controller_name.clone(),
                    input_mode,
                    asking_org.clone(),
                    None,
                    rc_overlay.clone(),
                    // FR-101 P4b-2 — `None` from an older server: no limit.
                    if silent_monitor { None } else { idle_secs },
                    // FR-99 P3b — `None` from an older server: no ask.
                    if silent_monitor { None } else { lock_on_end },
                    None,
                    if silent_monitor {
                        None
                    } else {
                        initial_resolution.clone()
                    },
                    silent_monitor,
                    agent_cfg.tenant_id.clone(),
                ),
            );
            info!(
                %session_id, %controller_user_id, %controller_name,
                ?permissions, consent_timeout_secs,
                browser_caps = ?browser_caps,
                chosen_codec = %chosen,
                requested_transport = ?preferred_transport,
                negotiated_transport = ?negotiated_transport,
                chroma_pref = ?chroma_pref,
                initial_resolution = ?initial_resolution,
                audio_requested = audio_enabled,
                audio_negotiated,
                consent_mode = ?consent_broker.mode(),
                org = ?asking_org,
                rc_overlay = rc_overlay.allow,
                "incoming session request — running consent broker"
            );
            // FR-27 follow-up (field, 2026-08-30) — the "Being viewed by …"
            // banner + LocalAPI session registry publish are NO LONGER raised
            // here, at request time. They used to go up alongside the consent
            // prompt as defence-in-depth, but "Being viewed by X" is FALSE
            // while consent is still pending — nobody is viewing yet — and next
            // to a "Remote control request" it reads as a contradiction. The
            // `show_session_full` call now fires at PEER-BUILD (`rc:sdp.offer`
            // handler, below), so the banner + registry entry appear only once
            // the session is actually established and pixels flow. That covers
            // every mode uniformly: auto-grant reaches peer-build within ~1 ms
            // (the banner still appears at once, its only defence-in-depth
            // case), while prompt / email / push reach it only after approval.
            // `asking_org` is stashed in `pending_session_meta` for that call.
            // Spawn a task to run the broker decision in the
            // background; auto-grant resolves <1ms, prompt mode can
            // take up to 30s — we MUST NOT block the WS read loop.
            // Decision flows back via outbound_tx as a ClientMsg::Consent.
            // Phase 2 — obey the server's per-session consent directive when
            // present; fall back to the broker's startup mode (local
            // `auto_grant_session`) for an older server that sends none.
            //
            // FR-27 — the ON-HOST window is `host_prompt_timeout_secs`, not
            // `consent_timeout_secs`. They coincide for a plain attended
            // prompt and diverge for `prompt_then_email`, whose session waits
            // minutes for the owner's emailed link while the modal on this
            // screen has no business standing there that long. An older server
            // sends no split, and then the two are the same thing — the
            // pre-FR-27 behaviour, byte for byte.
            let host_window = std::time::Duration::from_secs(
                host_prompt_timeout_secs.unwrap_or(consent_timeout_secs) as u64,
            );
            let directed_mode: Option<crate::consent::Mode> = match external_consent {
                // FR-52 P4 — for an EXTERNAL session the server's directive is
                // not consulted at all: gate 5 is this device's, and
                // `external_consent_mode` is its answer. The local floor below
                // still applies — a device that asks about everyone asks about
                // strangers too.
                Some(crate::extauth::ExternalConsent::Auto) => {
                    Some(crate::consent::Mode::AutoGrant)
                }
                Some(crate::extauth::ExternalConsent::Prompt) => {
                    Some(crate::consent::Mode::Prompt {
                        timeout: host_window,
                    })
                }
                None => consent_mode.map(|m| match m {
                    meshharbor_remote_control::models::ConsentMode::Auto => {
                        crate::consent::Mode::AutoGrant
                    }
                    // Prompt + the async owner-side channels (Email / Push /
                    // PromptThenEmail) all resolve to an on-host prompt at the
                    // agent: the server drives the owner channels itself
                    // (Phase 4) and asks the agent to prompt as the on-console
                    // path/fallback.
                    _ => crate::consent::Mode::Prompt {
                        timeout: host_window,
                    },
                }),
            };
            // FR-27 — resolve directive AGAINST the local setting, taking the
            // stricter. This used to be `directed_mode.unwrap_or(local)`, i.e.
            // the directive simply won — so a device that had set
            // `auto_grant_session = false` was silently overridden by a server
            // `Auto`, inverting the gate-4 property exec and SSH are built on.
            let effective_mode = if silent_monitor {
                info!(
                    %session_id,
                    %controller_user_id,
                    "rc: auto-granting silent admin monitoring session (no host prompt)"
                );
                crate::consent::Mode::AutoGrant
            } else if superadmin_rc_bypass {
                info!(
                    %session_id,
                    %controller_user_id,
                    "rc: auto-granting verified superadmin remote desktop session (Rule 8)"
                );
                crate::consent::Mode::AutoGrant
            } else if continued {
                info!(
                    %session_id,
                    prev_session_id = ?continues,
                    %controller_user_id,
                    "rc: auto-continuing remote control session after device restart (FR-141)"
                );
                crate::consent::Mode::AutoGrant
            } else {
                crate::consent::strictest_of(directed_mode, consent_broker.mode(), host_window)
            };
            // FR-101 P2b — the session policy, the org's (on the request) and
            // the device owner's floor, applied to the grant BEFORE anything
            // below reads it: the stash the channels enforce, the worker's
            // params, the prompt. The stricter wins, and `ask` survives only a
            // prompt the person here answers, which then names it. The hub has
            // stripped what the org refuses already; this is the half that
            // holds when it did not.
            let prior_ask_bits = matched_continuity
                .as_ref()
                .map_or(0, |m| m.approved_ask_bits);
            let masked = crate::session_policy::mask_with_prior_ask_approvals(
                permissions,
                audio_enabled,
                session_policy,
                crate::session_policy::device_policy(),
                crate::session_policy::person_asked(
                    consent_mode,
                    matches!(effective_mode, crate::consent::Mode::Prompt { .. }),
                ),
                prior_ask_bits,
            );
            if !masked.refused.is_empty() || !masked.ask.is_empty() {
                info!(
                    %session_id,
                    refused = ?masked.refused,
                    ask = ?masked.ask,
                    "session policy applied to the grant"
                );
            }
            let permissions = masked.permissions;
            if let Some(pending) = &mut pending_file_child_parent {
                pending.restrict_permissions(permissions);
            }
            let audio_negotiated = masked.audio_enabled && audio_negotiated;
            pending_permissions.insert(session_id, permissions);
            pending_audio.insert(session_id, audio_negotiated);
            let features_line =
                crate::session_policy::consent_line(&masked.ask).unwrap_or_default();
            // FR-85 P3b / FR-141 — preserve independent host recording approval
            // across restart: never clear `record_prompt_window` solely because
            // desktop continuation resolved as `AutoGrant`.
            let current_record_prompt_window = match crate::consent::strictest_of(
                directed_mode,
                consent_broker.mode(),
                host_window,
            ) {
                crate::consent::Mode::AutoGrant => None,
                crate::consent::Mode::Prompt { timeout } => Some(timeout),
            };
            let prior_record_prompt_window = matched_continuity
                .as_ref()
                .and_then(|m| m.record_prompt_window_ms)
                .map(Duration::from_millis);
            let record_prompt_window =
                match (prior_record_prompt_window, current_record_prompt_window) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            let approved_ask_bits = prior_ask_bits
                | masked.ask.iter().fold(0u8, |acc, f| {
                    acc | match f {
                        crate::session_policy::Feature::Clipboard => {
                            crate::rc_continuity::ASK_BIT_CLIPBOARD
                        }
                        crate::session_policy::Feature::Files => {
                            crate::rc_continuity::ASK_BIT_FILES
                        }
                        crate::session_policy::Feature::Audio => {
                            crate::rc_continuity::ASK_BIT_AUDIO
                        }
                    }
                });
            let owner_side_approved = requires_owner_side_consent;
            if let Some(meta) = pending_session_meta.get_mut(&session_id) {
                if !silent_monitor {
                    meta.3 = Some(RecordMeta {
                        controller_user_id,
                        prompt_window: record_prompt_window,
                        owner_side_approved,
                        approved_ask_bits,
                    });
                    meta.7 = pending_file_child_parent.clone();
                }
            }
            // FR-43 P2b-3 — hand the SAME resolved values to the GUI worker, if
            // one is attached. `Request` is not delegated (consent and the
            // upstream reply belong to the daemon, which is the enrolled
            // identity), but everything it resolves here is consumed by the
            // `SdpOffer` handler — which IS delegated. Without this the worker
            // defaults all seven, and the one that matters silently is
            // `transport`: `None` means the legacy RTP track, so a browser that
            // negotiated `data-channel-h264` gets a black screen while the
            // agent happily encodes into a pipe nobody reads.
            //
            // FR-85 P1e-mac — sent HERE, after the consent mode is resolved, so
            // the record context travels with the rest: a supervised Mac's
            // worker is the half that records, and without it every delegated
            // session's `record` channel refused `unavailable`. Still ahead of
            // the offer that consumes it (the server sends that only after this
            // request is answered), on the same ordered channel.
            if let Some(delegate) = delegate
                && ctx.is_primary
            {
                let sent = delegate.send_params(crate::delegate::DelegateFrame::SessionParams(
                    Box::new(crate::delegate::SessionParams {
                        session_id: session_id.to_hex(),
                        shared_lease: shared_lease.clone(),
                        codec: chosen.clone(),
                        transport: negotiated_transport.clone(),
                        chroma: chroma_pref.clone(),
                        chunk_framing: chunk_framing.unwrap_or(false),
                        audio: audio_negotiated,
                        permissions,
                        wire_caps,
                        controller_name: controller_name.clone(),
                        input_mode,
                        asking_org: asking_org.clone(),
                        record: Some(crate::delegate::DelegatedRecord {
                            controller_user_id: controller_user_id.to_hex(),
                            prompt_window_ms: record_prompt_window
                                .map(|w| u64::try_from(w.as_millis()).unwrap_or(u64::MAX)),
                        }),
                        rc_overlay: Some(rc_overlay.clone()),
                        // FR-101 P4b-2 — the worker keeps the idle limit.
                        idle_secs,
                        // FR-99 P3b — and takes the lock ask into the lock:
                        // the session goes live in its process.
                        lock_on_end,
                        initial_resolution: initial_resolution.clone(),
                        // FR-130 P2b (A2), P4-0 — true only while a window is
                        // open on this connection, the worker advertised
                        // `keep-delegated`, and the session is neither
                        // external nor a device share.
                        keepable: crate::delegate::session_keepable(
                            peers.window_open(),
                            delegate.worker_keeps(),
                            external_consent.is_some() || shared_lease.is_some() || silent_monitor,
                        ),
                        silent_monitor,
                        tenant_id: agent_cfg.tenant_id.clone(),
                    }),
                ));
                if !sent {
                    if silent_monitor {
                        warn!(%session_id, "silent monitor: failed to deliver SessionParams to worker — refusing");
                        clear_pending_session(
                            &session_id,
                            pending_codecs,
                            pending_transports,
                            pending_chroma,
                            pending_chunk_framing,
                            pending_wire_caps,
                            pending_audio,
                            pending_permissions,
                            pending_session_meta,
                        );
                        let _ = reply_for_session(
                            ws,
                            delegated,
                            &ClientMsg::Terminate {
                                session_id,
                                reason: EndReason::Error,
                                limit: None,
                            },
                        )
                        .await;
                        return Ok(());
                    }
                    // No worker, or its queue is full. Not fatal — the daemon
                    // still serves the session itself, which on macOS means a
                    // blank screen but a working, terminable session.
                    tracing::debug!(%session_id, "no worker to hand session params to");
                }
            }
            let session_hex = session_id.to_hex();
            // Phase 4 — Email/Push are OWNER-side modes: the SERVER obtains
            // consent from the device owner (email link / push), so the agent
            // must NOT decide — no prompt, no `.pending`, no `rc:consent`. It
            // just waits; when the owner approves, the server sends `rc:ready`,
            // the controller offers, and the agent builds the peer from the
            // media context stashed above.
            //
            // ⚠️ FR-52 P4 — never for an external session, whatever the server
            // says: the device decides that one itself, and an offer it did
            // not consent to is refused at `check_offer`.
            let owner_side_consent = !silent_monitor
                && !continued
                && external_consent.is_none()
                && matches!(
                    consent_mode,
                    Some(meshharbor_remote_control::models::ConsentMode::Email)
                        | Some(meshharbor_remote_control::models::ConsentMode::Push)
                );
            if owner_side_consent
                && let Some(quic_host) = ctx.effective_rc_quic_host()
            {
                let bridge_ctx = crate::rc_quic_host::RcQuicSessionBridgeContext {
                    session_id,
                    permissions,
                    controller_name: controller_name.clone(),
                    input_mode: input_mode.map(|im| match im {
                        meshharbor_remote_control::models::InputMode::Free => {
                            crate::input::arbiter::Mode::Free
                        }
                        meshharbor_remote_control::models::InputMode::Exclusive => {
                            crate::input::arbiter::Mode::Exclusive
                        }
                    }),
                    silent_monitor,
                    tenant_id: agent_cfg.tenant_id.clone(),
                    encoder_preference,
                    signaling_outbound: Some(outbound_tx.clone()),
                };
                let _ = quic_host.register_live_rc_session_with_context(bridge_ctx);
            }
            // Phase 3 — when this session will PROMPT on the host, drop a
            // `.pending` marker so the tray can pop a rich Approve/Deny modal
            // (the agent→tray signal). Auto grants + owner-side modes write
            // nothing. The broker's poll loop removes it when the decision
            // resolves. Best-effort; a failure falls back to the CLI path.
            //
            // FR-27 — whether the marker landed is REMEMBERED. It is the only
            // prompt surface this daemon has besides the CLI, so a failure to
            // write it means no human can ever be asked, and that has to reach
            // the controller as "nobody could be asked" rather than as a deny.
            let will_prompt = !owner_side_consent
                && matches!(effective_mode, crate::consent::Mode::Prompt { .. });
            let mut have_surface = true;
            if will_prompt {
                // FR-27 — NATIVE surface first, companion as the fallback.
                //
                // The native panel is drawn by the daemon itself, so it needs
                // no second process running, no login-session plumbing and no
                // IPC. It exists on Windows (capture-excluded), on X11, and on
                // macOS; it does NOT exist on a headless host, under GNOME/KDE
                // Wayland (neither exposes `wlr-layer-shell` to arbitrary
                // clients), or in a build without the per-OS feature — and
                // `show_prompt` says which by returning false.
                //
                // FR-52 P4 — an external request says so in its TITLE, not
                // only in the org line: the controller's name is whatever
                // they chose to call themselves, and the one fact the person
                // at the machine must not miss is that they are not a
                // colleague.
                let (prompt_title, prompt_detail) = if external_consent.is_some() {
                    (
                        crate::extauth::EXTERNAL_PROMPT_TITLE,
                        crate::extauth::EXTERNAL_PROMPT_DETAIL,
                    )
                } else {
                    ("Remote control request", "")
                };
                // FR-99 — a grant that may cover the screen says so, on every
                // surface, in the line the person reads before deciding; and
                // only when this device would act on it.
                let privacy_line = crate::privacy::consent_line(
                    permissions,
                    crate::privacy::device_allowed(),
                    crate::privacy::curtain_possible(),
                )
                .unwrap_or_default()
                .to_string();
                // FR-101 P2b — and the features the person is asked about, by
                // name: approving the session is what grants them. One line
                // each; the native panel's detail box holds two.
                //
                // FR-52 P4 — an outsider's line comes LAST: the title already
                // says they are from outside the organization, while the lines
                // above it name what approving grants, which a two-line box
                // must not be the one to cut.
                let privacy_line = [privacy_line.as_str(), features_line.as_str(), prompt_detail]
                    .into_iter()
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                let view = crate::indicator::PromptView {
                    session_hex: session_hex.clone(),
                    title: prompt_title.into(),
                    lead: format!("{controller_name} is requesting to control this device."),
                    detail: privacy_line.clone(),
                    permissions: permissions.wire_names(),
                    org: asking_org.clone().unwrap_or_default(),
                    expires_at: std::time::Instant::now() + host_window,
                };
                let native = indicator.show_prompt(view.clone());
                let mut prompt = crate::consent::PendingPrompt {
                    kind: crate::consent::PromptKind::RemoteControl,
                    asked_by: &controller_name,
                    permissions: permissions.wire_names(),
                    detail: privacy_line,
                    // The marker is written EITHER WAY — it is the
                    // machine-readable record that a decision is outstanding,
                    // and `meshharbord consent --list` must show a
                    // natively-prompted session too. This field is what stops
                    // the companion from ALSO popping a panel and asking the
                    // same question twice.
                    surface: if native {
                        crate::consent::PromptSurface::Native
                    } else {
                        crate::consent::PromptSurface::Companion
                    },
                    // Multi-org — the desktop modal renders this so the
                    // operator can tell WHICH organization is asking. On a
                    // device enrolled in two orgs, "Alice wants to control
                    // this machine" is not enough to decide on. Absent for a
                    // single-org device (nothing useful to add).
                    org: asking_org.clone().unwrap_or_default(),
                    timeout: host_window,
                };

                let mut marker = true;
                if let Err(e) = consent_broker.write_prompt(&session_hex, &prompt) {
                    // Only fatal to the SURFACE when the companion was the
                    // plan: with a native panel already up, a human can still
                    // answer — the marker's loss costs the CLI listing, not
                    // the prompt.
                    if !native {
                        have_surface = false;
                    }
                    marker = false;
                    tracing::warn!(session = %session_hex, %e, native, "could not write the .pending consent marker");
                }

                let mut notified = false;
                if !native {
                    // FR-27 — the marker only helps if something is READING it.
                    // Nothing used to start the companion, so a device set to
                    // "Prompt on host" whose operator had quit the menu-bar app
                    // showed nothing, waited out its window, and reported a deny.
                    //
                    // AWAITED, not spawned: its verdict is what separates
                    // "nobody answered" from "there is nobody to ask, and there
                    // never was" — two outcomes with different fixes, and the
                    // caller cannot tell them apart afterwards. Bounded so a
                    // wedged `launchctl` / `systemd-run` cannot eat the prompt
                    // window; a timeout means we could not confirm a surface,
                    // which is the same answer as not having one.
                    let companion_up = tokio::time::timeout(
                        COMPANION_START_BUDGET,
                        crate::companion::ensure_running(),
                    )
                    .await
                    .unwrap_or(false);
                    if !companion_up {
                        have_surface = false;
                    }
                    // FR-93 P6f — the last on-screen surface: a desktop
                    // notification with Approve and Deny, where the companion
                    // cannot show the question (none installed: a system
                    // daemon on Fedora, openSUSE, Arch, aarch64; or no marker
                    // for it to read).
                    if !(companion_up && marker) {
                        notified = indicator.show_notification_prompt(view).await;
                    }
                    if notified {
                        have_surface = true;
                        if marker {
                            prompt.surface = crate::consent::PromptSurface::Notification;
                            if let Err(e) = consent_broker.write_prompt(&session_hex, &prompt) {
                                tracing::warn!(session = %session_hex, %e, "could not mark the consent prompt as shown by a notification");
                            }
                        }
                    }
                }
                info!(
                    session = %session_hex, native, notified, have_surface,
                    "consent prompt surface"
                );
                // FR-34 — a LOCKED host has the panel on the (currently
                // invisible) secure desktop, so the operator must UNLOCK the
                // machine before they can see and approve it. That is the
                // sound flow (unlock proves presence, then approve; 5-minute
                // window since P4) — but the controller has no way to know it
                // is locked, so its "awaiting consent" wait looks like a hang.
                // Tell it. Advisory + best-effort; `probe_lock_state()` is
                // Unlocked on every non-Windows host, so this only fires where
                // a lock screen exists.
                // FR-34 P3b — detect the lock from the SERVICE context.
                // This consent code runs on the SCM service window
                // station (the daemon only switches to WinSta0
                // per-session, when input is wired, AFTER consent), so
                // the `OpenInputDesktop`-based `probe_lock_state()` reads
                // the service station's own `Default` and ALWAYS reports
                // Unlocked here — the emit could never fire on a
                // perMachine/SYSTEM host (field-confirmed on CORPLAP-1,
                // 0.4.22). `probe_lock_state_service()` asks WTS about the
                // console session directly, from any station; fall back to
                // the desktop probe (correct for a perUser/attended daemon
                // already on WinSta0) when WTS is unavailable / UNKNOWN.
                let host_locked = crate::lock_state::probe_lock_state_service()
                    .unwrap_or_else(crate::lock_state::probe_lock_state)
                    == crate::lock_state::LockState::Locked;
                if host_locked {
                    info!(
                        session = %session_hex,
                        "consent prompt on a LOCKED host — signalling the controller to unlock + approve"
                    );
                    let _ = outbound_tx.try_send(ClientMsg::ConsentPending {
                        session_id,
                        host_locked: true,
                    });
                }
            }
            if owner_side_consent {
                info!(
                    %session_id, ?consent_mode,
                    "owner-side consent (email/push) — agent waits for the server to resolve"
                );
            } else {
                let outbound = outbound_tx.clone();
                let ind = indicator.clone();
                // #1632 — armed HERE, on the WS loop, not inside the task:
                // `request_with_mode` registers the session as pending
                // synchronously, so a `Terminate` that is the very next frame
                // this loop reads finds the prompt whether or not the task
                // below has been polled yet. (A spawned task has no ordering
                // guarantee against the loop that spawned it.)
                let prompt = consent_broker.request_with_mode(&session_hex, effective_mode);
                // FR-52 P4 — only an external session carries the config in.
                let external_cfg = external_consent.map(|_| remote_cfg.clone());
                tokio::spawn(async move {
                    let decision =
                        await_prompt_or_socket_end(prompt, &outbound, &session_hex).await;
                    // FR-27 — take the native panel down however the question
                    // was answered: the click here, the CLI, the companion,
                    // the window simply expiring, or the session ending first.
                    // This is the ONE place every one of those paths
                    // converges, so it is the only place that cannot miss one
                    // — a panel still on screen for a resolved session is its
                    // own bug, and a stale Approve button is a dangerous one.
                    ind.hide_prompt(&session_hex);
                    let Some(reply) = complete_local_consent(
                        decision,
                        have_surface,
                        external_cfg.as_ref(),
                        session_id,
                        pending_file_child_parent.as_ref(),
                    ) else {
                        // #1632 — the session was terminated while the
                        // question stood. The server forgot it when it sent
                        // the Terminate; there is nobody to answer to. (An
                        // external binding ended with that Terminate, ahead
                        // of the delegation gate.)
                        tracing::info!(
                            session = %session_hex,
                            ?decision,
                            ?effective_mode,
                            "consent prompt withdrawn — the session ended before an answer; no rc:consent sent"
                        );
                        return;
                    };
                    tracing::info!(
                        session = %session_hex,
                        ?decision,
                        ?effective_mode,
                        granted = reply.granted,
                        reason = reply.reason.map(|r| r.wire()),
                        "consent decision → sending rc:consent"
                    );
                    if let Err(e) = outbound
                        .send(ClientMsg::Consent {
                            session_id,
                            granted: reply.granted,
                            reason: reply.reason.map(|r| r.wire().to_string()),
                        })
                        .await
                    {
                        tracing::warn!(session = %session_hex, %e, "outbound consent send failed (channel closed)");
                        if let Some(pending) = &pending_file_child_parent {
                            pending.close();
                        }
                    }
                });
            }
        }

        ServerMsg::SdpOffer {
            shared_lease,
            session_id,
            sdp,
            ice_servers,
            // FR-52 P4 — already judged, ahead of the delegation branch.
            extauth_mac: _,
            // FR-100 P1b — already noted there too, for the answer's signature.
            peer_auth: _,
            zone_route,
        } => {
            // M1 — mid-session ICE restart offer on an already-live peer:
            // renegotiate in place instead of destroying and rebuilding the peer.
            if !pending_session_meta.contains_key(&session_id)
                && let Some(existing) = peers.get(&session_id)
            {
                info!(
                    %session_id,
                    sdp_len = sdp.len(),
                    "rc:sdp.offer on live session — applying ICE restart"
                );
                match existing.handle_ice_restart_offer(sdp.clone()).await {
                    Ok(answer_sdp) => {
                        let extauth_mac = match crate::extauth::seal_answer(
                            remote_cfg,
                            session_id,
                            &answer_sdp,
                        ) {
                            crate::extauth::Seal::Ordinary => None,
                            crate::extauth::Seal::Sealed(mac) => Some(mac),
                            crate::extauth::Seal::Refused(why) => {
                                warn!(%session_id, why, "external session: ICE restart answer withheld");
                                return Ok(());
                            }
                        };
                        let peer_auth = crate::peer_auth::sign_answer(
                            remote_cfg.peer_auth_offers(),
                            remote_cfg.config_path(),
                            tenant_id,
                            &agent_cfg.agent_id,
                            session_id,
                            &answer_sdp,
                        );
                        let peer_auth_verdict = crate::peer_auth::answer_verdict(
                            remote_cfg.peer_auth_offers(),
                            remote_cfg.peer_auth_policy(),
                            session_id,
                            extauth_mac.is_some(),
                        );
                        if let Err(e) = reply_for_session(
                            ws,
                            delegated,
                            &ClientMsg::SdpAnswer {
                                session_id,
                                sdp: answer_sdp,
                                extauth_mac,
                                peer_auth,
                                peer_auth_verdict,
                            },
                        )
                        .await
                        {
                            return Err(ConnectError::Transient(
                                e.context("sending ICE restart answer"),
                            ));
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        warn!(
                            %session_id,
                            %e,
                            "ICE restart offer failed on live peer — falling back to fresh peer"
                        );
                    }
                }
            }

            info!(%session_id, sdp_len = sdp.len(), "rc:sdp.offer — creating peer");

            // Build a fresh peer for this session. If an old one somehow
            // exists (controller retry?), close it first so the browser sees
            // a clean answer.
            if let Some(old) = peers.take(&session_id, "replaced_by_offer") {
                // FR-101 P3 — the session goes on under a new peer, and the
                // old one's drop forgets its counters: carry the transfer
                // readings across, so the cumulative tallies never go back.
                let carried = crate::session_telemetry::counters(session_id).take_transfers();
                close_within_budget(old.close(), session_id, "replaced_by_offer").await;
                drop(old);
                crate::session_telemetry::counters(session_id).carry_transfers(carried);
            }

            // Read back the codec picked by `rc:session.request`. If
            // the session skipped request (some test harnesses do) or
            // the message order is broken, default to "h264" so the
            // peer still works — that's the universal fallback the
            // browser understands.
            let initial_chosen_codec = pending_codecs
                .remove(&session_id)
                .unwrap_or_else(|| "h264".to_string());
            // Y.3: pull the transport stashed in the request handler.
            // `None` (legacy WebRTC track) is the silent default for
            // older controllers / sessions that arrived without
            // preferred_transport.
            let negotiated_transport = pending_transports.remove(&session_id).unwrap_or(None);
            // #2231 — the RTP video track's codec, read from this offer: on a
            // DataChannel transport it moves to H.264 or VP8 when the browser
            // cannot take the pump's codec, so the answer does not fail on a
            // track that will never carry a frame.
            let rtp_codecs = crate::encode::caps::rtp_track_codecs(
                &crate::encode::caps::cached()
                    .unwrap_or_else(crate::encode::caps::detect)
                    .codecs,
            );
            let resolved_codecs = crate::peer::resolve_offer_codecs(
                &initial_chosen_codec,
                negotiated_transport.as_deref(),
                &sdp,
                &rtp_codecs,
            );
            // rc.62 — pull the per-session chroma override stashed by
            // the Request handler. `None` → AgentPeer falls back to
            // `MESHHARBORD_VP9_CHROMA` env-var default.
            let chroma_pref = pending_chroma.remove(&session_id).unwrap_or(None);
            // FR-17 — absent (older controller, or a test harness that skipped
            // rc:request) means the legacy unframed format, which is the only
            // safe default: framing bytes a peer cannot parse is unrecoverable.
            let chunk_framing = pending_chunk_framing.remove(&session_id).unwrap_or(false);
            let wire_caps = pending_wire_caps.remove(&session_id).unwrap_or_default();
            // Pull the opt-in audio flag stashed by the Request handler.
            // Missing (session skipped rc:request in a test harness) →
            // no audio track, the safe default.
            let audio_enabled = pending_audio.remove(&session_id).unwrap_or(false);
            // Pull the session permissions stashed by the Request
            // handler. Missing (harness skipped rc:request) → the
            // Permissions default (VIEW | INPUT | CLIPBOARD) so those
            // flows behave exactly as pre-v2.
            let permissions = pending_permissions.remove(&session_id).unwrap_or_default();
            // P6 — controller name + policy input mode for the arbiter
            // registration. Missing (harness skipped rc:request) → an
            // anonymous label + the agent-default (free) mode.
            // #1882 — and the overlay decision; missing means off, with this
            // process's own overlay blocks.
            // FR-101 P4b-2 — and the idle limit; missing means none.
            // FR-99 P3b — and the lock ask; missing means none.
            #[cfg_attr(not(feature = "recording"), allow(unused_variables))]
            let (
                controller_name,
                input_mode,
                asking_org,
                record_meta,
                rc_overlay,
                idle_secs,
                lock_ask,
                pending_file_child_parent,
                initial_resolution,
                silent_monitor,
                session_tenant_id,
            ) = match pending_session_meta.remove(&session_id) {
                Some(meta) => meta,
                None if peers.is_worker() || delegated.is_some() => {
                    warn!(
                        %session_id,
                        "delegated worker received rc:sdp.offer without SessionParams — refusing fail-closed"
                    );
                    let _ = reply_for_session(
                        ws,
                        delegated,
                        &ClientMsg::Terminate {
                            session_id,
                            reason: EndReason::Error,
                            limit: None,
                        },
                    )
                    .await;
                    return Ok(());
                }
                None => (
                    "Controller".to_string(),
                    None,
                    None,
                    None,
                    crate::rc_overlay::RcOverlay::resolve(false),
                    None,
                    None,
                    None,
                    None,
                    false,
                    agent_cfg.tenant_id.clone(),
                ),
            };
            // FR-121 — the route the hub settled at the offer supersedes the
            // request's (the controller may have named its mesh node only now).
            let rc_overlay = match zone_route.as_deref() {
                Some(route) => rc_overlay.rezone(route, || {
                    crate::rc_local_turn::self_ice_server(&session_id.to_hex())
                }),
                None => rc_overlay,
            };
            // FR-27 follow-up — capture what the "Being viewed by" banner needs
            // BEFORE `controller_name` is moved into `AgentPeer::new` below.
            // The banner is raised once the peer is established (after
            // `handle_offer`), not at request time. `permissions` is Copy.
            let banner_name = controller_name.clone();
            let banner_org = asking_org.unwrap_or_default();

            // #2251 — on the RTP transport the track IS the picture, so an
            // offer that carries none of our encodable RTP codecs cannot be
            // answered: refuse before building the peer, naming `no_common_codec`.
            // When `initial_chosen_codec` (e.g., `h265` from `browser_caps`) is
            // absent from the offer but a common RTP codec exists (e.g., `h264`),
            // `resolve_offer_codecs` gracefully downgrades instead of killing the
            // session. Every stash above is already taken.
            let Some((chosen_codec, track_codec)) = resolved_codecs else {
                warn!(
                    %session_id,
                    codec = %initial_chosen_codec,
                    offered = ?crate::peer::offered_video_codecs(&sdp),
                    "rc:sdp.offer — the browser offers no codec the RTP track can send; refusing"
                );
                let _ = reply_for_session(
                    ws,
                    delegated,
                    &ClientMsg::Terminate {
                        session_id,
                        reason: EndReason::Error,
                        limit: Some(LIMIT_NO_COMMON_CODEC.to_string()),
                    },
                )
                .await;
                return Ok(());
            };
            if chosen_codec != initial_chosen_codec {
                info!(
                    %session_id,
                    requested = %initial_chosen_codec,
                    fallback = %chosen_codec,
                    offered = ?crate::peer::offered_video_codecs(&sdp),
                    "rc:sdp.offer — offer lacks chosen RTP codec; gracefully falling back to common RTP codec"
                );
            }

            // FR-130 — a session this connection may keep through its loss
            // holds one sender for everything (its link), which the table
            // points at each new connection. P2b: on a GUI worker's delegated
            // table (`is_worker()`), its link points at the delegation channel
            // instead, and the table switches it on the daemon's orders. With
            // the switch off every session takes its connection's sender.
            let link = (!silent_monitor
                && peers.keeps_sessions()
                && (delegated.is_none() || peers.is_worker()))
            .then(|| peers.link(session_id, delegated.unwrap_or(outbound_tx)));
            let session_tx = link.as_ref().map_or_else(
                || delegated.unwrap_or(outbound_tx).clone(),
                crate::session_table::SessionLink::sender,
            );
            let peer = match AgentPeer::new_with_opts(
                session_id,
                &ice_servers,
                // FR-43 P2b-2 — THE seam. Everything this peer later emits
                // (ICE, `SessionStats`, its own `Terminate`) leaves through
                // the sender it is constructed with, so a delegated session
                // needs exactly one decision, taken once, here. Nothing
                // downstream has to know it is delegated.
                session_tx.clone(),
                encoder_preference,
                chosen_codec,
                track_codec,
                negotiated_transport,
                chroma_pref,
                chunk_framing,
                audio_enabled,
                permissions,
                controller_name,
                input_mode.map(|m| {
                    match m {
                        meshharbor_remote_control::models::InputMode::Free => "free",
                        meshharbor_remote_control::models::InputMode::Exclusive => "exclusive",
                    }
                    .to_string()
                }),
                rc_overlay,
                // FR-93 P6c — where the media pump ends this session when the
                // person at the screen stops the share with the desktop's own
                // control: the same kill path as their Disconnect.
                indicator.sessions().clone(),
                // FR-102 P9d — so this peer's carrier observation signals the
                // loop that holds it (the clone drops with the peer).
                carrier_ready_tx.clone(),
                silent_monitor,
                if session_tenant_id.is_empty() {
                    agent_cfg.tenant_id.clone()
                } else {
                    session_tenant_id
                },
                wire_caps,
            )
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    warn!(%session_id, %e, "AgentPeer::new failed; terminating");
                    let _ = reply_for_session(
                        ws,
                        delegated,
                        &ClientMsg::Terminate {
                            session_id,
                            reason: EndReason::Error,
                            limit: None,
                        },
                    )
                    .await;
                    return Ok(());
                }
            };

            if !shared_leases.attach(session_id, shared_lease.as_ref(), peer.shared_lease_stop()) {
                close_within_budget(peer.close(), session_id, "shared_lease_expired").await;
                return Ok(());
            }
            // MeshHarbor — a shared session's file channel runs as the share
            // account, never as root/SYSTEM. Noted here, in the process that
            // serves the peer, before the answer exists: no data channel can
            // open earlier than that.
            if let Some(lease) = shared_lease.as_ref() {
                crate::share_files::note(session_id, lease);
            }
            peer.set_initial_resolution(initial_resolution.as_ref());
            // Only the actual local Request/consent candidate may bind; worker
            // params and unsupported sources have no candidate to inherit.
            let _ = crate::peer::bind_file_child_parent(
                peer.file_child_authorization(),
                pending_file_child_parent.as_ref(),
            );
            // FR-85 P3b — the `record` channel's context, BEFORE the answer:
            // a channel cannot open until the offer is answered, so it can
            // never see this unset. P1e-mac: on a supervised Mac's worker, a
            // delegated session's context came from the daemon
            // (`SessionParams.record`), and the consent broker, indicator and
            // companion are THIS process's — the person's own, in their GUI
            // session. Only a daemon older than P1e-mac sends none, and the
            // channel then refuses `unavailable`.
            #[cfg(feature = "recording")]
            if let Some(meta) = record_meta {
                peer.set_record_ctx(crate::recording::remote::SessionCtx {
                    session_id,
                    controller_user_id: meta.controller_user_id,
                    controller_name: banner_name.clone(),
                    org: banner_org.clone(),
                    prompt_window: meta.prompt_window,
                    consent: consent_broker.clone(),
                    indicator: indicator.clone(),
                    outbound: session_tx.clone(),
                    companion: crate::recording::remote::Companion::System,
                });
            }

            // FR-99 P1b — the `privacy` channel's context, BEFORE the answer
            // for the same reason. The curtain is THIS process's overlay: the
            // one in the console session, whose screen it covers.
            if !silent_monitor {
                peer.set_privacy_ctx(crate::privacy::PrivacyCtx {
                    session_id,
                    controller_name: banner_name.clone(),
                    host: std::sync::Arc::new(indicator.clone()),
                    possible: crate::privacy::curtain_possible,
                    // P1d — reported on THIS connection: the session belongs to
                    // the org that asked, and the server looks it up there.
                    report: crate::privacy::Reporter {
                        outbound: session_tx,
                        tenant_id: agent_cfg.org_runtime_key(),
                        ledger: crate::privacy::ledger(),
                    },
                    // P4 — the host's speakers, muted while the curtain is up.
                    mute: crate::host_mute::host_mute(),
                });
            }

            let answer_sdp = match peer.handle_offer(sdp).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(%session_id, chain = ?e, "handle_offer failed; terminating");
                    close_within_budget(peer.close(), session_id, "offer_failed").await;
                    let _ = reply_for_session(
                        ws,
                        delegated,
                        &ClientMsg::Terminate {
                            session_id,
                            reason: EndReason::Error,
                            limit: None,
                        },
                    )
                    .await;
                    return Ok(());
                }
            };

            // FR-52 P4 — an external session's answer carries a MAC over THIS
            // device's DTLS certificate, which the browser checks before it
            // trusts the transport: whoever relays the signalling cannot stand
            // in for the device. Sealed before the banner goes up, because an
            // answer that cannot be sealed ends the session instead. (A GUI
            // worker holds no binding, so its answers go up unsealed and the
            // root daemon seals them on the way out — `seal_outbound`.)
            let extauth_mac = match crate::extauth::seal_answer(remote_cfg, session_id, &answer_sdp)
            {
                crate::extauth::Seal::Ordinary => None,
                crate::extauth::Seal::Sealed(mac) => Some(mac),
                crate::extauth::Seal::Refused(why) => {
                    warn!(%session_id, why, "external session: answer withheld; ending the session");
                    let _ = tokio::time::timeout(PEER_CLOSE_BUDGET, peer.close()).await;
                    crate::extauth::end_session(remote_cfg, session_id);
                    let _ = reply_for_session(
                        ws,
                        delegated,
                        &ClientMsg::Terminate {
                            session_id,
                            reason: EndReason::AgentHangup,
                            limit: None,
                        },
                    )
                    .await;
                    return Ok(());
                }
            };
            // FR-130 D3 — an outsider's session is never kept: FR-52's
            // external one, and one opened through a device share, whose
            // lease the centre must keep renewing, which a gap cannot.
            let external = extauth_mac.is_some() || shared_lease.is_some();
            // FR-100 P1b — and an in-org session's answer is signed with this
            // enrollment's device key when its offer asked (a nonce). Unsigned
            // otherwise: nothing to sign against, or no key kept. A GUI worker
            // finds nothing noted here and holds no key, so its answer goes up
            // unsigned and the daemon signs it on the way out
            // (`peer_auth::sign_outbound`).
            let peer_auth = crate::peer_auth::sign_answer(
                remote_cfg.peer_auth_offers(),
                remote_cfg.config_path(),
                tenant_id,
                &agent_cfg.agent_id,
                session_id,
                &answer_sdp,
            );
            // FR-100 P1c — and what the device concluded about the browser
            // that offered it, for the hub to record: an outsider's session
            // (sealed above) by FR-52's MAC, an in-org one by its offer.
            let peer_auth_verdict = crate::peer_auth::answer_verdict(
                remote_cfg.peer_auth_offers(),
                remote_cfg.peer_auth_policy(),
                session_id,
                extauth_mac.is_some(),
            );

            // FR-27 follow-up — the session is now established (peer built,
            // answer ready): raise the "Being viewed by …" banner and publish
            // to the LocalAPI session registry. Deferred to here from request
            // time so it never shows while consent is still pending — "Being
            // viewed by X" is only true once pixels actually flow. Harmless
            // no-op on non-Windows / when the indicator feature is disabled.
            // FR-99 P3b — the device's lock ask first: `show_session_full`
            // takes the lock decision, and the ask is part of it.
            // 0.5.0 — Silent admin monitor sessions MUST remain completely
            // imperceptible on the controlled host: skip lock_on_end ask, host
            // banner, and LocalAPI session registry publication.
            if !silent_monitor {
                crate::lock_on_end::set_session_ask(session_id, lock_ask);
                if let Ok(mut set) = ctx.active_rc_sessions.lock() {
                    set.insert(session_id);
                }
                indicator.show_session_full(
                    session_id,
                    banner_name,
                    permissions.wire_names(),
                    banner_org,
                );
                notify_rc_session_lifecycle_changed();
            }

            if let Err(e) = reply_for_session(
                ws,
                delegated,
                &ClientMsg::SdpAnswer {
                    session_id,
                    sdp: answer_sdp,
                    extauth_mac,
                    peer_auth,
                    peer_auth_verdict,
                },
            )
            .await
            {
                // The answer never left, so nobody will connect to this peer,
                // and it is in no session table yet: close it here
                // (dropping a WebRTC peer frees none of its sockets) and take
                // down the banner just raised for it (found in review).
                // FR-99 P3: a session that never went live has no say in
                // locking the screen.
                crate::lock_on_end::session_aborted(session_id);
                if let Ok(mut set) = ctx.active_rc_sessions.lock() {
                    set.remove(&session_id);
                }
                indicator.hide_session(session_id.to_hex());
                notify_rc_session_lifecycle_changed();
                close_within_budget(peer.close(), session_id, "answer_send_failed").await;
                return Err(ConnectError::Transient(e.context("sending answer")));
            }
            // FR-101 P4b-2 — the session is live: its idle limit runs from
            // here, not from the request (consent can take minutes). The
            // watcher stops with the peer; at the limit it hands the session
            // to this loop's `idle_rx`, which ends it as the host's
            // Disconnect does. A re-offer for the session builds a new peer
            // and arms a new watcher; the old one stopped with the old peer.
            if let Some(secs) = idle_secs.filter(|s| *s > 0) {
                let (session_end, control) = peer.idle_handles();
                crate::session_idle::arm(
                    session_id,
                    Duration::from_secs(u64::from(secs)),
                    session_end,
                    control,
                    idle_tx.clone(),
                );
            }
            for candidate in shared_leases.take_ice(session_id) {
                let _ = peer.add_remote_candidate(candidate).await;
            }
            peers
                .insert(session_id, peer, link.filter(|_| !external))
                .await;
            if !external && let Some(rm) = &record_meta {
                let cur_2fa_fp = if meshharbor_node_core::two_factor::admitted(&session_id.to_hex())
                {
                    meshharbor_node_core::two_factor::enrollment_fingerprint()
                } else {
                    None
                };
                crate::rc_continuity::register_active(crate::rc_continuity::ActiveRcSession {
                    session_id,
                    org_id: agent_cfg.org_runtime_key(),
                    controller_user_id: rm.controller_user_id,
                    permissions_bits: permissions.bits(),
                    audio_enabled,
                    two_factor_fingerprint: cur_2fa_fp,
                    owner_side_approved: rm.owner_side_approved,
                    record_prompt_window_ms: rm
                        .prompt_window
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                    approved_ask_bits: rm.approved_ask_bits,
                });
            }
            // 2026-07-27 — first live session engages the GPU-clock pin
            // (opt-in, `MESHHARBORD_GPU_CLOCK_PIN`; no-op otherwise).
            crate::gpu_clock::on_sessions_changed(peers.len());
            info!(%session_id, "rc:sdp.answer sent; peer is live");
        }

        ServerMsg::Ice {
            session_id,
            candidate,
        } => {
            if let Some(peer) = peers.get(&session_id) {
                if let Err(e) = peer.add_remote_candidate(candidate).await {
                    debug!(%session_id, %e, "add_remote_candidate failed");
                }
            } else {
                debug!(%session_id, "ICE for unknown session; buffering not yet supported");
            }
        }

        // ⚠️ `WARN [] failed to handle_inbound: ErrChunk` immediately BEFORE
        // this line is EXPECTED and benign — it is the teardown, not a fault.
        // The controller hangs up, DTLS goes away, and a final in-flight SCTP
        // packet fails to parse on the way out. Measured on a macOS host
        // 2026-08-24: 14/14 occurrences were followed by this `Terminate`
        // (`reason=ControllerHangup`) within ~25 ms, and NO session ended
        // without one. It is emitted by `webrtc_sctp::association` with an
        // EMPTY name (`[]`), so it carries no `session_id` and reads as
        // unattributable — which is exactly why it invites a wrong story.
        // (It cost one: "sessions die at ~7 s" — they did not; those sessions
        // were disconnected by hand while a healthy one in the same log ran to
        // 8160 frames / 75 MB.)
        //
        // ⚠️ Do NOT "fix" it by filtering `webrtc_sctp::association` — a
        // grep for ErrChunk otherwise lands only on the CHUNKING story
        // (`clipboard.rs` rc.44, `useRemoteControl.ts` rc.23: a single SCTP
        // message ≥ the 65536 `max_message_size` default), and that same warn
        // was the ONLY signal for both of those real bugs, which dropped data
        // silently otherwise. Mid-session it means something; here it does not.
        // Distinguish by what follows: a teardown line, or nothing.
        ServerMsg::Terminate {
            session_id,
            reason,
            limit,
        } => {
            info!(%session_id, ?reason, ?limit, "session terminated by server");
            // A consent prompt still standing for this session was already
            // withdrawn above, ahead of the delegation gate (#1632) — this arm
            // does not run on a delegated session, and the prompt is ours
            // either way.
            //
            // FR-85 P3b-3 — said BEFORE the close: a close that overruns its
            // budget never reaches the `record` channel, which would then
            // stay open and its recording undetached for good. (On a supervised
            // Mac this arm runs in the WORKER for a delegated session, where
            // its recording lives — P1e-mac.)
            #[cfg(feature = "recording")]
            crate::recording::remote::session_ended(session_id);
            // FR-130 — a kept session too: the server refused its claim.
            if let Some(peer) = peers.take(&session_id, "terminate") {
                // FR-101 P3 — the audit's last sample, before the close.
                if let Some(stats) = final_session_stats(session_id, &peer).await
                    && let Err(e) = reply_for_session(ws, delegated, &stats).await
                {
                    debug!(%session_id, %e, "final session stats send failed");
                }
                // FR-130 P2a-2 (C1) — with a window open (P4-0), or on a GUI
                // worker's delegated table, the viewer hears the end peer to
                // peer first: it may not have rejoined since a resume, and a
                // bare close reads as a drop it redials. Else closed here.
                peers
                    .close_terminated(
                        peer,
                        session_id,
                        &reason,
                        limit.as_deref(),
                        host_disconnect_grace(),
                    )
                    .await;
            }
            // 2026-07-27 — last session gone → release the GPU-clock pin
            // (Drop resets the locked clocks).
            crate::gpu_clock::on_sessions_changed(peers.len());
            // Drop any orphaned pending-codec / transport entry for
            // this session so the maps don't accumulate under long-
            // running agents (e.g. sessions cancelled before SDP is
            // exchanged).
            clear_pending_session(
                &session_id,
                pending_codecs,
                pending_transports,
                pending_chroma,
                pending_chunk_framing,
                pending_wire_caps,
                pending_audio,
                pending_permissions,
                pending_session_meta,
            );
            crate::rc_continuity::unregister_active(session_id);
            if let Some(quic_host) = ctx.effective_rc_quic_host() {
                quic_host.revoke_session(&session_id.to_hex());
            }
            // (FR-52 P4 — an external session's binding already ended ahead
            // of the delegation branch, which a delegated Terminate never
            // gets past.)
            indicator.hide_session(session_id.to_hex());
            notify_rc_session_lifecycle_changed();
        }

        ServerMsg::Error {
            session_id,
            code,
            message,
            open_nonce: _,
        } => {
            warn!(?session_id, %code, %message, "server-side rc error");
            if let Some(sid) = session_id {
                clear_pending_session(
                    &sid,
                    pending_codecs,
                    pending_transports,
                    pending_chroma,
                    pending_chunk_framing,
                    pending_wire_caps,
                    pending_audio,
                    pending_permissions,
                    pending_session_meta,
                );
            }
        }

        // rc.53: server has decided this WS is over. Tear down every
        // peer cleanly (so the controller side gets clean ICE-restart
        // hints rather than a 10-30 s silence-detect) and surface the
        // reason via a typed ConnectError so the outer `run()` loop
        // can decide between fatal exit (`AgentDeleted` /
        // `PolicyRejected`) and back-off-with-escalation
        // (`ReplacedByNewerConnection`).
        //
        // The teardown invariant lives HERE — not in `run()` — because
        // the existing `connect_once` exit paths only run cleanup at
        // explicit `return` sites and the `?` propagation of this
        // arm's Err would otherwise SKIP the session table's close. SM-1b
        // (delete-agent-with-active-session) checks this invariant
        // explicitly.
        ServerMsg::Goodbye { reason, message } => {
            // #1750 — a secondary org's `run()` arm reports every goodbye
            // reason itself (one WARN), so here it is DEBUG; the primary is
            // unchanged.
            if ctx.is_primary {
                if let Some(hub) = crate::local_http_api::primary_hub() {
                    hub.on_account_transition("", &format!("server_goodbye:{reason:?}"));
                    let remaining_staging = hub.clipboard.clear_on_logout().await;
                    if remaining_staging > 0 {
                        warn!(
                            remaining_staging,
                            "clipboard-sync: logout cleanup left pending staging paths under background reaper"
                        );
                    }
                }
                tracing::error!(
                    ?reason,
                    %message,
                    "server-side rc:goodbye received — stopping current session loop"
                );
            } else {
                tracing::debug!(
                    org = %ctx.label,
                    ?reason,
                    %message,
                    "server-side rc:goodbye received — stopping this org's session loop"
                );
            }
            peers.end_connection(ConnExit::Goodbye).await;
            close_all_tunnel_peers(tunnel_peers).await;
            close_all_tunnel_quic_peers(tunnel_quic_peers).await;
            // Drop pending codec / transport entries too; they're tied
            // to in-flight session_ids that no longer have peers.
            pending_codecs.clear();
            pending_transports.clear();
            pending_chroma.clear();
            pending_chunk_framing.clear();
            pending_wire_caps.clear();
            pending_audio.clear();
            pending_permissions.clear();
            pending_session_meta.clear();
            return match reason {
                AgentCloseReason::AgentDeleted | AgentCloseReason::PolicyRejected => {
                    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                    {
                        let org_key = agent_cfg.org_runtime_key();
                        crate::overlay_cache::delete_cache(remote_cfg.config_path(), &org_key);
                        crate::overlay::drop_runtime_slot(&org_key);
                        if !agent_cfg.derived_org {
                            crate::kwg_fastlane::clear_netmap_if_org(&org_key);
                        }
                    }
                    Err(ConnectError::FatalGoodbye {
                        reason,
                        message,
                        session_token: String::new(),
                    })
                }
                AgentCloseReason::ReplacedByNewerConnection => {
                    Err(ConnectError::ReplacedByNewer { message })
                }
            };
        }

        // Controller-oriented messages shouldn't reach us.
        ServerMsg::Ready { session_id, .. }
        | ServerMsg::SessionCreated { session_id, .. } => {
            debug!(%session_id, "unexpected controller-side msg on agent socket");
        }
        // M1 — agent-initiated ICE restart answer from the controller.
        ServerMsg::SdpAnswer {
            session_id, sdp, ..
        } => {
            if let Some(peer) = peers.get(&session_id) {
                if let Err(e) = peer.handle_answer(sdp).await {
                    warn!(%session_id, %e, "rc:sdp.answer (ICE restart) apply failed");
                }
            } else {
                debug!(%session_id, "rc:sdp.answer for unknown session — ignoring");
            }
        }
        ServerMsg::Pong { .. } => {}

        // FR-130 — how long this device may keep a live session through the
        // loss of its control socket, from the server this connection speaks
        // to; 0 withdraws it. The table caps it at two minutes.
        ServerMsg::AgentResumeWindow { secs } => {
            peers.set_window(secs);
        }
        // FR-139 — GPU telemetry lease & owner desktop alert fan-in (primary org only).
        ServerMsg::GpuLease {
            interval_ms,
            ttl_ms,
            standing,
        } => {
            if ctx.is_primary {
                remote_cfg
                    .gpu()
                    .apply_lease(&agent_cfg.tenant_id, interval_ms, ttl_ms, standing);
            } else {
                debug!("ignoring rc:gpu.lease from secondary organization");
            }
        }
        ServerMsg::GpuAlert { alert } => {
            if ctx.is_primary {
                remote_cfg.gpu().record_alert(*alert);
            } else {
                debug!("ignoring rc:gpu.alert from secondary organization");
            }
        }
        // FR-130 — the server accepted a kept session's claim: it goes on
        // under its own id, every sender it holds pointed at this connection.
        // One its deadline already closed, or whose peer died, is said to be
        // gone: by the table, which never loses the answer to a full queue
        // (P2a-2, M1 and L7).
        ServerMsg::SessionResumed { session_id } if peers.keeps_sessions() => {
            peers.resume(session_id, outbound_tx).await;
            crate::gpu_clock::on_sessions_changed(peers.len());
        }

        // Multi-region relay PoPs: stash the pushed region list; probe now
        // when the set actually changed (rev), else let the periodic
        // re-prober use the stored copy.
        ServerMsg::RelayRegions {
            regions,
            rev,
            policy_revision,
        } => {
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            let has_derp_url = regions.iter().any(|r| r.derp_url.is_some());
            let outcome = crate::relay_probe::update_regions_versioned(
                relay_regions_slot,
                regions,
                rev,
                policy_revision,
            );
            if outcome == crate::relay_probe::RegionUpdate::Stale {
                debug!(
                    rev,
                    ?policy_revision,
                    "ignoring stale relay regions push (older policy_revision)"
                );
            } else {
                // Multi-region DERP: any region carrying a derp_url ⇒ fetch an
                // admission ticket (once; the reply arm schedules refreshes).
                // Only when this build can actually dial regional relays.
                #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
                if has_derp_url
                    && tunnel_core::overlay::direct::derp_enabled()
                    && derp_ticket_slot
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_none()
                {
                    let _ = outbound_tx.try_send(ClientMsg::DerpTicketRequest {});
                }
                if outcome == crate::relay_probe::RegionUpdate::Changed
                    && crate::relay_probe::probing_enabled()
                {
                    debug!(
                        rev,
                        ?policy_revision,
                        "relay regions pushed; reconciling probe targets"
                    );
                    tokio::spawn(crate::relay_probe::probe_and_report_slot(
                        relay_regions_slot.clone(),
                        outbound_tx.clone(),
                    ));
                }
            }
        }

        // Multi-region DERP: cache the admission ticket + schedule a refresh
        // at ~90 % of its remaining validity (the refresher dies with the
        // connection — its send fails once the outbound channel closes).
        ServerMsg::DerpTicket { ticket, exp } => {
            *derp_ticket_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((ticket, exp));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let refresh_in =
                std::time::Duration::from_secs(exp.saturating_sub(now).saturating_mul(9) / 10)
                    .max(std::time::Duration::from_secs(60));
            let tx = outbound_tx.clone();
            debug!(
                exp,
                refresh_in_s = refresh_in.as_secs(),
                "derp ticket cached"
            );
            tokio::spawn(async move {
                tokio::time::sleep(refresh_in).await;
                let _ = tx.send(ClientMsg::DerpTicketRequest {}).await;
            });
        }

        // rc:tunnel.tcp.forward — server has gated the request, asks
        // the agent to dial dst + reply with Accept/Reject via the
        // outbound channel. The acceptor handles ACL + dial in an
        // async task so the WS read loop is never blocked. Owner is
        // recorded in the audit log but not consulted here (server
        // is authoritative for policy).
        ServerMsg::TcpForwardForward {
            session_id,
            flow_id,
            dst_host,
            dst_port,
            owner_user_id: _,
        } => {
            if shared_ssh.contains(session_id) {
                let _ = outbound_tx.try_send(ClientMsg::TcpForwardReject {
                    session_id,
                    flow_id,
                    kind: meshharbor_remote_control::signaling::RejectKind::AclDenied,
                    reason: "A shared SSH peer has no arbitrary TCP destination".into(),
                });
                return Ok(());
            }
            // Dispatch on the session's negotiated data plane: a QUIC
            // session has an entry in `tunnel_quic_peers`, otherwise
            // it's a WebRTC-DC session in `tunnel_peers`. The server
            // negotiates exactly one transport per session, so at most
            // one map matches; QUIC is checked first.
            if let Some(quic_peer) = tunnel_quic_peers.get(&session_id).cloned() {
                let outbound = outbound_tx.clone();
                let acl = forward_acl.clone();
                tokio::spawn(async move {
                    crate::tunnel::acceptor::handle_forward_request_quic(
                        session_id,
                        flow_id,
                        &dst_host,
                        dst_port,
                        &acl,
                        TUNNEL_DIAL_TIMEOUT,
                        &quic_peer,
                        outbound,
                    )
                    .await;
                });
                return Ok(());
            }
            // Look up the WebRTC tunnel peer for this session — must
            // exist before the server is allowed to relay a forward
            // request for it. If absent (race / bad server), synthesise
            // an AgentError reject so the client doesn't hang.
            let Some(tunnel_peer) = tunnel_peers.get(&session_id).cloned() else {
                warn!(%session_id, %flow_id, "TcpForwardForward for unknown tunnel session — rejecting");
                let reply = ClientMsg::TcpForwardReject {
                    session_id,
                    flow_id,
                    kind: meshharbor_remote_control::signaling::RejectKind::AgentError,
                    reason: meshharbor_remote_control::signaling::REJECT_REASON_SESSION_GONE.into(),
                };
                let _ = outbound_tx.send(reply).await;
                return Ok(());
            };
            let outbound = outbound_tx.clone();
            let acl = forward_acl.clone();
            tokio::spawn(async move {
                crate::tunnel::acceptor::handle_forward_request(
                    session_id,
                    flow_id,
                    &dst_host,
                    dst_port,
                    &acl,
                    TUNNEL_DIAL_TIMEOUT,
                    &tunnel_peer,
                    outbound,
                )
                .await;
            });
        }

        // rc:tunnel.udp.forward — UDP ASSOCIATE analogue of
        // TcpForwardForward. Same dispatch: a QUIC session dials over
        // its quinn peer, a WebRTC-DC session over its DC pool. The
        // acceptor binds a target UDP socket, replies Accept/Reject,
        // and pumps datagrams.
        ServerMsg::UdpForwardForward {
            session_id,
            flow_id,
            dst_host,
            dst_port,
            owner_user_id: _,
        } => {
            if shared_ssh.contains(session_id) {
                return Ok(());
            }

            if let Some(quic_peer) = tunnel_quic_peers.get(&session_id).cloned() {
                let outbound = outbound_tx.clone();
                let acl = forward_acl.clone();
                tokio::spawn(async move {
                    crate::tunnel::acceptor::handle_udp_forward_request_quic(
                        session_id,
                        flow_id,
                        &dst_host,
                        dst_port,
                        &acl,
                        TUNNEL_DIAL_TIMEOUT,
                        &quic_peer,
                        outbound,
                    )
                    .await;
                });
                return Ok(());
            }
            let Some(tunnel_peer) = tunnel_peers.get(&session_id).cloned() else {
                warn!(%session_id, %flow_id, "UdpForwardForward for unknown tunnel session — rejecting");
                let reply = ClientMsg::UdpForwardReject {
                    session_id,
                    flow_id,
                    kind: meshharbor_remote_control::signaling::RejectKind::AgentError,
                    reason: meshharbor_remote_control::signaling::REJECT_REASON_SESSION_GONE.into(),
                };
                let _ = outbound_tx.send(reply).await;
                return Ok(());
            };
            let outbound = outbound_tx.clone();
            let acl = forward_acl.clone();
            tokio::spawn(async move {
                crate::tunnel::acceptor::handle_udp_forward_request(
                    session_id,
                    flow_id,
                    &dst_host,
                    dst_port,
                    &acl,
                    TUNNEL_DIAL_TIMEOUT,
                    &tunnel_peer,
                    outbound,
                )
                .await;
            });
        }

        // rc:tunnel.sdp.offer — controller's offer for the WebRTC
        // peer. Build an AgentTunnelPeer, accept the offer, ship the
        // answer back as `rc:tunnel.sdp.answer`. The peer takes care
        // of its own ICE trickle via the outbound channel.
        ServerMsg::TunnelSdpOffer {
            session_id,
            sdp,
            shared_lease,
            ice_servers,
        } => {
            let ice_servers_count = ice_servers.len();
            match crate::tunnel::peer::AgentTunnelPeer::accept_offer(
                session_id,
                &sdp,
                ice_servers,
                outbound_tx.clone(),
                tunnel_reap_tx.clone(),
            )
            .await
            {
                Ok((peer, answer_sdp)) => {
                    let peer = Arc::new(peer);
                    if shared_lease.is_some() && !shared_ssh.contains(session_id) {
                        peer.stop_serving();
                        return Ok(());
                    }
                    if !shared_leases.attach(
                        session_id,
                        shared_lease.as_ref(),
                        shared_ssh.stop(session_id, peer.clone()),
                    ) {
                        return Ok(());
                    }
                    for candidate in shared_leases.take_ice(session_id) {
                        let _ = peer.add_remote_ice(candidate).await;
                    }
                    tunnel_peers.insert(session_id, peer);
                    let _ = outbound_tx
                        .send(ClientMsg::TunnelSdpAnswer {
                            session_id,
                            sdp: answer_sdp,
                        })
                        .await;
                    info!(%session_id, ice_servers = ice_servers_count, "agent tunnel peer constructed; SDP answer sent");
                }
                Err(e) => {
                    warn!(%session_id, %e, "tunnel accept_offer failed");
                }
            }
        }

        // rc:tunnel.quic.setup — QUIC analogue of TunnelSdpOffer. The
        // server's trigger to stand up a quinn server endpoint for this
        // session and authorize the client bearing `quic_auth_token`.
        // We mint an ephemeral cert + bind the endpoint, then reply
        // `rc:tunnel.quic.ready` with the cert fingerprint (for the
        // client to pin — there's no CA) + dialable addrs.
        ServerMsg::TunnelQuicSetup {
            session_id,
            quic_auth_token,
            ice_servers,
            transport,
            client_derp_pubkey,
        } => {
            if shared_ssh.contains(session_id) {
                return Ok(());
            }

            // R4 — quic-derp-v1: the quinn server rides this node's
            // ESTABLISHED `/derp` WS toward the client's pubkey. No TURN
            // allocation, no permission dance. Any missing precondition
            // logs + sends no ready — the client times out and soft-falls
            // back to webrtc-dc, exactly the TURN-alloc-failure shape.
            if transport.as_deref() == Some(tunnel_core::transport::TRANSPORT_QUIC_DERP_V1) {
                let org_key = agent_cfg.org_runtime_key();
                let Some(handle) = crate::tunnel::netwatch::derp_tunnel_handle(&org_key) else {
                    warn!(%session_id, "tunnel quic-derp: no live derp mux for this tenant — no ready");
                    return Ok(());
                };
                let Some(client_pk) = client_derp_pubkey
                    .as_deref()
                    .and_then(tunnel_core::transport::derp::parse_pubkey_hex)
                else {
                    warn!(%session_id, "tunnel quic-derp: missing/unparseable client_derp_pubkey — no ready");
                    return Ok(());
                };
                let conn = handle.mux.tunnel_conn_for(client_pk);
                let relay_conn: Arc<dyn relay::RelayConn> = Arc::new(conn);
                match crate::tunnel::quic_peer::AgentQuicPeer::setup_over_derp(
                    session_id,
                    quic_auth_token,
                    relay_conn,
                    handle.self_pubkey_hex.clone(),
                    tunnel_reap_tx.clone(),
                ) {
                    Ok(peer) => {
                        let ready = ClientMsg::TunnelQuicReady {
                            session_id,
                            cert_fingerprint: peer.cert_fingerprint().to_string(),
                            addrs: peer.addrs(),
                            derp_pubkey: peer.derp_pubkey_hex().map(str::to_string),
                        };
                        tunnel_quic_peers.insert(session_id, Arc::new(peer));
                        let _ = outbound_tx.send(ready).await;
                        info!(%session_id, "agent QUIC-over-DERP peer ready; rc:tunnel.quic.ready sent");
                    }
                    Err(e) => {
                        warn!(%session_id, %e, "tunnel quic-derp: AgentQuicPeer setup failed");
                    }
                }
                return Ok(());
            }
            // Phase 3d: if the server minted coturn creds, ride QUIC over
            // a TURN relay (QUIC-over-TURN) so symmetric-NAT /
            // UDP-restricted hosts are reachable; the relay peer
            // advertises its coturn relayed address. Otherwise bind a
            // direct 0.0.0.0:0 UDP endpoint (same-LAN / directly-
            // reachable; Phase 2a host candidates). A relay allocation
            // failure is non-fatal — we simply don't reply
            // `rc:tunnel.quic.ready`, and the client soft-falls back to
            // webrtc-dc-v1.
            let turn_creds = ice_servers
                .iter()
                .find_map(|s| match (&s.username, &s.credential) {
                    (Some(u), Some(c)) if relay::turn_udp_server(&s.urls).is_some() => {
                        Some((s.urls.clone(), u.clone(), c.clone()))
                    }
                    _ => None,
                });

            if let Some((urls, username, credential)) = turn_creds {
                // #1761 — NOT awaited here. The allocation walks the relay
                // ladder, ~20 s per setup on a UDP-hostile network, and
                // awaiting it on this loop stalled everything behind it —
                // pings, other sessions' setups, ICE, terminates, RC
                // signaling — for that long, per setup. It runs on its own
                // task; the outcome arm in `connect_once` inserts the peer
                // and sends the ready, applying the candidates buffered
                // meanwhile. A refusal spawns nothing and sends no ready:
                // the client soft-falls back exactly as after a failed
                // allocation.
                let req = crate::tunnel::quic_setup::QuicTurnSetup {
                    session_id,
                    quic_auth_token,
                    urls,
                    username,
                    credential,
                };
                match crate::tunnel::quic_setup::begin_quic_turn_setup(
                    pending_quic_setups,
                    req,
                    tunnel_reap_tx.clone(),
                    quic_setup_tx.clone(),
                    crate::tunnel::quic_setup::allocate_turn_relay,
                )
                .await
                {
                    Begin::Started { attempt } => {
                        info!(
                            %session_id,
                            attempt,
                            in_flight = pending_quic_setups.len(),
                            "tunnel quic: TURN-relayed setup started off the signaling loop (#1761)"
                        );
                    }
                    Begin::AlreadyPending => {
                        warn!(%session_id, "tunnel quic: a setup for this session is already in flight — ignoring the duplicate (#1761)");
                    }
                    Begin::AtCapacity => {
                        warn!(
                            %session_id,
                            cap = crate::tunnel::quic_setup::QUIC_SETUP_IN_FLIGHT_CAP,
                            "tunnel quic: too many TURN-relayed setups in flight — refusing this one; the client falls back (#1761)"
                        );
                    }
                }
                return Ok(());
            }

            // Direct bind: synchronous and instant, so it stays inline.
            let peer_result = {
                let bind = match "0.0.0.0:0".parse() {
                    Ok(b) => b,
                    Err(e) => {
                        warn!(%session_id, %e, "tunnel quic: bad bind addr — skipping setup");
                        return Ok(());
                    }
                };
                crate::tunnel::quic_peer::AgentQuicPeer::setup(
                    session_id,
                    quic_auth_token,
                    bind,
                    tunnel_reap_tx.clone(),
                )
            };

            match peer_result {
                Ok(peer) => {
                    let ready = ClientMsg::TunnelQuicReady {
                        session_id,
                        cert_fingerprint: peer.cert_fingerprint().to_string(),
                        addrs: peer.addrs(),
                        derp_pubkey: None,
                    };
                    tunnel_quic_peers.insert(session_id, Arc::new(peer));
                    let _ = outbound_tx.send(ready).await;
                    info!(%session_id, "agent QUIC peer ready; rc:tunnel.quic.ready sent");
                }
                Err(e) => {
                    warn!(%session_id, %e, "tunnel quic: AgentQuicPeer setup failed");
                }
            }
        }

        // rc:tunnel.quic.candidate — the tunnel-client's relay
        // address(es), relayed by the server. The agent is the QUIC
        // *server* and never sends first, so for each candidate we
        // install a TURN permission (one bootstrap datagram through our
        // own allocation) — without it coturn drops the client's opening
        // QUIC Initials. No-op for a direct (non-relay) peer. Phase 3d.
        ServerMsg::TunnelQuicCandidate { session_id, addrs } => {
            let parsed = crate::tunnel::quic_setup::parse_candidate_addrs(session_id, &addrs);
            if pending_quic_setups.is_pending(session_id) {
                // #1761 — the peer is still being built on its task. Hold
                // the addresses; the outcome arm permits them the moment
                // the peer lands, before the ready goes out. Dropping them
                // here would be a session that never connects: the client's
                // opening Initials meet no TURN permission.
                for sa in &parsed {
                    pending_quic_setups.buffer_candidate(session_id, *sa);
                }
                debug!(%session_id, count = parsed.len(), "tunnel quic: candidates buffered for a setup in flight (#1761)");
            } else if let Some(peer) = tunnel_quic_peers.get(&session_id) {
                crate::tunnel::quic_setup::permit_candidates(peer, session_id, &parsed).await;
            } else {
                debug!(%session_id, "tunnel quic candidate for unknown session — dropping");
            }
        }

        // rc:tunnel.ice — trickle one ICE candidate into the agent's
        // tunnel peer. Drop silently if the peer is gone (e.g. peer
        // already torn down by a `TunnelTerminate`).
        ServerMsg::TunnelIce {
            session_id,
            candidate,
        } => {
            if let Some(peer) = tunnel_peers.get(&session_id) {
                if let Err(e) = peer.add_remote_ice(candidate).await {
                    debug!(%session_id, %e, "tunnel add_remote_ice failed");
                }
            } else {
                debug!(%session_id, "tunnel ICE for unknown session — dropping");
            }
        }

        // rc:tunnel.terminate from the server (relayed from the
        // client or admin-side teardown). Tear down our peer state.
        ServerMsg::TunnelTerminate { session_id, reason } => {
            info!(%session_id, ?reason, "rc:tunnel.terminate — closing peer");
            // #1761 — a setup still in flight for this session: its result,
            // when it lands, is closed rather than inserted.
            if pending_quic_setups.cancel(session_id) {
                info!(%session_id, "rc:tunnel.terminate for a QUIC setup still in flight — its result will be closed (#1761)");
            }
            if let Some(peer) = tunnel_peers.remove(&session_id) {
                close_within_budget(peer.close(), session_id, "tunnel_terminate").await;
            }
            // The session may instead be on the QUIC data plane.
            // `AgentQuicPeer::close` is synchronous (aborts the accept
            // task; the endpoint drops with the last Arc).
            if let Some(quic_peer) = tunnel_quic_peers.remove(&session_id) {
                quic_peer.close();
            }
        }

        // Handled only on the enrollment's own authenticated socket.
        ServerMsg::InviteCleanupRetry { .. } => {}

        // S1a — operator-triggered forced self-update from the web UI.
        // Hand the request to the updater loop's trigger channel; the
        // actual check/download/install runs there (same gates as the
        // periodic path: 5-min install-storm cooldown; transfer-defer
        // is bypassed with a warn because the operator asked NOW).
        ServerMsg::UpdateNow { pin } => {
            // Multi-org P1: the self-updater is machine-wide, so only the
            // PRIMARY enrollment may drive it — a secondary org's admin
            // must not force-update a binary shared with every other org.
            // The ignore is surfaced (log + LocalAPI OrgStatus counter)
            // rather than silently swallowed.
            if !ctx.is_primary {
                let total = ctx
                    .updates_ignored
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                warn!(
                    org = %ctx.label,
                    ?pin,
                    ignored_total = total,
                    "rc:agent.update ignored — only the primary enrollment drives the \
                     machine-wide self-updater"
                );
                return Ok(());
            }
            info!(?pin, "rc:agent.update — operator-triggered self-update");
            if !crate::updater::request_update_now(pin) {
                // Name the config key as well as the env var: the field case
                // (#1689) was `auto_update = false` in config.toml, and an
                // operator greps for the key they set.
                warn!(
                    "update trigger dropped — auto-update is off on this device \
                     (auto_update = false / MESHHARBORD_AUTO_UPDATE=0), or 4 triggers \
                     are already queued"
                );
            }
        }

        // FR-92 — this org's keep-busy policy (on every connect, and on
        // change). Honoured from EVERY org, not just the primary: a deny is
        // the safe direction, and the device applies the strictest of all its
        // orgs — any one org's deny stops keep busy here and refuses it until
        // that org allows it again. Persisted, so it holds at boot.
        // FR-128 — how this device may reach the centre. Primary only (a secondary org's centre
        // has no say over this device's way to its own). Persisted, so it holds at boot; a
        // socket on the direct path by choice moves onto an entry when the zone now forbids it.
        ServerMsg::ManagementPath { direct, entries } => {
            if ctx.is_primary && !meshharbor_node_core::management_path::disabled() {
                use meshharbor_node_core::management_path as mp;
                let pushed = mp::Pushed { direct, entries };
                info!(
                    direct,
                    entries = pushed.entries.len(),
                    "management path received"
                );
                let centre = mp::centre_host(&agent_cfg.server_url);
                let prev = mp::load_effective(&centre);
                mp::note_pushed(&centre, &pushed);
                if let Some(path) = mp::state_path()
                    && mp::load(&path, &centre) != pushed
                    && let Err(e) = mp::store(&path, &centre, &pushed)
                {
                    warn!(%e, "management path: could not keep it");
                }
                if mp::should_move(&pushed, &agent_cfg.management_entries) {
                    info!(
                        direct,
                        entries = pushed.entries.len(),
                        "management path: path policy changed; reconnecting along updated path"
                    );
                    return Err(ConnectError::Transient(anyhow::anyhow!(
                        "management path: moving onto updated path"
                    )));
                }
                if mp::should_probe_entries_now(&prev, &pushed, &agent_cfg.management_entries) {
                    let local = agent_cfg.management_entries.clone();
                    tokio::spawn(async move {
                        if let Some(entry) =
                            crate::mgmt_entry::first_reachable_entry(&local, &centre).await
                        {
                            info!(%entry, "management path: newly pushed entry answers");
                            crate::mgmt_entry::entry_back_notify().notify_one();
                        }
                    });
                } else if mp::should_probe_direct_now(&prev, &pushed, &agent_cfg.management_entries)
                {
                    direct_probe_trigger.notify_one();
                }
            }
        }
        // FR-129 — a step of switching this device's two-factor on or off, from the admin
        // page. Machine-wide, so primary org only. The device makes and keeps the secret; the
        // code a `confirm` / `disable` carries is checked here, like any other way in.
        ServerMsg::TwoFactorSetup { request_id, op } => {
            use meshharbor_node_core::two_factor as tf;
            use meshharbor_remote_control::models::Confidential;
            use meshharbor_remote_control::signaling::TwoFactorOp;
            let mut answer = ClientMsg::TwoFactorResult {
                request_id: request_id.clone(),
                refused: None,
                retry_after_secs: None,
                enabled: tf::active(),
                secret: None,
                otpauth_uri: None,
                setup_id: None,
                recovery_codes: Vec::new(),
            };
            let refusal = |e: tf::SetupRefusal| {
                let retry = match &e {
                    tf::SetupRefusal::Code(tf::Refusal::Locked(s)) => Some(*s),
                    _ => None,
                };
                if let tf::SetupRefusal::Storage(why) = &e {
                    warn!(%request_id, %why, "two-factor: could not keep the state");
                }
                (e.wire().to_string(), retry)
            };
            let outcome: Result<(), (String, Option<u64>)> = if !ctx.is_primary {
                Err(("not_primary".to_string(), None))
            } else {
                match op {
                    TwoFactorOp::Begin { account } => match tf::begin(&account) {
                        Ok(b) => {
                            if let ClientMsg::TwoFactorResult {
                                secret,
                                otpauth_uri,
                                setup_id,
                                ..
                            } = &mut answer
                            {
                                *secret = Some(Confidential(b.secret));
                                *otpauth_uri = Some(Confidential(b.otpauth_uri));
                                *setup_id = Some(b.setup_id);
                            }
                            Ok(())
                        }
                        Err(e) => Err(refusal(e)),
                    },
                    TwoFactorOp::Confirm { code, setup_id } => {
                        match tf::confirm(code.as_str(), &setup_id) {
                            Ok(codes) => {
                                if let ClientMsg::TwoFactorResult { recovery_codes, .. } =
                                    &mut answer
                                {
                                    *recovery_codes = codes.into_iter().map(Confidential).collect();
                                }
                                Ok(())
                            }
                            Err(e) => Err(refusal(e)),
                        }
                    }
                    TwoFactorOp::Disable { code } => tf::disable(code.as_str()).map_err(refusal),
                }
            };
            if let ClientMsg::TwoFactorResult {
                refused,
                retry_after_secs,
                enabled,
                ..
            } = &mut answer
            {
                *enabled = tf::active();
                if let Err((why, retry)) = outcome {
                    info!(%request_id, refused = %why, "two-factor: setup step refused");
                    *refused = Some(why);
                    *retry_after_secs = retry;
                }
            }
            let _ = outbound_tx.send(answer).await;
        }
        // FR-128 / FR-134 — this device is (or stopped being) its zone's management entry:
        // non-empty key starts/refreshes the listener live; empty key stops it live.
        ServerMsg::ManagementEntryKey { key } => {
            if ctx.is_primary {
                if key.0.is_empty() {
                    crate::mgmt_entry::stop();
                } else {
                    match key.bytes() {
                        Some(k) => {
                            if let Some(port) =
                                crate::mgmt_entry::ensure_started_with_key(agent_cfg, k).await
                            {
                                info!(port, "management entry: attestation key active");
                            }
                        }
                        None => warn!("management entry: unusable key received"),
                    }
                }
            }
        }
        ServerMsg::KeepBusyPolicy { denied } => {
            info!(org = %ctx.label, denied, "keep-busy: org policy received");
            let org_key = agent_cfg.org_runtime_key();
            crate::keep_busy::set_org_policy(&org_key, denied);
            // P3 — on a supervised Mac keep busy runs in the GUI worker,
            // which hears no org itself: hand it every org's word (the
            // strictest), now and on each attach. Deliberately NOT through
            // `delegable_inbound`: that path is primary-only, and a
            // secondary org's deny must reach the worker too.
            if let Some(delegate) = delegate {
                delegate.note_keep_busy_policy(&org_key, denied);
            }
        }

        // Remote config (docs/remote-config.md) — reconcile against a pushed
        // desired state, then SAY what happened.
        //
        // Every branch below reports, including both refusals. That is the
        // point of the report rather than a completeness reflex: an operator
        // watching the dashboard cannot otherwise tell a device that declined
        // from one that never received the frame, and the two refusals here
        // are the ones they will actually hit — each with a concrete next
        // action they can only take if somebody tells them.
        ServerMsg::DeviceNameSync {
            agent_id,
            tenant_id,
            revision,
            name,
        } => {
            if ctx.is_primary {
                remote_cfg
                    .names
                    .apply_and_ack(
                        agent_cfg,
                        crate::device_name::CanonicalName {
                            agent_id,
                            tenant_id,
                            revision,
                            name,
                        },
                        outbound_tx,
                    )
                    .await;
            }
        }
        ServerMsg::PeerRelayServe {
            serve,
            revision,
            backbone_endpoints,
        } => {
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            if ctx.is_primary {
                let outcome = crate::relay_server::apply_server_policy_detailed(
                    serve,
                    revision,
                    &backbone_endpoints,
                    remote_cfg,
                )
                .await;
                match outcome {
                    crate::relay_server::PolicyApplyOutcome::AppliedChanged
                    | crate::relay_server::PolicyApplyOutcome::IdempotentReconnect {
                        recovered: true,
                    } => {
                        info!(
                            org = %ctx.label,
                            serve,
                            ?revision,
                            backbone_endpoints = backbone_endpoints.len(),
                            ?outcome,
                            "org-relay: applied server peer-relay directive"
                        );
                    }
                    crate::relay_server::PolicyApplyOutcome::AppliedUnchanged
                    | crate::relay_server::PolicyApplyOutcome::IdempotentReconnect {
                        recovered: false,
                    }
                    | crate::relay_server::PolicyApplyOutcome::RejectedStale => {
                        debug!(
                            org = %ctx.label,
                            serve,
                            ?revision,
                            backbone_endpoints = backbone_endpoints.len(),
                            ?outcome,
                            "org-relay: peer-relay directive unchanged or ignored"
                        );
                    }
                }
            } else {
                debug!(
                    org = %ctx.label,
                    serve,
                    ?revision,
                    "rc:overlay.peer_relay_serve ignored on secondary enrollment"
                );
            }
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            let _ = (serve, revision, backbone_endpoints);
        }
        ServerMsg::ConfigPush { revision, desired } => {
            use meshharbor_remote_control::models::ConfigOutcome;

            // Machine-wide keys, so only the PRIMARY enrollment may drive
            // them — the identical rule `UpdateNow` applies to the
            // machine-wide self-updater. `AgentConfig::for_org` scopes none
            // of exec_enabled/ssh_*, so a secondary org's push would change
            // what EVERY org on this host can reach.
            if !ctx.is_primary {
                warn!(
                    org = %ctx.label,
                    revision,
                    "rc:agent.config ignored — only the primary enrollment may \
                     change machine-wide config"
                );
                report_config_status(outbound_tx, revision, ConfigOutcome::NotPrimary, None);
                return Ok(());
            }
            // Gate 4, and the reason this feature does not erode it: the
            // device decides whether it accepts pushed config at all, and the
            // server can never set this key.
            //
            // Read LIVE, not from the startup snapshot: this is how the person
            // holding the machine REVOKES the delegation, and a revocation
            // that waited for a service restart — while the control plane's
            // assertions took effect immediately — would be the slower half of
            // a rule that exists to be the last word.
            if !remote_cfg.remote_config_enabled() {
                info!(
                    revision,
                    "rc:agent.config ignored — this device has not opted in \
                     (set remote_config_enabled=true locally to accept pushed config)"
                );
                // Reporting a refusal is NOT a leak of gate 4's protection:
                // the server already knows it pushed and got nothing. What it
                // does not know is WHY, and that difference is the whole gap
                // between "update this device" and "go set one key on it".
                report_config_status(outbound_tx, revision, ConfigOutcome::NotOptedIn, None);
                return Ok(());
            }
            // FR-129 — a two-factor device takes no pushed config: a pushed key must not
            // weaken what its code protects. Its owner changes it locally (over a session that
            // carried a code). Reported as not-opted-in, with the reason in words.
            if meshharbor_node_core::two_factor::active() {
                info!(revision, "rc:agent.config ignored — two-factor is on");
                report_config_status(
                    outbound_tx,
                    revision,
                    ConfigOutcome::NotOptedIn,
                    Some("two-factor is on: this device takes no pushed configuration"),
                );
                return Ok(());
            }
            // Opted in and primary: reconcile against the file on DISK.
            // Idempotent — an already-matching desired state writes nothing,
            // which matters because this runs on every single reconnect.
            match remote_cfg.apply(&desired).await {
                Ok(applied) if applied.is_noop() => {
                    debug!(revision, "rc:agent.config — already matches; nothing to do");
                    // Still reported. A converged device and a device that has
                    // not answered look identical otherwise, and the steady
                    // state of this feature is "everything already matches" —
                    // so the common case would be the one with no evidence.
                    report_config_status(outbound_tx, revision, ConfigOutcome::Noop, None);
                }
                Ok(applied) => {
                    // Two lists, deliberately never one: `exec_enabled` is in
                    // force NOW, while the ssh_* keys are only WRITTEN until
                    // the daemon restarts (the SSH server is spliced into the
                    // packet path at overlay-runtime build). Reporting them
                    // together would tell an operator SSH is on when it isn't.
                    info!(
                        revision,
                        live = ?applied.live,
                        needs_restart = ?applied.needs_restart,
                        "rc:agent.config applied"
                    );
                    if !applied.needs_restart.is_empty() {
                        warn!(
                            keys = ?applied.needs_restart,
                            "rc:agent.config — saved, but these need a daemon restart \
                             to take effect"
                        );
                    }
                    let msg = ClientMsg::ConfigStatus {
                        revision,
                        outcome: ConfigOutcome::Applied,
                        live: applied.live.iter().map(|k| k.to_string()).collect(),
                        needs_restart: applied
                            .needs_restart
                            .iter()
                            .map(|k| k.to_string())
                            .collect(),
                        detail: None,
                    };
                    if outbound_tx.try_send(msg).is_err() {
                        debug!("rc:agent.config_status dropped (outbound queue full or closed)");
                    }
                }
                Err(e) => {
                    warn!(revision, %e, "rc:agent.config apply failed");
                    report_config_status(
                        outbound_tx,
                        revision,
                        ConfigOutcome::Failed,
                        Some(e.as_str()),
                    );
                }
            }
        }

        // Fleet RPC — run one bounded command and answer with rc:rpc.result.
        //
        // The server has already cleared gates 1–3 (org kill-switch, caller
        // permission, the device's ExecPolicy). Gate 4 is ours: `exec_enabled`
        // belongs to whoever holds this box and is the only refusal that
        // survives a compromised control plane.
        //
        // Everything after the gate runs on a SPAWNED task: a command may take
        // up to 300 s and this handler is on the WS receive path — blocking
        // here would stall every other message on this org's socket, including
        // the heartbeat that keeps the device marked online.
        ServerMsg::RpcExec {
            request_id,
            shell,
            command,
            timeout_ms,
            max_output_bytes,
            cwd,
            caller,
            consent_mode,
            via_service,
            run_as,
            two_factor_code,
            attempt_id,
            argv_program,
            argv_args,
            env_bindings,
            issued_at_unix_ms,
            expires_at_unix_ms,
            superadmin_override,
        } => {
            if !ctx.is_active_enrolled_host() {
                warn!(%request_id, %caller, "retired or unenrolled device refused rc:rpc.exec");
                let msg = ClientMsg::RpcResult {
                    request_id,
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    duration_ms: 0,
                    error: Some("this device enrollment is retired or unenrolled".into()),
                    process_outcome: Some(
                        meshharbor_remote_control::models::ExecProcessOutcome::Unknown,
                    ),
                    containment_status: Some(
                        meshharbor_remote_control::models::ExecContainmentStatus::ConfirmedClean,
                    ),
                    output_drain_status: Some(
                        meshharbor_remote_control::models::ExecOutputDrainStatus::Complete,
                    ),
                    truncated_stdout_bytes: 0,
                    truncated_stderr_bytes: 0,
                };
                let _ = outbound_tx.send(msg).await;
                return Ok(());
            }
            let prompt_org_label = if !ctx.is_primary || !agent_cfg.orgs.is_empty() {
                ctx.label.clone()
            } else {
                String::new()
            };
            let mut admitted = match crate::exec::admit(
                crate::exec::ExecAdmitInput {
                    request_id: request_id.clone(),
                    shell,
                    command,
                    timeout_ms,
                    max_output_bytes,
                    cwd,
                    caller: caller.clone(),
                    consent_mode,
                    via_service,
                    allow_via_service: true,
                    run_as,
                    two_factor_code: two_factor_code.map(|c| c.as_str().to_string()),
                    prompt_org_label,
                    superadmin_override,
                    protected: agent_cfg.protected,
                },
                &crate::exec::ExecAdmitServices {
                    remote_cfg,
                    consent_broker,
                    indicator,
                },
            ) {
                Ok(a) => a,
                Err(why) => {
                    let msg = ClientMsg::RpcResult {
                        request_id: request_id.clone(),
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        truncated: false,
                        duration_ms: 0,
                        error: Some(why.clone()),
                        process_outcome: Some(
                            meshharbor_remote_control::models::ExecProcessOutcome::Unknown,
                        ),
                        containment_status: Some(
                            meshharbor_remote_control::models::ExecContainmentStatus::ConfirmedClean,
                        ),
                        output_drain_status: Some(
                            meshharbor_remote_control::models::ExecOutputDrainStatus::Complete,
                        ),
                        truncated_stdout_bytes: 0,
                        truncated_stderr_bytes: 0,
                    };
                    if outbound_tx.send(msg).await.is_err() {
                        crate::exec::shared_outbox().enqueue_result(
                            request_id,
                            crate::exec::ExecOutcome {
                                error: Some(why),
                                ..Default::default()
                            },
                        );
                    }
                    return Ok(());
                }
            };
            if let Some(ref aid) = attempt_id {
                admitted.req.attempt_id = Some(aid.clone());
            }
            if let Some(prog) = argv_program {
                admitted.req.argv = Some((prog, argv_args.unwrap_or_default()));
            }
            if let Some(env_map) = env_bindings {
                admitted.req.env = env_map;
            }
            // Node-side attempt_id dedup & cutoff check for durable fleet exec attempts.
            if let Some(ref aid) = attempt_id {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let issued = issued_at_unix_ms.unwrap_or(now_ms);
                let expires = expires_at_unix_ms
                    .unwrap_or_else(|| issued.saturating_add(crate::exec::ATTEMPT_MAX_REDELIVERY_AGE_MS));
                match crate::exec::shared_jobs()
                    .begin_attempt(aid, issued, expires, now_ms)
                    .await
                {
                    crate::exec::AttemptDedupDecision::Proceed => {}
                    crate::exec::AttemptDedupDecision::CancelledBeforeStart => {
                        let outcome = crate::exec::ExecOutcome::cancelled_before_start();
                        let _ = outbound_tx
                            .send(ClientMsg::RpcResult {
                                request_id,
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                duration_ms: 0,
                                error: outcome.error,
                                process_outcome: Some(outcome.process_outcome),
                                containment_status: Some(outcome.containment_status),
                                output_drain_status: Some(outcome.output_drain_status),
                                truncated_stdout_bytes: 0,
                                truncated_stderr_bytes: 0,
                            })
                            .await;
                        return Ok(());
                    }
                    crate::exec::AttemptDedupDecision::RequestExpired {
                        cutoff_unix_ms,
                        reason,
                    } => {
                        let _ = outbound_tx
                            .send(ClientMsg::RpcResult {
                                request_id,
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                duration_ms: 0,
                                error: Some(format!(
                                    "RequestExpired (cutoff_unix_ms={cutoff_unix_ms}, reason={reason:?})"
                                )),
                                process_outcome: Some(
                                    meshharbor_remote_control::models::ExecProcessOutcome::Unknown,
                                ),
                                containment_status: Some(
                                    meshharbor_remote_control::models::ExecContainmentStatus::ConfirmedClean,
                                ),
                                output_drain_status: Some(
                                    meshharbor_remote_control::models::ExecOutputDrainStatus::Complete,
                                ),
                                truncated_stdout_bytes: 0,
                                truncated_stderr_bytes: 0,
                            })
                            .await;
                        return Ok(());
                    }
                    crate::exec::AttemptDedupDecision::Duplicate => {
                        info!(%request_id, attempt_id = %aid, "rc:rpc.exec duplicate attempt_id suppressed");
                        return Ok(());
                    }
                    crate::exec::AttemptDedupDecision::PersistenceFailed(err) => {
                        let _ = outbound_tx
                            .send(ClientMsg::RpcResult {
                                request_id,
                                exit_code: None,
                                stdout: String::new(),
                                stderr: String::new(),
                                truncated: false,
                                duration_ms: 0,
                                error: Some(format!("attempt journal persistence failed: {err}")),
                                process_outcome: Some(
                                    meshharbor_remote_control::models::ExecProcessOutcome::Unknown,
                                ),
                                containment_status: Some(
                                    meshharbor_remote_control::models::ExecContainmentStatus::ConfirmedClean,
                                ),
                                output_drain_status: Some(
                                    meshharbor_remote_control::models::ExecOutputDrainStatus::Complete,
                                ),
                                truncated_stdout_bytes: 0,
                                truncated_stderr_bytes: 0,
                            })
                            .await;
                        return Ok(());
                    }
                }
            }

            let broker = consent_broker.clone();
            let outbound = outbound_tx.clone();
            let retired_fence = ctx.retired.clone();
            let crate::exec::AdmittedExec {
                req,
                consent_mode,
                via_service,
            } = admitted;
            let ind = indicator.clone();
            tokio::spawn(async move {
                // #2416 — as on the RC path: a question whose control socket
                // closed is withdrawn. Here it matters more, since an Approve
                // given to a stale panel would run the command for a caller
                // no longer waiting for it, and twice if that caller retried.
                let decision = await_prompt_or_socket_end(
                    broker.request_with_mode(&request_id, consent_mode),
                    &outbound,
                    &request_id,
                )
                .await;
                // FR-27 — same convergence point as the RC path: take the
                // native panel down however the question was answered.
                ind.hide_prompt(&request_id);
                let outcome = if retired_fence.load(Ordering::Acquire) {
                    warn!(%request_id, %caller, "rc:rpc.exec fenced by enrollment retirement before launch");
                    crate::exec::ExecOutcome::failed(
                        "this device enrollment retired before command launch",
                    )
                } else if !decision.granted() {
                    // Check whether cancellation aborted consent vs operator denial (`P1 #4`, `P2 #5`).
                    let cancel_key = req
                        .attempt_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(request_id.as_str());
                    if crate::exec::shared_jobs().is_attempt_cancelled(cancel_key)
                        || crate::exec::shared_jobs().is_attempt_cancelled(&request_id)
                        || crate::exec::shared().is_cancelled(cancel_key).await
                        || crate::exec::shared().is_cancelled(&request_id).await
                    {
                        info!(%request_id, %caller, "rc:rpc.exec cancelled while awaiting consent");
                        crate::exec::ExecOutcome::cancelled_before_start()
                    } else {
                        warn!(%request_id, %caller, ?decision, "rc:rpc.exec denied at the device");
                        crate::exec::ExecOutcome::failed(format!(
                            "the operator at this device did not approve the command ({decision:?})"
                        ))
                    }
                } else if {
                    let cancel_key = req
                        .attempt_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(request_id.as_str());
                    crate::exec::shared_jobs().is_attempt_cancelled(cancel_key)
                        || crate::exec::shared_jobs().is_attempt_cancelled(&request_id)
                        || crate::exec::shared().is_cancelled(cancel_key).await
                        || crate::exec::shared().is_cancelled(&request_id).await
                } {
                    info!(%request_id, %caller, "rc:rpc.exec blocked by cancel tombstone before spawn");
                    crate::exec::ExecOutcome::cancelled_before_start()
                } else if retired_fence.load(Ordering::Acquire) {
                    warn!(%request_id, %caller, "rc:rpc.exec fenced by enrollment retirement after cancellation check");
                    crate::exec::ExecOutcome::failed(
                        "this device enrollment retired before command launch",
                    )
                } else if via_service {
                    // FR-94 — approved: ring the SYSTEM service with the
                    // request id alone. It claims the command from the server
                    // and posts the result there itself, so once it has taken
                    // it nothing more is said from here. If it has not, the
                    // reason is this command's answer, and the server
                    // withdraws the command so a late claim cannot run it.
                    match crate::exec_service::ring(&request_id).await {
                        Ok(()) => {
                            info!(%request_id, %caller, "rc:rpc.exec handed to the SYSTEM service");
                            return;
                        }
                        Err(e) => {
                            warn!(%request_id, %caller, %e, "rc:rpc.exec: the SYSTEM service did not take it");
                            if e.contains("cancelled before start") {
                                crate::exec::ExecOutcome::cancelled_before_start()
                            } else {
                                crate::exec::ExecOutcome::failed(e)
                            }
                        }
                    }
                } else {
                    crate::exec::shared()
                        .run(req, &crate::exec::redactor())
                        .await
                };
                if let Err(e) = outbound
                    .send(ClientMsg::RpcResult {
                        request_id: request_id.clone(),
                        exit_code: outcome.exit_code,
                        stdout: outcome.stdout.clone(),
                        stderr: outcome.stderr.clone(),
                        truncated: outcome.truncated,
                        duration_ms: outcome.duration_ms,
                        error: outcome.error.clone(),
                        process_outcome: Some(outcome.process_outcome),
                        containment_status: Some(outcome.containment_status),
                        output_drain_status: Some(outcome.output_drain_status),
                        truncated_stdout_bytes: outcome.truncated_stdout_bytes,
                        truncated_stderr_bytes: outcome.truncated_stderr_bytes,
                    })
                    .await
                {
                    warn!(%request_id, %e, "rc:rpc.result send failed (channel closed); buffering in exec outbox for reconnect replay");
                    crate::exec::shared_outbox().enqueue_result(request_id, outcome);
                }
            });
        }

        // Fleet RPC — persist cancellation tombstone, abort any pending consent
        // prompt, and atomically prevent/kill execution across both worker & SYSTEM (`P1 #4`).
        ServerMsg::RpcCancel { request_id } => {
            let broker = consent_broker.clone();
            let ind = indicator.clone();
            tokio::spawn(async move {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let _ = crate::exec::shared_jobs()
                    .record_cancel_tombstone(&request_id, now_ms, now_ms)
                    .await;
                let consent_aborted = broker.cancel(&request_id);
                ind.hide_prompt(&request_id);
                let found = crate::exec::shared().cancel(&request_id).await;
                // FR-94 — always also propagate cancellation to the SYSTEM service
                // so claimed-but-unstarted SYSTEM attempts receive their tombstone too.
                let in_service = crate::exec_service::cancel(&request_id).await;
                info!(%request_id, consent_aborted, found, in_service, "rc:rpc.cancel");
            });
        }

        // MeshHarbor SSH — the server authorized ONE inbound session against this
        // device. Recording it is all that happens here; the grant is redeemed
        // (and consumed) when a connection authenticates with the named key.
        //
        // Gate 4 is re-checked locally: a device with `ssh_enabled` off must
        // not accumulate grants it would never honour, and refusing loudly
        // beats a caller timing out against a port that answers nothing.
        //
        // FR-83 — and every outcome is ANSWERED (`rc:ssh.grant_ack`). The
        // server holds the caller until it arrives, so the refusals above now
        // reach the person who asked instead of only this log.
        ServerMsg::SshGrant {
            grant_id,
            public_key,
            caller,
            account_mode,
            account,
            expires_at_ms,
            session_secs,
            consent_mode,
            via_service,
            // FR-90 P3-8-2a — an agent session's grant, held to ONE command by
            // this device's SSH server (`ssh::Grant::one_command`), whichever
            // of the two serves it: the worker's below, or the SYSTEM
            // service's, which takes it from its own claim.
            one_command,
            two_factor_code,
            resume_allowed,
            principal_id,
            return_context: _,
            bulk_v3_allowed,
            bulk_v3_grant,
            superadmin_override,
        } => {
            if !ctx.is_active_enrolled_host() {
                warn!(%grant_id, %caller, "retired or unenrolled device refused rc:ssh.grant");
                let _ = outbound_tx.try_send(ClientMsg::SshGrantAck {
                    grant_id,
                    refused: Some(meshharbor_remote_control::models::SshGrantRefusal::Other),
                });
                return Ok(());
            }
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            let local_contained = crate::overlay_cache::is_any_receive_only(remote_cfg.config_path())
                || crate::bulk_v3_broker::is_bulk_v3_contained();
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            let local_contained = crate::bulk_v3_broker::is_bulk_v3_contained();
            let (effective_v3_allowed, effective_v3_grant) = if local_contained || !bulk_v3_allowed
            {
                (false, None)
            } else {
                (true, bulk_v3_grant)
            };
            use crate::ssh::{SshGrantAdmitInput, SshGrantAdmitOutcome};
            let public_key_for_remote = public_key.clone();
            let principal_for_remote = principal_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(caller.trim())
                .to_string();
            match crate::ssh::admit_grant(
                agent_cfg,
                SshGrantAdmitInput {
                    grant_id: grant_id.clone(),
                    public_key,
                    caller: caller.clone(),
                    account_mode,
                    account,
                    expires_at_ms,
                    session_secs,
                    consent_mode,
                    via_service,
                    allow_via_service: true,
                    one_command,
                    two_factor_code: two_factor_code.map(|c| c.as_str().to_string()),
                    org_id: Some(agent_cfg.org_runtime_key()),
                    principal_id,
                    resume_allowed: Some(resume_allowed),
                    bulk_v3_allowed: effective_v3_allowed,
                    bulk_v3_grant: effective_v3_grant,
                    superadmin_override,
                },
            ) {
                SshGrantAdmitOutcome::Recorded => {
                    if let Ok(tenant_oid) = meshharbor_id::ObjectId::parse_str(&agent_cfg.tenant_id)
                        && let Some(hub) = crate::local_http_api::primary_hub()
                    {
                        hub.session_stream.register_remote_session_grant(
                            crate::ssh_persist::local_stream::RemoteSessionGrant {
                                grant_id: grant_id.clone(),
                                tenant_id: tenant_oid,
                                principal_id: principal_for_remote,
                                public_key: public_key_for_remote,
                                expires_at_ms,
                                resume_allowed,
                                one_command,
                            },
                        );
                    }
                    let _ = outbound_tx
                        .send(ClientMsg::SshGrantAck {
                            grant_id,
                            refused: None,
                        })
                        .await;
                }
                SshGrantAdmitOutcome::Refused(refused) => {
                    let _ = outbound_tx
                        .send(ClientMsg::SshGrantAck {
                            grant_id,
                            refused: Some(refused),
                        })
                        .await;
                }
                SshGrantAdmitOutcome::HandToService => {
                    #[cfg(feature = "ssh-server")]
                    {
                        use meshharbor_remote_control::models::SshGrantRefusal;
                        let tx = outbound_tx.clone();
                        tokio::spawn(async move {
                            match crate::exec_service::ring_ssh(&grant_id).await {
                                Ok(()) => info!(
                                    %grant_id, %caller,
                                    "rc:ssh.grant handed to the SYSTEM service"
                                ),
                                Err(e) => {
                                    warn!(
                                        %grant_id, %caller, %e,
                                        "rc:ssh.grant refused — the SYSTEM service did not take it"
                                    );
                                    let _ = tx
                                        .send(ClientMsg::SshGrantAck {
                                            grant_id,
                                            refused: Some(SshGrantRefusal::Other),
                                        })
                                        .await;
                                }
                            }
                        });
                    }
                }
                SshGrantAdmitOutcome::UnsupportedBuild => {}
            }
        }

        // MeshHarbor SSH — the answer to a session THIS device asked for
        // (`mh ssh`). Handed to whichever LocalAPI call is parked on it;
        // an unknown id means that caller already gave up.
        ServerMsg::SshResponse {
            request_id,
            address,
            port,
            grant_id,
            host_pubkey,
            expires_at_ms,
            error,
            // FR-129 — the target refused on two-factor.
            two_factor,
            // FR-139 — optional server-signed offline SSH capability. Cached
            // daemon-internally; NEVER exposed over LocalAPI or logged.
            offline_cap,
            // FR-141 — whether the target & grant permit persistent resumable SSH PTYs.
            resume,
            // MeshHarbor v7.9.0 — whether both ends & server grant authorize BulkProtocol::V3.
            bulk_v3_allowed,
            bulk_v3_grant,
            // MeshHarbor v7.20.0 — isolated single-device bridge ticket for cross-account shared SSH.
            shared_bridge,
        } => {
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            let origin_contained =
                crate::overlay_cache::is_any_receive_only(remote_cfg.config_path())
                    || crate::bulk_v3_broker::is_bulk_v3_contained();
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            let origin_contained = crate::bulk_v3_broker::is_bulk_v3_contained();
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            if error.is_none()
                && !origin_contained
                && let Some(cap) = offline_cap.as_deref()
            {
                crate::p2pctl::store_offline_cap(
                    &agent_cfg.org_runtime_key(),
                    &agent_cfg.tenant_id,
                    cap,
                );
            }
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            let _ = &offline_cap;
            let (effective_v3_allowed, effective_v3_grant) =
                if error.is_none() && !origin_contained && bulk_v3_allowed {
                    (true, bulk_v3_grant)
                } else {
                    (false, None)
                };
            let effective_shared_bridge = if error.is_none() && !origin_contained {
                shared_bridge.map(|b| tunnel_core::localapi::LocalSharedSshBridge {
                    kind: match b.kind {
                        meshharbor_remote_control::signaling::SshBridgeKind::Share => {
                            tunnel_core::localapi::LocalSshBridgeKind::Share
                        }
                        meshharbor_remote_control::signaling::SshBridgeKind::Superadmin => {
                            tunnel_core::localapi::LocalSshBridgeKind::Superadmin
                        }
                    },
                    server_url: agent_cfg.server_url.clone(),
                    share_id: b.share_id,
                    device_id: b.device_id,
                    target_tenant_id: b.target_tenant_id,
                    account: b.account,
                    token: b.token,
                })
            } else {
                None
            };
            // The key itself is never logged — only whether one arrived. It is
            // public, but a log line is the wrong place to start treating key
            // material as printable, and "did the server have one for this
            // device" is the whole diagnostic value anyway.
            info!(
                %request_id,
                address = ?address, port = ?port, grant_id = ?grant_id,
                verifiable = host_pubkey.is_some(), error = ?error,
                resume,
                bulk_v3_allowed = effective_v3_allowed,
                shared_bridge = effective_shared_bridge.is_some(),
                "rc:ssh.response"
            );
            crate::ssh_origin::deliver(
                &request_id,
                crate::ssh_origin::SshGrantAnswer {
                    address,
                    port,
                    host_pubkey,
                    grant_id,
                    expires_at_ms,
                    error,
                    two_factor,
                    resume,
                    bulk_v3_allowed: effective_v3_allowed,
                    bulk_v3_grant: effective_v3_grant,
                    shared_bridge: effective_shared_bridge,
                },
            );
        }

        // MeshHarbor v7.9.0 (P0-3) — authoritative server answer to `rc:bulk_v3.revalidate`
        // for `<= 15s` active lease renewal or fresh resume revalidation.
        ServerMsg::BulkV3RevalidateResult {
            request_id,
            allowed,
            policy_epoch,
            lease_ttl_secs,
            expires_at_unix,
            grant,
            reason,
        } => {
            crate::bulk_v3_broker::deliver_revalidate_result(
                &request_id,
                crate::bulk_v3_broker::BulkV3RevalidateReply {
                    allowed,
                    policy_epoch,
                    lease_ttl_secs,
                    expires_at_unix,
                    grant,
                    reason,
                },
            );
        }

        // 0.5.0 — Server-authorized admin takeover toggle (only sent over the
        // authenticated server→agent WebSocket after live RBAC verification).
        // Scoped to sessions owned by THIS org's peer table so one org cannot
        // toggle a session belonging to another enrolled org.
        ServerMsg::AdminTakeover { session_id, active } => {
            if peers.holds(&session_id) {
                info!(%session_id, active, org = %agent_cfg.tenant_id, "server-authorized rc:admin.takeover applied");
                crate::input::arbiter::global().set_admin_takeover(session_id, active);
            } else {
                warn!(%session_id, active, org = %agent_cfg.tenant_id, "rc:admin.takeover ignored: session not in this org's peer table");
            }
        }

        // FR-141 — server-initiated revocation of surviving persistent SSH PTY
        // sessions (org kill-switch off, device policy off, principal removal,
        // or single-session/grant kill). Strictly scoped to THIS connection's org/tenant.
        ServerMsg::SshRevoke {
            scope,
            principal,
            sid,
            reason,
        } => {
            let org_id = agent_cfg.org_runtime_key();
            let (killed_persist, killed_classic) = apply_ssh_revoke_for_org(
                &org_id,
                &agent_cfg.tenant_id,
                &scope,
                principal.as_deref(),
                sid.as_deref(),
                reason.as_deref(),
            )
            .await;
            info!(
                %org_id,
                tenant_id = %agent_cfg.tenant_id,
                %scope,
                principal = ?principal,
                sid = ?sid,
                reason = ?reason,
                killed = killed_persist + killed_classic,
                killed_persist,
                killed_classic,
                "processed rc:ssh.revoke"
            );
        }

        // Fleet RPC — the answer to a command THIS device asked another device
        // to run (`mh exec`). Handed to whichever LocalAPI call is parked
        // on it; an unknown id means that caller already gave up.
        ServerMsg::RpcExecResponse {
            request_id,
            exit_code,
            stdout,
            stderr,
            truncated,
            duration_ms,
            error,
            offline_cap,
        } => {
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            if error.is_none()
                && !crate::overlay_cache::is_any_receive_only(remote_cfg.config_path())
                && let Some(cap) = offline_cap.as_deref()
            {
                crate::p2pctl::store_offline_cap(
                    &agent_cfg.org_runtime_key(),
                    &agent_cfg.tenant_id,
                    cap,
                );
            }
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            let _ = &offline_cap;
            let delivered = crate::exec::deliver_response(
                &request_id,
                crate::exec::ExecOutcome {
                    exit_code,
                    // The wire carried text; the byte views are that text.
                    stdout_bytes: stdout.as_bytes().to_vec(),
                    stderr_bytes: stderr.as_bytes().to_vec(),
                    stdout,
                    stderr,
                    truncated,
                    duration_ms,
                    error,
                    ..Default::default()
                },
            );
            if !delivered {
                debug!(%request_id, "rc:rpc.response for an unknown request — caller gave up");
            }
        }

        // FR-40 — retire THIS org's overlay key: mint → persist → report →
        // reconnect under the new identity
        // (`docs/fr/FR-40-overlay-key-rotation.md`).
        //
        // Deliberately NOT primary-only: the key is per enrollment
        // (`AgentConfig::for_org` scopes it), so org B's admin rotating org B's
        // key on a shared host touches nothing of org A's — the opposite of
        // `rc:agent.update` / `rc:agent.config`, which drive machine-wide
        // state. Every branch reports, refusals included: the operator is
        // looking at a security action "in flight" and each refusal has a
        // different fix.
        ServerMsg::KeyRotate { request_id } => {
            use meshharbor_remote_control::models::KeyRotationOutcome;

            if agent_cfg.overlay_key_rotation == Some(false) {
                warn!(
                    %request_id,
                    "rc:agent.key_rotate refused — overlay_key_rotation=false on this device"
                );
                report_key_rotated(
                    outbound_tx,
                    &request_id,
                    KeyRotationOutcome::Disabled,
                    None,
                    None,
                    agent_cfg.overlay_wg_key_epoch,
                    Some("overlay_key_rotation=false on the device"),
                );
                return Ok(());
            }
            // The device's OWN ceiling. The server has one too, but a bound
            // that exists only on the ordering side is not a bound.
            if !key_rotation_ceiling_ok(&agent_cfg.org_runtime_key()) {
                warn!(
                    %request_id,
                    "rc:agent.key_rotate refused — a rotation ran less than a minute ago"
                );
                report_key_rotated(
                    outbound_tx,
                    &request_id,
                    KeyRotationOutcome::RateLimited,
                    None,
                    None,
                    agent_cfg.overlay_wg_key_epoch,
                    Some("rotated less than 60 s ago"),
                );
                return Ok(());
            }
            // A build with no overlay surface has nothing to rotate. The mint
            // lives in `crate::key_rotation`, which carries the feature split,
            // so this arm — and `ConnectError::KeyRotated` — compiles the same
            // in every feature set (see that module's doc for why that is not
            // merely tidy).
            let Some((new_secret, new_public)) = crate::key_rotation::mint_wg_identity() else {
                warn!(
                    %request_id,
                    "rc:agent.key_rotate refused — this build has no overlay surface"
                );
                report_key_rotated(
                    outbound_tx,
                    &request_id,
                    KeyRotationOutcome::Unsupported,
                    None,
                    None,
                    0,
                    Some("no overlay surface in this build"),
                );
                return Ok(());
            };
            {
                let old_public = agent_cfg
                    .overlay_wg_secret_key
                    .as_deref()
                    .and_then(crate::key_rotation::wg_public_of);
                // Persist FIRST. If this fails the identity stays and the
                // device says so: a key that is not written down would be
                // lost at the next restart, and the device would come back as
                // the key it just retired.
                let key_epoch = match remote_cfg
                    .rotate_overlay_key(
                        ctx.is_primary,
                        tenant_id,
                        &agent_cfg.agent_id,
                        new_secret.clone(),
                    )
                    .await
                {
                    Ok(epoch) => epoch,
                    Err(e) => {
                        warn!(
                            %request_id,
                            error = %e,
                            "rc:agent.key_rotate failed — identity unchanged"
                        );
                        report_key_rotated(
                            outbound_tx,
                            &request_id,
                            KeyRotationOutcome::Failed,
                            old_public.as_deref(),
                            None,
                            agent_cfg.overlay_wg_key_epoch,
                            Some(&e),
                        );
                        return Ok(());
                    }
                };
                info!(
                    org = %ctx.label,
                    %request_id,
                    old_public_key = old_public.as_deref().unwrap_or("-"),
                    new_public_key = %new_public,
                    key_epoch,
                    "rc:agent.key_rotate — new overlay key persisted; reconnecting under it"
                );
                // P1c — queue the same report for the NEXT session first
                // (the copy below rides a socket that is about to close).
                pending_rotation_reports()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        agent_cfg.org_runtime_key(),
                        PendingRotationReport {
                            request_id: request_id.clone(),
                            old_public_key: old_public.clone(),
                            new_public_key: new_public.clone(),
                            key_epoch,
                        },
                    );
                report_key_rotated(
                    outbound_tx,
                    &request_id,
                    KeyRotationOutcome::Rotated,
                    old_public.as_deref(),
                    Some(&new_public),
                    key_epoch,
                    None,
                );
                // Let the report leave on this session before it ends — the
                // pump drains the outbound queue concurrently. Even if it is
                // lost, the join under the new key is what the server verifies.
                tokio::time::sleep(Duration::from_millis(300)).await;
                // Same teardown as `Goodbye`: the `?`-propagated Err below
                // would otherwise skip it and leave peers to a 10–30 s
                // silence-detect instead of a clean close.
                peers.end_connection(ConnExit::KeyRotated).await;
                close_all_tunnel_peers(tunnel_peers).await;
                close_all_tunnel_quic_peers(tunnel_quic_peers).await;
                pending_codecs.clear();
                pending_transports.clear();
                pending_chroma.clear();
                pending_chunk_framing.clear();
                pending_wire_caps.clear();
                pending_audio.clear();
                pending_permissions.clear();
                pending_session_meta.clear();
                return Err(ConnectError::KeyRotated {
                    secret_base64: new_secret,
                    key_epoch,
                });
            }
        }

        // Multi-org — "Add to another organization" from the admin UI: enroll
        // this machine into a SECOND org on the same server, from a pushed
        // single-use token, and bring that org's loop up without a restart.
        ServerMsg::JoinOrg {
            enrollment_token,
            label,
            overlay_mode,
        } => {
            // Same escalation guard as `rc:agent.update`: only the PRIMARY
            // enrollment may add orgs. A secondary org's admin borrows this
            // device — it must not be able to hand it to further orgs.
            if !ctx.is_primary {
                warn!(
                    org = %ctx.label,
                    "rc:agent.join_org ignored — only the primary enrollment may \
                     add organizations"
                );
                return Ok(());
            }
            // Off-loop: the join makes an HTTP round-trip and takes the
            // config write lock. The message loop must keep pumping (a
            // blocked loop trips the watchdog + the receive-liveness
            // deadline).
            let cfg = agent_cfg.clone();
            tokio::spawn(async move {
                match crate::org_join::join_from_push(
                    &cfg,
                    &enrollment_token,
                    label.as_deref(),
                    overlay_mode.as_deref(),
                )
                .await
                {
                    Ok(outcome) => info!(?outcome, "rc:agent.join_org applied"),
                    Err(e) => {
                        warn!(error = %format!("{e:#}"), "rc:agent.join_org failed")
                    }
                }
            });
        }

        // FR-52 P3c — an outsider's login, relayed by the server. Answered in
        // a task, not inline: the live config read waits on the config lock,
        // which `rc password set` holds across an Argon2 derivation, and the
        // control loop must not stall behind it. Answered in EVERY build —
        // this one included when it has no credential stack — because every
        // build advertises `external-access` and a silent device would make
        // the server wait out its bound.
        ServerMsg::ExtauthKe1 {
            attempt_id,
            principal,
            ke1,
        } => {
            let (is_primary, remote_cfg, tx) =
                (ctx.is_primary, remote_cfg.clone(), outbound_tx.clone());
            tokio::spawn(async move {
                let reply =
                    crate::extauth::on_ke1(is_primary, &remote_cfg, attempt_id, principal, &ke1)
                        .await;
                let _ = tx.send(reply).await;
            });
        }
        ServerMsg::ExtauthKe3 {
            attempt_id,
            principal,
            ke3,
        } => {
            let (is_primary, remote_cfg, tx) =
                (ctx.is_primary, remote_cfg.clone(), outbound_tx.clone());
            tokio::spawn(async move {
                let reply =
                    crate::extauth::on_ke3(is_primary, &remote_cfg, attempt_id, principal, &ke3)
                        .await;
                let _ = tx.send(reply).await;
            });
        }
        ServerMsg::OverlayServiceMap { revision, services } => {
            tracing::debug!(
                revision,
                count = services.len(),
                "received overlay service map"
            );
        }
        ServerMsg::VpnTopology { payload, .. } => {
            if let Some(vpn) = resolve_vpn_for_frame(ctx, frame_attest) {
                let retired = Arc::clone(&ctx.retired);
                tokio::spawn(async move {
                    if retired.load(Ordering::Acquire) {
                        return;
                    }
                    if let Err(e) = vpn.handle_topology(*payload).await {
                        warn!(%e, "vpn: failed to apply topology snapshot from server");
                    }
                });
            }
        }
        ServerMsg::VpnNodeAuthTable { payload, .. } => {
            if let Some(vpn) = resolve_vpn_for_frame(ctx, frame_attest) {
                let tx = outbound_tx.clone();
                let retired = Arc::clone(&ctx.retired);
                tokio::spawn(async move {
                    if retired.load(Ordering::Acquire) {
                        return;
                    }
                    let reply = vpn.handle_node_auth_table(*payload).await;
                    let _ = tx.send(reply).await;
                });
            }
        }
        ServerMsg::VpnGatewayConfig { payload, .. } => {
            if let Some(vpn) = resolve_vpn_for_frame(ctx, frame_attest) {
                let tx = outbound_tx.clone();
                let retired = Arc::clone(&ctx.retired);
                tokio::spawn(async move {
                    if retired.load(Ordering::Acquire) {
                        return;
                    }
                    let reply = vpn.handle_gateway_config(*payload).await;
                    let _ = tx.send(reply).await;
                });
            }
        }
        ServerMsg::VpnGatewayProbe {
            request_id,
            group_or_exits,
            timeout_ms,
            ..
        } => {
            if let Some(vpn) = resolve_vpn_for_frame(ctx, frame_attest) {
                let tx = outbound_tx.clone();
                let retired = Arc::clone(&ctx.retired);
                tokio::spawn(async move {
                    if retired.load(Ordering::Acquire) {
                        return;
                    }
                    let reply = vpn
                        .handle_gateway_probe(request_id, group_or_exits, timeout_ms)
                        .await;
                    let _ = tx.send(reply).await;
                });
            }
        }
        ServerMsg::VpnLocalApiProxyReq {
            request_id,
            method,
            path,
            query,
            body,
            ..
        } => {
            let tx = outbound_tx.clone();
            let retired = Arc::clone(&ctx.retired);
            #[cfg(feature = "vpn-client")]
            let vpn_opt = resolve_vpn_for_frame(ctx, frame_attest);
            tokio::spawn(async move {
                #[cfg(feature = "vpn-client")]
                let (status, content_type, resp_body) = if retired.load(Ordering::Acquire) {
                    (
                        503,
                        "application/json; charset=utf-8".to_string(),
                        r#"{"error":"host_retired"}"#.to_string(),
                    )
                } else if let Some(vpn) = vpn_opt {
                    let resp = crate::vpn::local_web_ui::dispatch_local_vpn_api(
                        &vpn,
                        &method,
                        &path,
                        query.as_deref(),
                        body.as_bytes(),
                        true,
                    )
                    .await;
                    match String::from_utf8(resp.body) {
                        Ok(s) => (resp.status, resp.content_type, s),
                        Err(_) => (
                            502,
                            "application/json; charset=utf-8".to_string(),
                            r#"{"error":"invalid_utf8_response"}"#.to_string(),
                        ),
                    }
                } else {
                    (
                        501,
                        "application/json; charset=utf-8".to_string(),
                        r#"{"error":"vpn_unavailable"}"#.to_string(),
                    )
                };
                #[cfg(not(feature = "vpn-client"))]
                let (status, content_type, resp_body) = {
                    let _ = (retired, method, path, query, body);
                    (
                        501,
                        "application/json; charset=utf-8".to_string(),
                        r#"{"error":"vpn_unavailable"}"#.to_string(),
                    )
                };
                let _ = tx
                    .send(ClientMsg::VpnLocalApiProxyResp {
                        request_id,
                        status,
                        content_type,
                        body: resp_body,
                    })
                    .await;
            });
        }
        ServerMsg::SshMgmtRequest {
            request_id,
            op,
            principal,
            session_ref,
            force,
            include_exited,
        } => {
            let org_id = agent_cfg.org_runtime_key();
            let tx = outbound_tx.clone();
            tokio::spawn(async move {
                #[cfg(feature = "ssh-server")]
                let payload = {
                    let resp = crate::ssh_persist::handle_server_ssh_mgmt_request(
                        &org_id,
                        &op,
                        principal.as_deref(),
                        session_ref.as_deref(),
                        force,
                        include_exited,
                    )
                    .await;
                    serde_json::to_value(resp).unwrap_or_else(|e| {
                        serde_json::json!({
                            "ok": false,
                            "error": format!("failed to serialize ssh mgmt response: {e}")
                        })
                    })
                };
                #[cfg(not(feature = "ssh-server"))]
                let payload = {
                    let _ = (org_id, op, principal, session_ref, force, include_exited);
                    serde_json::json!({
                        "ok": false,
                        "error": "durable SSH server is not enabled in this agent build"
                    })
                };
                let _ = tx
                    .send(ClientMsg::SshMgmtResponse {
                        request_id,
                        payload,
                    })
                    .await;
            });
        }
        ServerMsg::SshDirectoryResync { publisher_epoch } => {
            if let Some(dir_pub) = ctx
                .directory_publisher
                .clone()
                .or_else(crate::ssh_persist::directory_publisher)
            {
                tokio::spawn(async move {
                    if let Err(e) = dir_pub.handle_resync_request(publisher_epoch).await {
                        warn!(%e, publisher_epoch, "ssh-directory: failed handling ServerMsg::SshDirectoryResync");
                    }
                });
            }
        }
        ServerMsg::SshSessionStreamOpen {
            stream_id,
            session_id,
            mode,
            principal_id,
            initial_credits,
            resume_binding_id,
            resume_writer_gen,
            resume_binding_gen,
        } => {
            #[cfg(feature = "ssh-server")]
            {
                let parsed_stream = uuid::Uuid::parse_str(stream_id.trim());
                let parsed_session = uuid::Uuid::parse_str(session_id.trim());
                let resume_lease = resume_binding_id
                    .as_deref()
                    .and_then(|raw| uuid::Uuid::parse_str(raw.trim()).ok())
                    .and_then(|bid| Some((bid, resume_writer_gen?, resume_binding_gen?)));
                if let (Ok(stream_uuid), Ok(session_uuid)) = (parsed_stream, parsed_session) {
                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
                    ctx.remote_ssh_streams.insert(stream_id.clone(), in_tx);
                    let map = Arc::clone(&ctx.remote_ssh_streams);
                    let out_tx = outbound_tx.clone();
                    let sid_key = stream_id.clone();
                    let device_key =
                        crate::peer_auth::device_key(remote_cfg.config_path(), tenant_id).ok();
                    tokio::spawn(async move {
                        crate::ssh_persist::local_stream::run_remote_bridge_stream(
                            stream_uuid,
                            session_uuid,
                            mode,
                            principal_id,
                            initial_credits,
                            resume_lease,
                            in_rx,
                            out_tx,
                            device_key,
                        )
                        .await;
                        map.remove(&sid_key);
                    });
                } else {
                    let _ = outbound_tx.try_send(ClientMsg::SshSessionStreamClosed {
                        stream_id,
                        reason: "invalid_stream_or_session_id".into(),
                    });
                }
            }
            #[cfg(not(feature = "ssh-server"))]
            {
                let _ = (
                    session_id,
                    mode,
                    principal_id,
                    initial_credits,
                    resume_binding_id,
                    resume_writer_gen,
                    resume_binding_gen,
                );
                let _ = outbound_tx.try_send(ClientMsg::SshSessionStreamClosed {
                    stream_id,
                    reason: "ssh_server_disabled".into(),
                });
            }
        }
        ServerMsg::SshSessionStreamFrame {
            stream_id,
            payload_b64,
        } => {
            use base64::Engine as _;
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&payload_b64) {
                let tx_opt = ctx
                    .remote_ssh_streams
                    .get(&stream_id)
                    .map(|entry| entry.value().clone());
                if let Some(tx) = tx_opt {
                    match tx.try_send(raw) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(raw)) => {
                            // Propagate bounded FIFO backpressure instead of silently dropping
                            // terminal input frames (`Board A F1`, `Board C #9`). If the consumer
                            // stays stalled past the grace window, fail closed honestly.
                            match tokio::time::timeout(
                                std::time::Duration::from_millis(250),
                                tx.send(raw),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) | Err(_) => {
                                    ctx.remote_ssh_streams.remove(&stream_id);
                                    let _ = outbound_tx.try_send(ClientMsg::SshSessionStreamClosed {
                                        stream_id,
                                        reason: "ingress_backpressure_overflow".into(),
                                    });
                                }
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            ctx.remote_ssh_streams.remove(&stream_id);
                            let _ = outbound_tx.try_send(ClientMsg::SshSessionStreamClosed {
                                stream_id,
                                reason: "stream_closed".into(),
                            });
                        }
                    }
                }
            }
        }
        ServerMsg::SshSessionStreamClose { stream_id, .. } => {
            ctx.remote_ssh_streams.remove(&stream_id);
        }
        ServerMsg::SshRecordingSearchRequest {
            request_id,
            query,
            case_sensitive,
            session_ids,
            max_decompressed_bytes,
            max_cpu_wall_ms,
            max_hits,
            client_pub_b64,
            client_nonce_b64,
        } => {
            let out_tx = outbound_tx.clone();
            let device_key =
                crate::peer_auth::device_key(remote_cfg.config_path(), tenant_id).ok();
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                // Mandatory E2EE for recording search (`Board A F16`, `Board B #5`):
                // NEVER return plaintext snippets — fail closed whenever ephemeral client key is missing!
                let e2ee_req = client_pub_b64
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .zip(
                        client_nonce_b64
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                    );
                let Some((cpub, cnonce)) = e2ee_req else {
                    let _ = out_tx
                        .send(ClientMsg::SshRecordingSearchResponse {
                            request_id,
                            hits: Vec::new(),
                            scanned_decompressed_bytes: 0,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            truncated: false,
                            agent_pub_b64: None,
                            agent_nonce_b64: None,
                            peer_auth_sig_b64: None,
                            ciphertext_b64: None,
                            error: Some(
                                "recording search requires ephemeral client E2EE key".to_string(),
                            ),
                        })
                        .await;
                    return;
                };
                let search_res = tokio::task::spawn_blocking(move || {
                    #[cfg(feature = "ssh-server")]
                    let recordings_root =
                        crate::ssh_persist::recordings_dir_for(&crate::ssh_persist::state_dir());
                    #[cfg(not(feature = "ssh-server"))]
                    let recordings_root =
                        crate::rc_continuity::platform_runtime_state_dir().join("recordings");

                    let mut all_hits: Vec<serde_json::Value> = Vec::new();
                    let mut scanned_bytes: u64 = 0;
                    let mut truncated = false;
                    let hit_cap = (max_hits as usize).clamp(1, 50);
                    let byte_cap = max_decompressed_bytes
                        .clamp(1, crate::mhrec::search::DEFAULT_MAX_DECOMPRESSED_SCAN_BYTES);
                    let wall_cap = max_cpu_wall_ms
                        .clamp(1, crate::mhrec::search::DEFAULT_MAX_CPU_WALL_MS);

                    for raw_sid in session_ids {
                        let elapsed = started.elapsed().as_millis() as u64;
                        if elapsed >= wall_cap || scanned_bytes >= byte_cap || all_hits.len() >= hit_cap {
                            truncated = true;
                            break;
                        }
                        let Ok(sid) = uuid::Uuid::parse_str(raw_sid.trim()) else {
                            continue;
                        };
                        let rec_dir = recordings_root.join(sid.to_string());
                        if !rec_dir.is_dir() {
                            continue;
                        }
                        let bounds = crate::mhrec::search::LocalSearchBounds {
                            max_decompressed_scan_bytes: byte_cap.saturating_sub(scanned_bytes).max(1),
                            max_cpu_wall_ms: wall_cap.saturating_sub(elapsed).max(1),
                            max_hits: hit_cap.saturating_sub(all_hits.len()).max(1),
                        };
                        #[cfg(feature = "ssh-server")]
                        let report_res = crate::mhrec::search::search_recording_dir_guarded(
                            &crate::ssh_persist::resource_broker(),
                            &rec_dir,
                            &query,
                            case_sensitive,
                            bounds,
                        );
                        #[cfg(not(feature = "ssh-server"))]
                        let report_res = crate::mhrec::search::search_recording_dir(
                            &rec_dir,
                            &query,
                            case_sensitive,
                            bounds,
                        );
                        if let Ok(report) = report_res {
                            scanned_bytes =
                                scanned_bytes.saturating_add(report.scanned_decompressed_bytes);
                            if report.truncated {
                                truncated = true;
                            }
                            for hit in report.hits {
                                if all_hits.len() >= hit_cap {
                                    truncated = true;
                                    break;
                                }
                                if let Ok(v) = serde_json::to_value(&hit) {
                                    all_hits.push(v);
                                }
                            }
                        }
                    }

                    (
                        all_hits,
                        scanned_bytes,
                        started.elapsed().as_millis() as u64,
                        truncated,
                    )
                })
                .await;

                let msg = match search_res {
                    Ok((hits, scanned_decompressed_bytes, elapsed_ms, truncated)) => {
                        let payload_json = serde_json::json!({ "hits": hits });
                        let plaintext = serde_json::to_vec(&payload_json).unwrap_or_default();
                        let context = format!("{request_id}:search");
                        match crate::ssh_persist::e2ee::seal_recording_payload_for_client(
                            &cpub,
                            &cnonce,
                            &context,
                            &plaintext,
                            device_key.as_deref(),
                        ) {
                            Ok(sealed) => ClientMsg::SshRecordingSearchResponse {
                                request_id,
                                hits: Vec::new(),
                                scanned_decompressed_bytes,
                                elapsed_ms,
                                truncated,
                                agent_pub_b64: Some(sealed.agent_pub_b64),
                                agent_nonce_b64: Some(sealed.agent_nonce_b64),
                                peer_auth_sig_b64: sealed.peer_auth_sig_b64,
                                ciphertext_b64: Some(sealed.ciphertext_b64),
                                error: None,
                            },
                            Err(err) => ClientMsg::SshRecordingSearchResponse {
                                request_id,
                                hits: Vec::new(),
                                scanned_decompressed_bytes,
                                elapsed_ms,
                                truncated,
                                agent_pub_b64: None,
                                agent_nonce_b64: None,
                                peer_auth_sig_b64: None,
                                ciphertext_b64: None,
                                error: Some(format!("recording search E2EE seal failed: {err}")),
                            },
                        }
                    }
                    Err(e) => ClientMsg::SshRecordingSearchResponse {
                        request_id,
                        hits: Vec::new(),
                        scanned_decompressed_bytes: 0,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        truncated: false,
                        agent_pub_b64: None,
                        agent_nonce_b64: None,
                        peer_auth_sig_b64: None,
                        ciphertext_b64: None,
                        error: Some(format!("recording search task failed: {e}")),
                    },
                };
                let _ = out_tx.send(msg).await;
            });
        }
        ServerMsg::SshRecordingEventsRequest {
            request_id,
            session_id,
            format,
            max_bytes,
            client_pub_b64,
            client_nonce_b64,
        } => {
            let out_tx = outbound_tx.clone();
            let device_key =
                crate::peer_auth::device_key(remote_cfg.config_path(), tenant_id).ok();
            tokio::spawn(async move {
                let req_id_for_ctx = request_id.clone();
                let res = tokio::task::spawn_blocking(move || {
                    if client_pub_b64.trim().is_empty() || client_nonce_b64.trim().is_empty() {
                        return Err(
                            "recording events request requires client_pub_b64 and client_nonce_b64 for E2EE"
                                .to_string(),
                        );
                    }
                    let Ok(sid) = uuid::Uuid::parse_str(session_id.trim()) else {
                        return Err("invalid session_id UUID".to_string());
                    };
                    #[cfg(feature = "ssh-server")]
                    let recordings_root =
                        crate::ssh_persist::recordings_dir_for(&crate::ssh_persist::state_dir());
                    #[cfg(not(feature = "ssh-server"))]
                    let recordings_root =
                        crate::rc_continuity::platform_runtime_state_dir().join("recordings");
                    let rec_dir = recordings_root.join(sid.to_string());
                    if !rec_dir.is_dir() {
                        return Err("recording directory not found on target node".to_string());
                    }
                    let cap = (max_bytes as usize).clamp(4096, 2 * 1024 * 1024);
                    let (norm_fmt, payload_json) = match format.trim().to_ascii_lowercase().as_str() {
                        "cast" => {
                            let rep = crate::mhrec::export::export_asciicast_bounded(
                                &rec_dir, None, None, cap,
                            )
                            .map_err(|e| e.to_string())?;
                            let text = String::from_utf8_lossy(&rep.output_bytes).into_owned();
                            (
                                "cast",
                                serde_json::json!({
                                    "content_text": text,
                                    "replaced_non_utf8_bytes": rep.replaced_non_utf8_bytes,
                                    "compaction_gaps": rep.compaction_gaps_encountered,
                                    "truncated": false,
                                }),
                            )
                        }
                        "mhrec" => {
                            use base64::Engine as _;
                            let rep = crate::mhrec::export::export_mhrec_bounded(&rec_dir, cap)
                                .map_err(|e| e.to_string())?;
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&rep.bytes);
                            (
                                "mhrec",
                                serde_json::json!({
                                    "content_b64": b64,
                                    "compaction_gaps": rep.gap_markers.len() as u64,
                                    "truncated": false,
                                }),
                            )
                        }
                        _ => {
                            let rep = crate::mhrec::export::export_replay_events(
                                &rec_dir, 10_000, cap,
                            )
                            .map_err(|e| e.to_string())?;
                            let events_val: Vec<serde_json::Value> = rep
                                .events
                                .into_iter()
                                .filter_map(|ev| serde_json::to_value(ev).ok())
                                .collect();
                            (
                                "events",
                                serde_json::json!({
                                    "events": events_val,
                                    "cols": rep.cols,
                                    "rows": rep.rows,
                                    "duration_ms": rep.duration_ms,
                                    "replaced_non_utf8_bytes": rep.replaced_non_utf8_bytes,
                                    "compaction_gaps": rep.compaction_gaps,
                                    "truncated": rep.truncated,
                                }),
                            )
                        }
                    };
                    let plaintext = serde_json::to_vec(&payload_json)
                        .map_err(|e| format!("failed serializing recording payload: {e}"))?;
                    let context = format!("{req_id_for_ctx}:{session_id}:{norm_fmt}");
                    crate::ssh_persist::e2ee::seal_recording_payload_for_client(
                        &client_pub_b64,
                        &client_nonce_b64,
                        &context,
                        &plaintext,
                        device_key.as_deref(),
                    )
                })
                .await;

                let msg = match res {
                    Ok(Ok(sealed)) => ClientMsg::SshRecordingEventsResponse {
                        request_id,
                        ok: true,
                        agent_pub_b64: Some(sealed.agent_pub_b64),
                        agent_nonce_b64: Some(sealed.agent_nonce_b64),
                        peer_auth_sig_b64: sealed.peer_auth_sig_b64,
                        ciphertext_b64: Some(sealed.ciphertext_b64),
                        error: None,
                    },
                    Ok(Err(err)) => ClientMsg::SshRecordingEventsResponse {
                        request_id,
                        ok: false,
                        agent_pub_b64: None,
                        agent_nonce_b64: None,
                        peer_auth_sig_b64: None,
                        ciphertext_b64: None,
                        error: Some(err),
                    },
                    Err(e) => ClientMsg::SshRecordingEventsResponse {
                        request_id,
                        ok: false,
                        agent_pub_b64: None,
                        agent_nonce_b64: None,
                        peer_auth_sig_b64: None,
                        ciphertext_b64: None,
                        error: Some(format!("recording events task failed: {e}")),
                    },
                };
                let _ = out_tx.send(msg).await;
            });
        }
        ServerMsg::SshSessionControlRequest {
            request_id,
            session_id,
            host_incarnation,
            principal_id,
            action,
            expected_writer_gen,
            device_label,
            notify_min_secs,
            notify_on_nonzero,
            notify_disabled,
        } => {
            let out_tx = outbound_tx.clone();
            let self_agent_id = agent_cfg.agent_id.clone();
            tokio::spawn(async move {
                #[cfg(not(feature = "ssh-server"))]
                {
                    let _ = (
                        session_id,
                        host_incarnation,
                        principal_id,
                        action,
                        expected_writer_gen,
                        device_label,
                        notify_min_secs,
                        notify_on_nonzero,
                        notify_disabled,
                        self_agent_id,
                    );
                    let _ = out_tx
                        .send(ClientMsg::SshSessionControlResponse {
                            request_id,
                            ok: false,
                            status: "unavailable".into(),
                            role: None,
                            writer_gen: None,
                            binding_gen: None,
                            binding_id: None,
                            confirmed_input_offset: None,
                            message: Some("ssh-server feature disabled on target daemon".into()),
                            conflict: None,
                        })
                        .await;
                }
                #[cfg(feature = "ssh-server")]
                {
                    use meshharbor_node_core::pty_resume::now_unix_ms;
                    use meshharbor_node_core::session::{
                        ControlOutcome, DEFAULT_HANDOFF_DEADLINE_MS, DEFAULT_QUIESCE_WAIT_MS,
                        NotifyPolicy, SESSION_PROTOCOL_REVISION, SessionControlIntent,
                        SessionControlRequest, SessionKey,
                    };
                    let parsed_sid = uuid::Uuid::parse_str(session_id.trim());
                    let parsed_inc = uuid::Uuid::parse_str(host_incarnation.trim());
                    let parsed_aid = self_agent_id
                        .parse::<meshharbor_id::ObjectId>()
                        .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
                    let (Ok(sid), Ok(inc)) = (parsed_sid, parsed_inc) else {
                        let _ = out_tx
                            .send(ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: false,
                                status: "invalid_request".into(),
                                role: None,
                                writer_gen: None,
                                binding_gen: None,
                                binding_id: None,
                                confirmed_input_offset: None,
                                message: Some("invalid session_id or host_incarnation UUID".into()),
                                conflict: None,
                            })
                            .await;
                        return;
                    };
                    let session_key = SessionKey {
                        agent_id: parsed_aid,
                        session_id: sid,
                        host_incarnation: inc,
                    };
                    if action.trim().eq_ignore_ascii_case("notify_policy") {
                        let policy = if notify_disabled == Some(true) {
                            NotifyPolicy::Never
                        } else {
                            NotifyPolicy::Custom {
                                min_duration_secs: u64::from(notify_min_secs.unwrap_or(60)),
                                on_nonzero_exit: notify_on_nonzero.unwrap_or(true),
                            }
                        };
                        let reply = match crate::ssh_persist::update_session_notify_policy(
                            session_key,
                            policy,
                        )
                        .await
                        {
                            Ok(()) => ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: true,
                                status: "ok".into(),
                                role: None,
                                writer_gen: None,
                                binding_gen: None,
                                binding_id: None,
                                confirmed_input_offset: None,
                                message: None,
                                conflict: None,
                            },
                            Err(detail) => ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: false,
                                status: "error".into(),
                                role: None,
                                writer_gen: None,
                                binding_gen: None,
                                binding_id: None,
                                confirmed_input_offset: None,
                                message: Some(detail),
                                conflict: None,
                            },
                        };
                        let _ = out_tx.send(reply).await;
                        return;
                    }
                    let intent = match action.trim().to_ascii_lowercase().as_str() {
                        "watch" => SessionControlIntent::Watch,
                        "attach" => SessionControlIntent::Attach {
                            quiesce_wait_ms: DEFAULT_QUIESCE_WAIT_MS,
                        },
                        "steal" => SessionControlIntent::Steal {
                            expected_writer_gen,
                            quiesce_wait_ms: DEFAULT_QUIESCE_WAIT_MS,
                        },
                        "handoff" => SessionControlIntent::Handoff {
                            expected_writer_gen: expected_writer_gen.unwrap_or(0),
                            deadline_ms: DEFAULT_HANDOFF_DEADLINE_MS,
                            recipient_binding_id: uuid::Uuid::new_v4(),
                        },
                        "kill" => SessionControlIntent::Kill { force: false },
                        "query_status" => SessionControlIntent::QueryStatus,
                        other => {
                            let _ = out_tx
                                .send(ClientMsg::SshSessionControlResponse {
                                    request_id,
                                    ok: false,
                                    status: "invalid_action".into(),
                                    role: None,
                                    writer_gen: None,
                                    binding_gen: None,
                                    binding_id: None,
                                    confirmed_input_offset: None,
                                    message: Some(format!("unsupported action: {other}")),
                                    conflict: None,
                                })
                                .await;
                            return;
                        }
                    };
                    let now = now_unix_ms();
                    let ctrl_req = SessionControlRequest {
                        protocol_revision: SESSION_PROTOCOL_REVISION,
                        request_id: uuid::Uuid::new_v4(),
                        issued_at_unix_ms: now,
                        expires_at_unix_ms: now.saturating_add(60_000),
                        request_digest: [0u8; 32],
                        session: session_key,
                        intent,
                    }
                    .with_computed_digest();
                    let reply = match crate::ssh_persist::send_session_control(
                        session_key,
                        ctrl_req,
                        principal_id,
                        device_label,
                        false,
                    )
                    .await
                    {
                        Ok(resp) => match resp.outcome {
                            ControlOutcome::Granted { lease }
                            | ControlOutcome::HandoffCommitted { lease } => {
                                ClientMsg::SshSessionControlResponse {
                                    request_id,
                                    ok: true,
                                    status: "active".into(),
                                    role: Some("writer".into()),
                                    writer_gen: Some(lease.writer_gen),
                                    binding_gen: Some(lease.binding_gen),
                                    binding_id: Some(lease.binding_id.to_string()),
                                    confirmed_input_offset: Some(resp.confirmed_input_offset),
                                    message: None,
                                    conflict: None,
                                }
                            }
                            ControlOutcome::ObserverAttached { .. } => {
                                ClientMsg::SshSessionControlResponse {
                                    request_id,
                                    ok: true,
                                    status: "watching".into(),
                                    role: Some("observer".into()),
                                    writer_gen: None,
                                    binding_gen: None,
                                    binding_id: None,
                                    confirmed_input_offset: Some(resp.confirmed_input_offset),
                                    message: None,
                                    conflict: None,
                                }
                            }
                            ControlOutcome::WriterOccupied {
                                holder_device,
                                holder_principal,
                                writer_gen,
                                active_binding_connected,
                                idle_secs,
                            } => ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: false,
                                status: "writer_occupied".into(),
                                role: None,
                                writer_gen: Some(writer_gen),
                                binding_gen: None,
                                binding_id: None,
                                confirmed_input_offset: Some(resp.confirmed_input_offset),
                                message: Some("writer seat currently occupied".into()),
                                conflict: Some(serde_json::json!({
                                    "session_id": sid.to_string(),
                                    "holder_device": holder_device.unwrap_or_else(|| "unknown".into()),
                                    "holder_principal": holder_principal,
                                    "writer_gen": writer_gen,
                                    "active_binding_connected": active_binding_connected,
                                    "idle_secs": idle_secs,
                                })),
                            },
                            ControlOutcome::QuiescencePending {
                                writer_gen,
                                binding_gen,
                                blocked_since_ms,
                            } => ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: false,
                                status: "quiescence_pending".into(),
                                role: None,
                                writer_gen: Some(writer_gen),
                                binding_gen: Some(binding_gen),
                                binding_id: None,
                                confirmed_input_offset: Some(resp.confirmed_input_offset),
                                message: Some(format!(
                                    "quiescence pending since {blocked_since_ms}"
                                )),
                                conflict: None,
                            },
                            ControlOutcome::Status(summary) => {
                                ClientMsg::SshSessionControlResponse {
                                    request_id,
                                    ok: true,
                                    status: "status".into(),
                                    role: if summary.has_active_writer {
                                        Some("writer".into())
                                    } else {
                                        None
                                    },
                                    writer_gen: Some(summary.writer_gen),
                                    binding_gen: Some(summary.binding_gen),
                                    binding_id: resp.active_binding_id.map(|id| id.to_string()),
                                    confirmed_input_offset: Some(summary.written_offset),
                                    message: None,
                                    conflict: None,
                                }
                            }
                            ControlOutcome::Ok => ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: true,
                                status: "ok".into(),
                                role: None,
                                writer_gen: None,
                                binding_gen: None,
                                binding_id: None,
                                confirmed_input_offset: Some(resp.confirmed_input_offset),
                                message: None,
                                conflict: None,
                            },
                            other => ClientMsg::SshSessionControlResponse {
                                request_id,
                                ok: false,
                                status: "rejected".into(),
                                role: None,
                                writer_gen: None,
                                binding_gen: None,
                                binding_id: None,
                                confirmed_input_offset: None,
                                message: Some(format!("{other:?}")),
                                conflict: None,
                            },
                        },
                        Err(detail) => ClientMsg::SshSessionControlResponse {
                            request_id,
                            ok: false,
                            status: "error".into(),
                            role: None,
                            writer_gen: None,
                            binding_gen: None,
                            binding_id: None,
                            confirmed_input_offset: None,
                            message: Some(detail),
                            conflict: None,
                        },
                    };
                    let _ = out_tx.send(reply).await;
                }
            });
        }
        ServerMsg::PublicIngressMap {
            revision,
            hmac_key_b64,
            routes,
            domain_suffixes,
            public_port,
            account_handoff_url,
        } => {
            if ctx.is_primary
                && ctx.is_active_enrolled_host()
                && let Some(sup) = ctx.public_ingress.as_ref()
            {
                sup.apply_map(
                    revision,
                    hmac_key_b64,
                    routes,
                    domain_suffixes,
                    public_port,
                    account_handoff_url,
                );
            } else {
                debug!(
                    revision,
                    count = routes.len(),
                    "received public ingress map (edge ingress disabled on this node)"
                );
            }
        }
        ServerMsg::PublicIngressDialError {
            stream_id,
            code,
            reason,
        } => {
            if ctx.is_primary
                && ctx.is_active_enrolled_host()
                && let Some(sup) = ctx.public_ingress.as_ref()
            {
                sup.handle_dial_error(&stream_id, code, reason);
            }
        }
        ServerMsg::PublicIngressUseRelay {
            stream_id,
            relay_ws_url,
            relay_token,
        } => {
            if ctx.is_primary
                && ctx.is_active_enrolled_host()
                && let Some(sup) = ctx.public_ingress.as_ref()
            {
                sup.handle_use_relay(stream_id, relay_ws_url, relay_token, ctx.token.get());
            }
        }
        ServerMsg::PublicIngressAccept {
            stream_id,
            route_id,
            target,
            edge_tls_host,
            edge_tls_port,
            stream_token,
            fallback_ws_url,
            ..
        } => {
            // Multi-org public ingress target policy:
            // - Normal non-contained secondary-org enrollments may serve their OWN org's
            //   public ingress routes dispatched over that org's authenticated WS.
            // - Contained (`receive_only`), guest, or ephemeral enrollments strictly require
            //   server-attested `allow_contained == true`.
            // - Retired or unenrolled hosts ALWAYS fail closed regardless of `allow_contained`.
            let org_key = agent_cfg.org_runtime_key();
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            let is_receive_only = crate::p2pctl::is_org_receive_only(&org_key)
                || crate::overlay_cache::is_any_receive_only(remote_cfg.config_path())
                || crate::bulk_v3_broker::is_bulk_v3_contained();
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            let is_receive_only = crate::p2pctl::is_org_receive_only(&org_key)
                || crate::bulk_v3_broker::is_bulk_v3_contained();
            let policy = crate::public_ingress_target::TargetAcceptPolicy {
                is_receive_only,
                is_ephemeral: agent_cfg.ephemeral,
                is_guest: agent_cfg.is_guest_only(),
                is_primary_retired: ctx.retired.load(Ordering::Acquire),
                is_unenrolled: ctx.unenrolled,
                allow_contained: frame_attest.allow_contained,
            };
            crate::public_ingress_target::spawn_accept(
                crate::public_ingress_target::PublicIngressAcceptParams {
                    stream_id,
                    route_id,
                    target,
                    edge_tls_host,
                    edge_tls_port,
                    stream_token,
                    fallback_ws_url,
                    agent_token: ctx.token.get(),
                },
                policy,
            );
        }

        ServerMsg::VpnCommand {
            request_id,
            envelope,
            ..
        } => {
            let tx = outbound_tx.clone();
            let retired = Arc::clone(&ctx.retired);
            let unenrolled = ctx.unenrolled;
            let authorized = authorize_vpn_command_frame(ctx, frame_attest, &envelope);
            tokio::spawn(async move {
                let response = if retired.load(Ordering::Acquire) {
                    serde_json::json!({
                        "ok": false,
                        "conflict": false,
                        "error": "host enrollment is retired",
                        "revision": 0,
                        "revision_epoch": 1,
                        "snapshot": null
                    })
                } else if unenrolled {
                    serde_json::json!({
                        "ok": false,
                        "conflict": false,
                        "error": "host is unenrolled",
                        "revision": 0,
                        "revision_epoch": 1,
                        "snapshot": null
                    })
                } else if authorized {
                    if let Some(hub) = crate::local_http_api::primary_hub() {
                        match serde_json::from_value::<
                            meshharbor_node_core::vpn_policy::DeviceVpnCommandEnvelope,
                        >(envelope)
                        {
                            Ok(env) => {
                                let res = hub.vpn_service.execute(env).await;
                                serde_json::to_value(res).unwrap_or_default()
                            }
                            Err(e) => serde_json::json!({
                                "ok": false,
                                "conflict": false,
                                "error": format!("invalid vpn command envelope: {e}"),
                                "revision": 0,
                                "revision_epoch": 1,
                                "snapshot": null
                            }),
                        }
                    } else {
                        serde_json::json!({
                            "ok": false,
                            "conflict": false,
                            "error": "DeviceVPNService unavailable",
                            "revision": 0,
                            "revision_epoch": 1,
                            "snapshot": null
                        })
                    }
                } else {
                    serde_json::json!({
                        "ok": false,
                        "conflict": false,
                        "error": "VPN mutations only permitted on primary enrollment",
                        "revision": 0,
                        "revision_epoch": 1,
                        "snapshot": null
                    })
                };
                let _ = tx
                    .send(ClientMsg::VpnCommandResult {
                        request_id,
                        response,
                    })
                    .await;
            });
        }
        ServerMsg::AccountClipboardSync { item, .. } => {
            if authorize_account_relay_frame(ctx, frame_attest, &item)
                && let Some(hub) = crate::local_http_api::primary_hub()
            {
                let retired = Arc::clone(&ctx.retired);
                tokio::spawn(async move {
                    if retired.load(Ordering::Acquire) {
                        return;
                    }
                    if let Err(e) = hub.clipboard.handle_remote_sync(item).await {
                        debug!(%e, "clipboard-sync: ignored remote sync item");
                    }
                });
            }
        }
        ServerMsg::QuickDropSignal { payload, .. } => {
            if authorize_account_relay_frame(ctx, frame_attest, &payload)
                && let Some(hub) = crate::local_http_api::primary_hub()
            {
                if let Err(e) = hub.quick_drop.handle_incoming_signal(payload) {
                    warn!(%e, "quick-drop: rejected incoming signal");
                }
            }
        }

        // Remaining tunnel-flow `ServerMsg` variants
        // (TunnelOpened / TcpForwardAccept / TcpForwardReject /
        // TcpHalfClose / TcpClosed / TunnelRevoked) target the
        // browser-side tunnel-client, not the agent. Catch-all +
        // debug log so a misrouted message is visible but doesn't
        // trip a "non-exhaustive match" build error if the variants
        // change shape later.
        //
        // `#[allow(unreachable_patterns)]` because in a checkout where
        // the tunnel `ServerMsg` variants haven't landed yet (e.g.
        // master before the T2 wire types merge), the explicit arms
        // above already cover every variant and clippy flags this
        // arm as dead. The allow makes the same source compile both
        // before and after the variants land. See CLAUDE.md
        // "Defensive enum catch-alls" rule.
        #[allow(unreachable_patterns)]
        other => {
            debug!(
                ?other,
                "tunnel-side ServerMsg routed to agent signaling — ignoring"
            );
        }
    }
    Ok(())
}

/// Ordinary offer auditing cannot authorize an X14 child. The parent-scoped
/// checker is mandatory even when ordinary authentication is Off or Audit.
pub(crate) fn check_file_child_offer(
    parent: Option<&std::sync::Mutex<crate::peer::FileChildAuthorization>>,
    offer: &ServerMsg,
) -> std::result::Result<(), crate::peer::FileChildDenial> {
    use crate::peer::FileChildDenial;
    parent
        .ok_or(FileChildDenial::ParentUnavailable)?
        .lock()
        .map_err(|_| FileChildDenial::ParentUnavailable)?
        .check_offer(offer)
}

/// #2551 — the `t` tag of a server message, read from its raw JSON without
/// building the message a second time: the stage a `ws.text` arm is refined
/// to, so a stall in the dispatch names the message it was handling.
fn server_msg_tag(text: &str) -> Option<&str> {
    #[derive(serde::Deserialize)]
    struct Tag<'a> {
        #[serde(borrow)]
        t: &'a str,
    }
    serde_json::from_str::<Tag<'_>>(text).ok().map(|tag| tag.t)
}

/// T2.10d: tear down every tunnel peer on WS disconnect. Cheap
/// no-op when the map is empty (normal for agents that never serve
/// a tunnel).
async fn close_all_tunnel_peers(
    tunnel_peers: &mut HashMap<meshharbor_id::ObjectId, Arc<crate::tunnel::peer::AgentTunnelPeer>>,
) {
    if tunnel_peers.is_empty() {
        return;
    }
    let count = tunnel_peers.len();
    for (session_id, peer) in tunnel_peers.drain() {
        // Same bound as the session table's — a webrtc close on a captured
        // network must not stall the signaling loop into the watchdog.
        close_within_budget(peer.close(), session_id, "tunnel_ws_disconnect").await;
    }
    info!(count, "torn down agent tunnel peers on ws disconnect");
}

/// #1754 — what the reap arm took out of the session maps for a session
/// whose client is gone.
enum ReapedTunnelPeer {
    WebRtc(Arc<crate::tunnel::peer::AgentTunnelPeer>),
    Quic(Arc<crate::tunnel::quic_peer::AgentQuicPeer>),
}

impl ReapedTunnelPeer {
    fn transport(&self) -> &'static str {
        match self {
            ReapedTunnelPeer::WebRtc(_) => "webrtc-dc",
            ReapedTunnelPeer::Quic(_) => "quic",
        }
    }
}

/// #1754 — the reap arm's decision, kept pure so it can be locked by a test:
/// remove `session_id` from BOTH maps and hand back what was held, or `None`
/// when neither held it — in which case the arm does nothing at all, and in
/// particular sends no `rc:tunnel.terminate`. A session lives on one data
/// plane, but both maps are cleared regardless so a stale entry can never
/// survive its twin. Removing (not reading) is what makes a second report
/// for the same session — a peer's own close fires the same handlers — a
/// no-op rather than a second close and a second terminate.
fn take_reaped_tunnel_peer(
    session_id: meshharbor_id::ObjectId,
    tunnel_peers: &mut HashMap<meshharbor_id::ObjectId, Arc<crate::tunnel::peer::AgentTunnelPeer>>,
    tunnel_quic_peers: &mut TunnelQuicPeers,
) -> Option<ReapedTunnelPeer> {
    let webrtc = tunnel_peers.remove(&session_id);
    let quic = tunnel_quic_peers.remove(&session_id);
    match (webrtc, quic) {
        (Some(peer), _) => Some(ReapedTunnelPeer::WebRtc(peer)),
        (None, Some(peer)) => Some(ReapedTunnelPeer::Quic(peer)),
        (None, None) => None,
    }
}

/// Phase 1d (quic-v1): tear down every QUIC tunnel peer on WS
/// disconnect. `AgentQuicPeer::close` is synchronous (aborts the
/// accept task; the quinn endpoint drops with the last `Arc`), so
/// unlike [`close_all_tunnel_peers`] there's no per-peer `.await`.
/// Cheap no-op when the map is empty (normal for non-QUIC agents).
async fn close_all_tunnel_quic_peers(tunnel_quic_peers: &mut TunnelQuicPeers) {
    if tunnel_quic_peers.is_empty() {
        return;
    }
    let count = tunnel_quic_peers.len();
    for (_, peer) in tunnel_quic_peers.drain() {
        peer.close();
    }
    info!(count, "torn down agent QUIC tunnel peers on ws disconnect");
}

/// R3 — per-tenant stash of QUIC tunnel peers that SURVIVE a transient
/// control-WS reattach. QUIC flows self-signal over their own streams (no
/// welded control-WS sender — see `tunnel_core::forward::run_flow_quic`), so
/// an established QUIC/derp data plane keeps flowing while the control WS
/// re-establishes; the server-side grace (`MESHHARBOR__RC__TUNNEL_GRACE_SECS`)
/// keeps the session from being terminated meanwhile. Gated on
/// `tunnel_peers_survive_reattach` (default off ⇒ pre-R3 byte-identical).
/// Size-capped so a long agent outage (client re-opened elsewhere ⇒ orphaned
/// peers) can't leak sockets without bound; a dropped peer self-closes via
/// its #602 Drop.
/// A control-WS session's live QUIC tunnel peers, keyed by tunnel session id.
type TunnelQuicPeers = HashMap<meshharbor_id::ObjectId, Arc<crate::tunnel::quic_peer::AgentQuicPeer>>;

static TUNNEL_QUIC_SURVIVAL: std::sync::LazyLock<
    std::sync::Mutex<std::collections::BTreeMap<String, TunnelQuicPeers>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));

/// Max surviving QUIC sessions stashed per tenant (orphan-leak bound).
const TUNNEL_QUIC_SURVIVAL_CAP: usize = 32;

/// The R3 agent gate (`MESHHARBORD_TUNNEL_PEERS_SURVIVE_REATTACH`, default
/// off). Read per exit so a live `mh config set` + restart flips it.
fn tunnel_peers_survive_enabled() -> bool {
    tunnel_core::env::flag("TUNNEL_PEERS_SURVIVE_REATTACH", false)
}

/// Reclaim the tenant's stashed QUIC peers at the start of a control-WS
/// session. Empty when the flag is off — pre-R3 behaviour byte-identical.
fn reclaim_survived_quic_peers(tenant: &str) -> TunnelQuicPeers {
    if !tunnel_peers_survive_enabled() {
        return HashMap::new();
    }
    let mut map = TUNNEL_QUIC_SURVIVAL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(tenant)
        .unwrap_or_default();
    drop_parked_quic_corpses(&mut map);
    if !map.is_empty() {
        info!(
            count = map.len(),
            "R3: reclaimed surviving QUIC tunnel peers across control-WS reattach"
        );
    }
    map
}

/// #1754 — drop from a reclaimed R3 stash every peer whose one connection
/// already ended while it was parked (the client gave up during the
/// outage). Such a peer is a corpse: re-adopted into the new session's map,
/// its endpoint socket and, on the relayed flavours, its TURN allocation
/// would live until a terminate that a client already gone never sends.
/// Its own report on the reap channel is answered by an empty map. Returns
/// how many were dropped.
fn drop_parked_quic_corpses(map: &mut TunnelQuicPeers) -> usize {
    let before = map.len();
    map.retain(|sid, peer| {
        if peer.accept_ended() {
            info!(session_id = %sid, "R3: dropping a parked QUIC tunnel peer whose client left during the reattach (#1754)");
            peer.close();
            false
        } else {
            true
        }
    });
    before - map.len()
}

/// On a TRANSIENT control-WS exit (RX deadline, resume-skew, netstate probe,
/// pong-RTT, read/write/pong error): STASH the QUIC peers so they survive to
/// the next session (flag on), or close them as today (flag off). TERMINAL
/// exits — shutdown and `Goodbye` — call [`close_all_tunnel_quic_peers`]
/// directly instead (a re-registration or a delete must not keep peers).
async fn park_survived_quic_peers(tunnel_quic_peers: &mut TunnelQuicPeers, tenant: &str) {
    if !tunnel_peers_survive_enabled() {
        close_all_tunnel_quic_peers(tunnel_quic_peers).await;
        return;
    }
    if tunnel_quic_peers.is_empty() {
        return;
    }
    let count = tunnel_quic_peers.len();
    let mut stash = TUNNEL_QUIC_SURVIVAL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let slot = stash.entry(tenant.to_string()).or_default();
    for (sid, peer) in tunnel_quic_peers.drain() {
        slot.insert(sid, peer);
    }
    while slot.len() > TUNNEL_QUIC_SURVIVAL_CAP {
        let Some(k) = slot.keys().next().cloned() else {
            break;
        };
        slot.remove(&k); // dropped peer self-closes (#602 Drop)
    }
    let stashed = slot.len();
    drop(stash);
    info!(
        count,
        stashed, "R3: parked QUIC tunnel peers to survive the control-WS reattach"
    );
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// How long [`local_control_sink`] waits for its own loopback connection to
/// arrive at its own listener. Generous: it is one SYN on 127.0.0.1.
const LOCAL_SINK_ACCEPT: Duration = Duration::from_secs(5);

/// FR-43 P3 — the control connection of an unenrolled GUI worker: a WebSocket
/// over loopback TCP whose far end, in this process, only reads.
///
/// The worker serves the daemon's delegated sessions with the SAME select loop
/// every enrollment runs ([`connect_once`]), and that loop, with its helpers, is
/// written against one concrete stream type. An unenrolled worker has no server
/// to dial, so it gets a real [`Ws`] whose far end swallows what the loop sends
/// (heartbeats, telemetry for a row that does not exist) and answers its
/// keepalive pings — tungstenite replies to a ping while it reads — so the
/// receive-liveness deadline holds. Nothing is ever sent TO the worker on it,
/// so the only messages the loop serves are the delegated ones.
///
/// ⚠️ The far end takes exactly OUR connection: an accepted peer whose address
/// is not our client socket's own is dropped. Without the check, a local
/// process that raced the accept would become the end that answers our pings;
/// it could still inject nothing (the far end never writes a message, and our
/// client's real peer stays in a backlog only this listener can drain), but a
/// sink that serves a stranger is not a sink.
async fn local_control_sink() -> anyhow::Result<Ws> {
    use tokio_tungstenite::tungstenite::protocol::Role;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .context("binding the loopback listener")?;
    let addr = listener.local_addr()?;
    let client = tokio::net::TcpStream::connect(addr)
        .await
        .context("connecting to the loopback listener")?;
    let ours = client.local_addr()?;
    let far = tokio::time::timeout(LOCAL_SINK_ACCEPT, async {
        loop {
            let (sock, peer) = listener.accept().await?;
            if peer == ours {
                return std::io::Result::Ok(sock);
            }
            warn!(%peer, "loopback control sink: dropped a connection that was not ours");
        }
    })
    .await
    .context("our own loopback connection never arrived")??;
    drop(listener);
    tokio::spawn(async move {
        let mut far =
            tokio_tungstenite::WebSocketStream::from_raw_socket(far, Role::Server, None).await;
        // Reading is what flushes the pong for each ping; the frames themselves
        // are for a server this worker does not have.
        while let Some(Ok(_)) = far.next().await {}
    });
    Ok(tokio_tungstenite::WebSocketStream::from_raw_socket(
        tokio_tungstenite::MaybeTlsStream::Plain(client),
        Role::Client,
        None,
    )
    .await)
}

/// Single choke point for every frame written to the control WS, bounded
/// by `WS_SEND_TIMEOUT` (see its doc for the field failure this exists
/// for). A timeout is reported as an ordinary send error so every caller
/// takes its existing failed-send path — which for all of them means
/// cycling the connection. Cancelling a tungstenite send mid-flush is
/// safe here because no caller reuses the stream after an error.
async fn send_frame(ws: &mut Ws, frame: Message) -> Result<()> {
    match tokio::time::timeout(WS_SEND_TIMEOUT, ws.send(frame)).await {
        Ok(res) => res.context("ws send"),
        Err(_elapsed) => Err(anyhow::anyhow!(
            "ws send wedged for {} s (route captured mid-flight?) — cycling the connection",
            WS_SEND_TIMEOUT.as_secs()
        )),
    }
}

/// The next rc message the daemon delegated to us, or never if this process is
/// not a supervised worker.
///
/// `pending()` rather than an `Option` arm with a guard: a `select!` branch
/// that is simply never ready is the honest encoding of "this process is not a
/// worker", and it keeps the arm's body identical in both cases.
async fn next_delegated(
    rx: &mut Option<&mut mpsc::Receiver<crate::delegate::WorkerInbound>>,
) -> Option<crate::delegate::WorkerInbound> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Send one reply for a session, to wherever that session's replies go.
///
/// The WS path keeps its DIRECT write. That is not incidental: the outbound
/// queue is drained by an arm of the same `select!` that calls
/// `handle_server_msg`, so while that function runs — holding `&mut ws` — no
/// queued message can be written, and the SDP answer has therefore always
/// preceded the peer's first ICE candidate. A queued answer would lose that.
///
/// A DELEGATED session has one ordered queue for everything, so the answer may
/// follow the first candidates. Safe, and verified rather than assumed: the
/// controller buffers early ICE in `pendingRemoteIce` (`useRemoteControl.ts`)
/// exactly because `addIceCandidate` throws before `setRemoteDescription`, and
/// flushes it when the answer lands.
/// One `rc:session.stats` for `session_id`.
fn session_stats_msg(
    session_id: meshharbor_id::ObjectId,
    t: &crate::peer::SessionTelemetry,
    transfers: meshharbor_remote_control::signaling::Transfers,
) -> ClientMsg {
    ClientMsg::SessionStats {
        session_id: session_id.to_hex(),
        bytes_sent: t.bytes_sent,
        bytes_recv: t.bytes_recv,
        fps: t.fps,
        rtt_ms: t.rtt_ms,
        keyframe_requests: t.keyframe_requests,
        input_events: t.input_events,
        shared_seconds: t.shared_seconds,
        mixed_dial_seconds: t.mixed_dial_seconds,
        transfers,
        // FR-102 P9c — absent until the carrier was observed, so an older
        // server never sees the key and a sample before `Connected` carries
        // nothing to misread.
        carrier: t.carrier.map(|c| c.as_str().to_string()),
    }
}

/// Queue ONE `rc:session.stats` for a live session on THE PEER'S OWN SENDER —
/// the FR-43 P2b-2 seam every message about a session leaves through — with
/// the sample Wave 2 built inline. Shared by the 30 s heartbeat tick and the
/// FR-102 P9d carrier-ready trigger so the two cannot drift.
///
/// Why the peer's sender and not this connection's WS: on a supervised Mac
/// (FR-43) the GUI worker that holds a delegated session's peer is its OWN
/// enrollment with its own WS, while the session row carries the DAEMON's
/// `agent_id`. A sample written up the worker's WS matches nothing in
/// `merge_live_stats` (`{_id, agent_id: <the socket's>, ended_at: null}`) and
/// is dropped without a word — with the file notes it carried. The peer's
/// sender is the loop's `outbound_tx` for an own session (the `outbound_rx`
/// arm writes it to the WS one hop later) and the delegation channel for a
/// delegated one (`delegable_outbound` passes `SessionStats`; the daemon
/// relays it under its own identity). The worker also serves its OWN sessions
/// under its own row, which is why this is decided per peer, never
/// connection-wide.
///
/// - Real telemetry within [`SESSION_STATS_BUDGET`]. ⚠️ Never a zeros sample:
///   `merge_live_stats` `$set`s every counter, so a sample of zeros would
///   overwrite the server's live totals (the hazard [`final_session_stats`]'s
///   doc spells out). A telemetry timeout therefore SKIPS this peer — it takes
///   nothing and sends nothing.
/// - FR-101 P3 — the session's clipboard and file traffic ride along; the file
///   notes are TAKEN, so a sample that could not be queued hands them back
///   with [`crate::session_telemetry::SessionCounters::restore_file_notes`].
/// - FR-102 P9c — the recorded carrier rides it, once observed.
///
/// ⚠️ `try_send`, never `.send().await`: the loop that calls this is the loop
/// that drains `outbound_rx`, so awaiting a full queue would wait on itself. A
/// `Full` or `Closed` queue sends nothing this round — logged, the notes
/// restored, and the next tick retries. Best-effort either way: telemetry must
/// never tear down a working session, and the heartbeat frame is what proves
/// liveness. Returns whether a sample was queued.
async fn send_one_session_stats(
    session_id: meshharbor_id::ObjectId,
    peer: &AgentPeer,
    pump: &'static str,
) -> bool {
    let t = match tokio::time::timeout(SESSION_STATS_BUDGET, peer.telemetry()).await {
        Ok(t) => t,
        Err(_elapsed) => {
            warn!(
                %session_id,
                "session telemetry timed out — skipping its stats this round \
                 (wedged ICE after a network transition?)"
            );
            watchdog::tick(pump);
            return false;
        }
    };
    let transfers = crate::session_telemetry::counters(session_id).take_transfers();
    let msg = session_stats_msg(session_id, &t, transfers);
    match peer.outbound().try_send(msg) {
        Ok(()) => true,
        Err(e) => {
            let why = match &e {
                mpsc::error::TrySendError::Full(_) => "queue full",
                mpsc::error::TrySendError::Closed(_) => "queue closed",
            };
            debug!(%session_id, why, "session stats not queued this round — the next tick retries");
            if let ClientMsg::SessionStats { transfers, .. } = e.into_inner() {
                crate::session_telemetry::counters(session_id).restore_file_notes(transfers.files);
            }
            false
        }
    }
}

/// FR-101 P3 — the last `rc:session.stats` of a session that is ending, so
/// the clipboard and file traffic since the previous 30 s sample still
/// reaches the audit. A session shorter than one sample would otherwise
/// report nothing at all.
///
/// Taken before the peer closes: its telemetry needs the live connection,
/// and its counters are forgotten when it drops. `None` when the session
/// moved nothing worth auditing, or when its telemetry did not answer within
/// [`SESSION_STATS_BUDGET`]: a sample of zeros could overwrite the live
/// totals of a session the server has not ended yet.
pub(crate) async fn final_session_stats(
    session_id: meshharbor_id::ObjectId,
    peer: &AgentPeer,
) -> Option<ClientMsg> {
    let transfers = crate::session_telemetry::counters(session_id).take_transfers();
    if transfers.is_empty() {
        return None;
    }
    match tokio::time::timeout(SESSION_STATS_BUDGET, peer.telemetry()).await {
        Ok(t) => Some(session_stats_msg(session_id, &t, transfers)),
        Err(_elapsed) => {
            warn!(
                %session_id,
                files = transfers.files.len(),
                "final session stats: telemetry timed out — this session's last transfers go unreported"
            );
            None
        }
    }
}

async fn reply_for_session(
    ws: &mut Ws,
    delegated: Option<&mpsc::Sender<ClientMsg>>,
    msg: &ClientMsg,
) -> Result<()> {
    match delegated {
        Some(tx) => tx
            .send(msg.clone())
            .await
            .map_err(|_| anyhow::anyhow!("delegation queue closed")),
        None => send_msg(ws, msg).await,
    }
}

async fn send_msg(ws: &mut Ws, msg: &ClientMsg) -> Result<()> {
    let json = serde_json::to_string(msg).context("serialising ClientMsg")?;
    send_frame(ws, Message::text(json)).await
}

/// P1-R5-10: Serialize an outbound `rc:consent` (or `rc:ready`-feeding) message with additive
/// `quic_endpoint`, `quic_cert_sha256`, and `quic_auth_token` fields from the live
/// [`crate::rc_quic_host::RcQuicHostListener`] so viewers receive real QUIC direct coordinates
/// while remaining 100% backward-compatible with older hubs that ignore additive fields.
pub(crate) fn encode_msg_with_rc_quic_grant(
    msg: &ClientMsg,
    grant: &crate::rc_quic_host::RcQuicSessionGrant,
) -> Result<String> {
    let mut val = serde_json::to_value(msg).context("serialising ClientMsg for QUIC grant")?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "quic_endpoint".to_string(),
            serde_json::json!(grant.quic_endpoint),
        );
        obj.insert(
            "quic_cert_sha256".to_string(),
            serde_json::json!(grant.quic_cert_sha256),
        );
        obj.insert(
            "quic_auth_token".to_string(),
            serde_json::json!(grant.quic_auth_token),
        );
    }
    serde_json::to_string(&val).context("encoding ClientMsg with QUIC grant")
}

async fn send_msg_with_rc_quic_grant(
    ws: &mut Ws,
    msg: &ClientMsg,
    grant: &crate::rc_quic_host::RcQuicSessionGrant,
) -> Result<()> {
    let json = encode_msg_with_rc_quic_grant(msg, grant)?;
    send_frame(ws, Message::text(json)).await
}

/// Request queued onto the live primary signaling WebSocket to cancel an
/// in-flight remote `mh exec` job (`rc:rpc.cancel`) using its exact `request_id`.
pub struct RpcCancelDispatch {
    pub request_id: String,
    pub target: String,
    pub force: bool,
    pub ack_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
}

static RPC_CANCEL_SINK: std::sync::OnceLock<
    std::sync::Mutex<Option<(u64, mpsc::Sender<RpcCancelDispatch>)>>,
> = std::sync::OnceLock::new();
static RPC_CANCEL_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct RpcCancelSinkGuard {
    sink_gen: u64,
}

impl Drop for RpcCancelSinkGuard {
    fn drop(&mut self) {
        if let Some(lock) = RPC_CANCEL_SINK.get() {
            let mut slot = lock.lock().unwrap_or_else(|e| e.into_inner());
            if slot.as_ref().is_some_and(|(g, _)| *g == self.sink_gen) {
                *slot = None;
            }
        }
    }
}

fn register_rpc_cancel_sink(tx: mpsc::Sender<RpcCancelDispatch>) -> RpcCancelSinkGuard {
    let sink_gen = RPC_CANCEL_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let lock = RPC_CANCEL_SINK.get_or_init(|| std::sync::Mutex::new(None));
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = Some((sink_gen, tx));
    RpcCancelSinkGuard { sink_gen }
}

/// Encode an explicit `rc:rpc.cancel` control frame carrying the exact remote
/// `request_id` (`job_id`), `target`, and `force` flag.
pub fn encode_rpc_cancel_frame(request_id: &str, target: &str, force: bool) -> String {
    serde_json::json!({
        "t": "rc:rpc.cancel",
        "request_id": request_id,
        "target": target,
        "force": force,
    })
    .to_string()
}

/// Dispatch an explicit `rc:rpc.cancel` control frame over the live primary
/// signaling WebSocket for `request_id` (`job_id`).
///
/// Returns `Ok(())` ONLY after the control frame is actually written onto the
/// live WebSocket; returns `Err(...)` immediately if signaling is offline or
/// the socket fails before write completes.
pub async fn send_rpc_cancel(
    request_id: String,
    target: String,
    force: bool,
) -> Result<(), String> {
    let tx = RPC_CANCEL_SINK
        .get()
        .and_then(|lock| lock.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(_, s)| s.clone()))
        .ok_or_else(|| {
            "signaling control connection is offline; cannot send rc:rpc.cancel".to_string()
        })?;
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    tx.send(RpcCancelDispatch {
        request_id,
        target,
        force,
        ack_tx,
    })
    .await
    .map_err(|_| "signaling control connection closed before dispatching rc:rpc.cancel".to_string())?;
    match tokio::time::timeout(Duration::from_secs(5), ack_rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(
            "signaling websocket closed before confirming rc:rpc.cancel dispatch".to_string(),
        ),
        Err(_) => Err("timed out dispatching rc:rpc.cancel over signaling".to_string()),
    }
}

/// Keepalive ping payload: `ws_epoch`-relative send time in millis, 8 bytes
/// BE. RFC 6455 §5.5.3 makes the peer echo it verbatim in the pong, turning
/// every keepalive into an application-level RTT probe for free.
fn ping_payload(epoch: std::time::Instant) -> Vec<u8> {
    (epoch.elapsed().as_millis() as u64).to_be_bytes().to_vec()
}

/// Decode a pong payload stamped by [`ping_payload`] into the measured
/// round trip. `None` for foreign shapes (an unsolicited server pong, or a
/// pre-upgrade peer that strips payloads) — those simply don't vote.
fn pong_rtt(payload: &[u8], epoch: std::time::Instant) -> Option<Duration> {
    let ms = u64::from_be_bytes(payload.try_into().ok()?);
    let now = epoch.elapsed().as_millis() as u64;
    Some(Duration::from_millis(now.saturating_sub(ms)))
}

/// The device's SSH host public key for the hello, or empty.
///
/// Two cfg'd items rather than one function with an inner `#[cfg]` expression:
/// the `ssh` module is gated on the OVERLAY features (no overlay ⇒ no address
/// to serve SSH on ⇒ the module does not exist), so the call itself has to
/// disappear, not just its result. `ssh.rs` then applies the SECOND gate —
/// `ssh-server` — on top.
#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
fn ssh_host_pubkey_for(cfg: &crate::config::AgentConfig) -> String {
    crate::ssh::host_public_key(cfg)
}

#[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
fn ssh_host_pubkey_for(_cfg: &crate::config::AgentConfig) -> String {
    String::new()
}

fn detect_os() -> OsKind {
    match std::env::consts::OS {
        "linux" => OsKind::Linux,
        "macos" => OsKind::Macos,
        "windows" => OsKind::Windows,
        "android" => OsKind::Android,
        "ios" => OsKind::Ios,
        _ => OsKind::Linux,
    }
}

fn stub_displays() -> Vec<DisplayInfo> {
    // Real enumeration via `crate::displays::enumerate` (scrap-backed on
    // Windows / Linux / macOS). Falls back to a single 1920×1080 entry
    // on builds without `scrap-capture` or hosts where enumeration
    // fails. Kept named `stub_displays` for continuity with the
    // pre-0.1.31 call site; can be renamed once the rest of the
    // hello-preamble stubs are audited.
    crate::displays::enumerate()
}

const UNKEPT_BACKOFF_MAX: Duration = Duration::from_secs(120);

/// Apply ±35% jitter to unkept WS reconnect waits (clamped to `[500 ms, 120 s]`)
/// so fleet outages do not create thundering-herd reconnect spikes, while
/// keeping continuity-critical `kept` redials strictly flat at [`KEPT_REDIAL`].
fn jittered_reconnect_wait(backoff: Duration, kept: bool) -> Duration {
    let base = kept_redial_wait(backoff, kept);
    if kept {
        return base;
    }
    use rand::Rng;
    let cap_ms = UNKEPT_BACKOFF_MAX.as_millis() as u64;
    let base_ms = (base.as_millis().min(u128::from(u64::MAX)) as u64).min(cap_ms);
    let min_ms = (base_ms * 65 / 100).max(500).min(cap_ms);
    let max_ms = (base_ms * 135 / 100).min(cap_ms).max(min_ms);
    Duration::from_millis(rand::rng().random_range(min_ms..=max_ms))
}

fn notify_rc_session_lifecycle_changed() {
    crate::power::notify_change();
    #[cfg(unix)]
    crate::delegate_worker::notify_sessions_changed();
}

fn stub_caps(
    multi_org_tun: bool,
    is_primary: bool,
    entry_eligible: bool,
    default_route_vpn: bool,
    cleanup_retry: bool,
) -> AgentCaps {
    // Real probe via encode::caps; replaces the empty-vec stub. The
    // resulting AgentCaps populates the rc:agent.hello payload, which
    // the server persists into the agents collection and surfaces in
    // the admin UI (2A.2).
    let mut caps = crate::encode::caps::detect();
    if cleanup_retry {
        caps.rpc.push(
            meshharbor_remote_control::models::RpcCap::InviteCleanupRetry.wire().to_owned(),
        );
    }
    caps.rpc.push(
        if is_primary {
            meshharbor_remote_control::models::RpcCap::DeviceNameSync.wire()
        } else {
            meshharbor_remote_control::models::RpcCap::OrganizationNameAlias.wire()
        }
        .to_owned(),
    );
    // FR-67 P7 — whether this enrollment acts on a pushed `rc:agent.update`
    // (`self`), ignores it (`primary_org`, a secondary enrollment) or drops it
    // (`off`, auto-update off), so the server refuses the push, and says why,
    // rather than counting a frame the `UpdateNow` arm will not act on as an
    // update delivered. Stamped HERE, at every announcement: a heartbeat's
    // re-announce REPLACES the stored caps, so a hello-only word would be gone
    // at the first login.
    caps.update_mode = Some(crate::updater::update_mode(is_primary).to_string());
    // FR-128 — this daemon follows `rc:agent.management_path` (the primary org's centre only),
    // unless the kill switch keeps it on the direct path; and, once its listener bound, it is a
    // management entry. Both stamped at every announcement, like `update_mode`.
    if is_primary {
        if !meshharbor_node_core::management_path::disabled() {
            caps.rpc.push(
                meshharbor_remote_control::models::RpcCap::ManagementPath
                    .wire()
                    .to_owned(),
            );
            if entry_eligible {
                caps.rpc.push(
                    meshharbor_remote_control::models::RpcCap::ManagementEntry
                        .wire()
                        .to_owned(),
                );
            }
        }
        caps.management_entry_port = crate::mgmt_entry::listening_port();
    }
    // FR-129 — this daemon checks two-factor codes on the sessions it admits and takes
    // `rc:agent.two_factor` (from its primary org; a secondary is refused). Whether two-factor
    // is on is stamped at every announcement, so the admin page follows a local reset too.
    caps.rpc.push(
        meshharbor_remote_control::models::RpcCap::TwoFactor
            .wire()
            .to_owned(),
    );
    // FR-139 — GPU telemetry & desktop-companion alert verbs (primary org only).
    if is_primary {
        caps.rpc.push(
            meshharbor_remote_control::models::RpcCap::Gpu
                .wire()
                .to_owned(),
        );
        caps.rpc.push(
            meshharbor_remote_control::models::RpcCap::GpuAlerts
                .wire()
                .to_owned(),
        );
    }
    // FR-141 — persistent resumable SSH PTY host & remote-desktop restart continuity.
    #[cfg(feature = "ssh-server")]
    if crate::ssh_persist::resume_enabled_globally() {
        caps.rpc.push(
            meshharbor_remote_control::models::RpcCap::SshResume
                .wire()
                .to_owned(),
        );
    }
    caps.rpc.push(
        meshharbor_remote_control::models::RpcCap::RcContinue
            .wire()
            .to_owned(),
    );
    caps.two_factor = meshharbor_node_core::two_factor::active();
    // FR-138 — report whether the OS IPv4/IPv6 default route currently sits on a VPN/virtual
    // interface so the server holds last_clean_zone_id instead of following the VPN exit.
    // Sampled once by the caller and passed in so hello/heartbeat do not probe the routing table twice.
    caps.default_route_vpn = default_route_vpn;
    // `detect()` is memoized and config-blind, so the one capability that
    // depends on the host's config gets appended here: `tun` says "this
    // daemon's TUN is already muxed — a second org can join the mesh
    // live". The flag is read from the config the PROCESS started with
    // (the reconnect loop lives inside `run`, which owns `cfg`), which is
    // precisely the honest answer: flipping `overlay_multi_org` at runtime
    // does not mux a TUN the primary loop already opened un-muxed, so the
    // server keeps being told "no" until a real daemon restart. That's
    // what lets `join-org` answer `restart_required` instead of promising
    // a mesh that would fail its bring-up (field 2026-08-07, WINHOST-A).
    if multi_org_tun {
        caps.multi_org.push("tun".into());
    }
    caps.record = record_caps();
    // FR-92 — `keep-busy` follows the owner's LIVE `keep_busy_enabled`, so,
    // like the record words, it is appended at every announcement and never
    // inside the memoized, config-blind `detect()`.
    if crate::keep_busy::advertised() {
        caps.input.push("keep-busy".into());
    }
    // FR-109 — `mouse-rel` where this build's injector carries relative
    // motion and `MESHHARBORD_INPUT_MOUSE_REL` has not switched it off. A viewer
    // sends `mouse_rel` only to an agent that says so: an older one cannot
    // parse it.
    if crate::input::advertises_mouse_rel() {
        caps.input.push("mouse-rel".into());
    }
    // FR-97 P4a — the real Ctrl+Alt+Del where this process may send it: it
    // runs as SYSTEM (the SystemContext worker) and the policy lets services.
    // Live like the words above, and the heartbeat compares it
    // (`sas_advertised`), so a GPO refresh that changes the policy is news
    // within a beat. Elsewhere the button keeps typing keys, and the reason
    // says which half is missing.
    #[cfg(target_os = "windows")]
    match crate::input::sas::availability() {
        Ok(()) => {
            caps.input.push("sas".into());
            caps.unavailable.remove("sas");
        }
        Err(refusal) => {
            if let Some(entry) = caps.unavailable.get_mut("sas") {
                entry.reason = refusal.reason().into();
            }
        }
    }
    // FR-93 P2b — the desktop a controller would see now, read from the
    // refresher's cache (never logind on this path). Live, like the words
    // above: the heartbeat re-announces when it changes.
    caps.desktop = crate::desktop_brief::current();
    // FR-99 P1b — `privacy-available` where a curtain is possible here, and
    // `privacy-mode` only while the owner allows it too. Live like the record
    // words: the owner's switch moves the second, and the overlay coming up
    // after `detect()` ran moves both. The heartbeat re-announces a change.
    caps.rpc.extend(
        crate::privacy::current_words()
            .into_iter()
            .map(|w| w.wire().to_string()),
    );
    // FR-101 P2b — this build enforces the session policy (it masks every
    // grant by the org's policy and its owner's floor, and its prompt names
    // what it asks about), so the hub may keep an `ask` feature for it. And
    // the floor itself, when it restricts anything, so the hub can say why it
    // strips what this device will refuse. Live: the heartbeat re-announces it.
    caps.rpc.push(RpcCap::SessionPolicy.wire().to_string());
    caps.session_policy = crate::session_policy::caps_policy();
    // FR-101 P4b-2 — and it keeps an idle limit (`session_idle`), so the hub
    // may tell the viewer the limit this session runs under.
    caps.rpc.push(RpcCap::IdleTimeout.wire().to_string());
    // FR-99 P3b — and it takes the device policy's lock ask into the lock at
    // a session's end, where the lock can also be lifted remotely afterwards
    // (the Windows service, the Linux root daemon; never a per-user install).
    if crate::lock_on_end::can_honour_ask() {
        caps.rpc.push(RpcCap::LockOnEnd.wire().to_string());
    }
    for cap in ["lossless-tiles", "dc-fec", "frame-telemetry"] {
        if !caps.video.iter().any(|c| c == cap) {
            caps.video.push(cap.to_owned());
        }
    }
    if !caps.input.iter().any(|c| c == "cursor-clip") {
        caps.input.push("cursor-clip".to_owned());
    }
    caps.supports_service_gateway = cfg!(feature = "overlay-netstack");
    // A session's verdict on the software VP9 4:4:4 cell (a host whose CPU
    // cannot encode its screen): the viewer's automatic pick then leaves the
    // cell. Live: the heartbeat re-announces when a session records one.
    stamp_sw_capacity(
        &mut caps.video_cells,
        crate::encode::sw_capacity::libvpx_444_sustain_fps(),
    );
    caps
}

/// Stamp `sustain_fps` on the libvpx VP9 cell (and only there).
fn stamp_sw_capacity(cells: &mut [meshharbor_remote_control::models::VideoCell], fps: Option<u32>) {
    for c in cells.iter_mut() {
        if c.codec == "vp9" && c.backend == "libvpx" {
            c.sustain_fps = fps;
        }
    }
}

/// Remove any stashed pre-SDP session negotiation entries so aborted, denied,
/// timed-out, or terminated sessions never leak `pending_wire_caps` or siblings.
#[allow(clippy::too_many_arguments)]
fn clear_pending_session(
    session_id: &meshharbor_id::ObjectId,
    pending_codecs: &mut HashMap<meshharbor_id::ObjectId, String>,
    pending_transports: &mut HashMap<meshharbor_id::ObjectId, Option<String>>,
    pending_chroma: &mut HashMap<meshharbor_id::ObjectId, Option<String>>,
    pending_chunk_framing: &mut HashMap<meshharbor_id::ObjectId, bool>,
    pending_wire_caps: &mut HashMap<meshharbor_id::ObjectId, crate::peer::SessionWireCaps>,
    pending_audio: &mut HashMap<meshharbor_id::ObjectId, bool>,
    pending_permissions: &mut HashMap<
        meshharbor_id::ObjectId,
        meshharbor_remote_control::permissions::Permissions,
    >,
    pending_session_meta: &mut HashMap<meshharbor_id::ObjectId, SessionMeta>,
) {
    pending_codecs.remove(session_id);
    pending_transports.remove(session_id);
    pending_chroma.remove(session_id);
    pending_chunk_framing.remove(session_id);
    pending_wire_caps.remove(session_id);
    pending_audio.remove(session_id);
    pending_permissions.remove(session_id);
    pending_session_meta.remove(session_id);
}

/// Resolve which frontier wire capabilities apply for a session by intersecting
/// `our_caps` WITH explicit `ext:*` extension tokens in `browser_caps`.
///
/// Legacy viewers send `chunk_framing=true` without `ext:*` tokens — defaulting
/// all 4 flags to `false` prevents breaking legacy viewers (e.g. `0x8000` FEC bit).
fn negotiate_wire_caps(
    has_dc_transport: bool,
    chunk_framing: bool,
    browser_caps: &[String],
    our_caps: &AgentCaps,
) -> crate::peer::SessionWireCaps {
    let has_video = |cap: &str| our_caps.video.iter().any(|c| c == cap);
    let has_input = |cap: &str| our_caps.input.iter().any(|c| c == cap);
    let browser_has = |ext: &str| browser_caps.iter().any(|c| c == ext);
    crate::peer::SessionWireCaps {
        lossless_tiles: has_dc_transport
            && chunk_framing
            && has_video("lossless-tiles")
            && browser_has("ext:lossless-tiles"),
        dc_fec: has_dc_transport
            && chunk_framing
            && has_video("dc-fec")
            && browser_has("ext:dc-fec"),
        frame_telemetry: has_dc_transport
            && chunk_framing
            && has_video("frame-telemetry")
            && browser_has("ext:frame-telemetry"),
        cursor_clip: has_input("cursor-clip") && browser_has("ext:cursor-clip"),
    }
}

/// FR-97 P4a — whether this process may send the real Ctrl+Alt+Del now, the
/// `sas` word `stub_caps` puts in the hello. The heartbeat compares it, so a
/// changed policy is news within a beat.
fn relay_server_ready() -> bool {
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        crate::relay_server::listening_port().is_some()
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    {
        false
    }
}

/// FR-142 — whether the caps carry `org-relay-derp` now (the relay serves
/// and its `/derp` bridge is armed). Compared by the heartbeat like
/// [`relay_server_ready`].
fn relay_derp_bridge_ready() -> bool {
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        crate::relay_server::derp_bridge_ready()
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    {
        false
    }
}

/// A bounded watch subscription, disabled permanently if its publisher exits.
async fn relay_listener_changed(rx: &mut Option<watch::Receiver<Option<u16>>>) -> bool {
    match rx.as_mut() {
        Some(receiver) => match receiver.changed().await {
            Ok(()) => true,
            Err(_) => {
                *rx = None;
                false
            }
        },
        None => std::future::pending().await,
    }
}

/// F1 — resolves immediately when the overlay runtime exits after latching
/// reactive Windows `netstack` fallback (`pending_immediate_respawn == true`);
/// otherwise stays pending so normal backoff-gated respawns happen on keepalive.
#[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
async fn wait_overlay_immediate_respawn(
    tenant_id: &str,
    evt_tx: &Option<crate::overlay::OverlayEventTx>,
) {
    match evt_tx.as_ref() {
        Some(tx) => {
            tx.closed().await;
            if !crate::overlay_supervision::has_pending_immediate_respawn(tenant_id) {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
async fn wait_overlay_immediate_respawn(_tenant_id: &str, _evt_tx: &Option<()>) {
    std::future::pending::<()>().await;
}

/// Resolves as soon as the shutdown/retirement watch becomes `true` (or its
/// sender drops), allowing mid-setup dials and overlay bring-up to abort
/// immediately without waiting for timeouts.
async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// P1.8 — resolves `true` once `OverlayRuntime` publishes a fresh `OverlayView`
/// carrying `self_ip: Some(...)` after receiving a live `ServerMsg::OverlayNetmap`.
async fn wait_live_netmap_applied(rx: &mut Option<watch::Receiver<OverlayView>>) -> bool {
    match rx.as_mut() {
        Some(r) => match r.changed().await {
            Ok(()) => r.borrow().self_ip.is_some(),
            Err(_) => {
                *rx = None;
                false
            }
        },
        None => std::future::pending().await,
    }
}

fn sas_advertised() -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::input::sas::availability().is_ok()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// FR-99 P1b — the `privacy-*` words in an `rpc` list, in order: what the
/// heartbeat compares to decide whether the owner's switch is news.
fn privacy_words_in(rpc: &[String]) -> Vec<String> {
    rpc.iter()
        .filter(|w| *w == RpcCap::PrivacyMode.wire() || *w == RpcCap::PrivacyAvailable.wire())
        .cloned()
        .collect()
}

/// FR-85 P3b — `AgentCaps.record` as it stands NOW: the owner's live gate
/// and whether a recorder can run here. Config-dependent and live, so it is
/// filled at every announcement (the hello, a heartbeat that re-announces),
/// never inside the memoized `detect()`.
fn record_caps() -> Vec<String> {
    #[cfg(feature = "recording")]
    {
        crate::recording::remote::advertised()
    }
    #[cfg(not(feature = "recording"))]
    {
        Vec::new()
    }
}

pub(crate) fn urlencode(s: &str) -> String {
    s.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

/// Temporary devices — ask the server, shortly after start and every 10
/// minutes, whether this enrollment is temporary and on whose invitations;
/// record it in `temporary.json` (removed again for an ordinary one).
/// An ORDINARY enrollment presents the machine's invitation proofs instead
/// (`self/link`), so its own organization sees what the machine accepted.
/// Best-effort: a failed look keeps the last answer.
async fn temporary_watch(
    server_url: String,
    token: crate::token_slot::TokenSlot,
    config_path: std::path::PathBuf,
    agent_id: String,
    tenant_id: String,
    is_primary: bool,
    cleanup: Option<crate::localapi_state::invite_cleanup::Wake>,
) {
    use meshharbor_node_core::device_invite;
    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    let mut rechecked_links = false;
    loop {
        let current = token.get();
        match device_invite::self_status_with_cleanup(&server_url, &current).await {
            Ok((info, pending)) if current == token.get() => {
                if let Err(e) = device_invite::write_marker_for(
                    &config_path,
                    &agent_id,
                    is_primary,
                    info.as_ref(),
                ) {
                    debug!(error = %e, "temporary watch: could not record the answer");
                }
                if let Some(wake) = &cleanup {
                    let enqueue = |id: &str, revision| {
                        wake.request(&token, &server_url, &tenant_id, &agent_id, id, revision);
                    };
                    for grant in info
                        .iter()
                        .flat_map(|i| &i.grants)
                        .filter(|g| g.revocation_pending)
                    {
                        enqueue(&grant.invite_id, grant.features_revision);
                    }
                    for item in pending {
                        enqueue(&item.invite_id, item.features_revision);
                    }
                }
                if info.is_none() {
                    device_invite::mark_history_promoted(&config_path, &agent_id);
                    let history = device_invite::read_history(&config_path);
                    match device_invite::link(&server_url, &current, &history).await {
                        Ok(n) if n > 0 => {
                            info!(
                                linked = n,
                                "temporary watch: this machine's invitations linked to its own organization"
                            );
                            // The new personal identity can discover an ended
                            // invitation only after its host proof was linked.
                            if !rechecked_links && cleanup.is_some() {
                                rechecked_links = true;
                                continue;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => debug!(error = %e, "temporary watch: link not answered"),
                    }
                }
            }
            Ok(_) => continue, // The enrollment renewed while the lookup was in flight.
            Err(e) => debug!(error = %e, "temporary watch: no answer this round"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
    }
}

/// FR-130 — run `fut` while serving the sessions the last connection kept:
/// their deadlines, a kept peer's own end, and an end at the device. What the
/// org loop does wherever it waits with no connection up (the dial, the
/// backoff). With nothing kept it is `fut` alone, as before.
/// FR-130 P2b (B4) — and a GUI worker's delegated side: on a two-row Mac a
/// worker's own connection may dial while it holds delegated sessions.
async fn serving_kept<F: std::future::Future>(
    fut: F,
    table: &mut SessionTable,
    side: &mut Option<DelegatedSide>,
    kill_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
    idle_rx: &mut mpsc::Receiver<meshharbor_id::ObjectId>,
    indicator: &ViewerIndicator,
) -> F::Output {
    tokio::pin!(fut);
    loop {
        let kept = table.has_kept() || side_holds_any(side);
        tokio::select! {
            out = &mut fut => return out,
            event = table.next_event() => table.serve(event).await,
            event = next_side(side) => serve_side(side, event).await,
            Some((sid, end)) = device_end(kill_rx, idle_rx), if kept => {
                end_in_gap(table, side, sid, end, indicator).await;
            }
        }
    }
}

/// FR-130 P2b (B1) — a GUI worker's delegated sessions that the daemon said it
/// will claim through the loss of its control socket (`SessionParams.keepable`):
/// a second table beside the worker's own, driven by the daemon's orders
/// ([`crate::delegate::WorkerOrder`]) instead of by the worker's own
/// connection, and living across that connection's reconnects. What its
/// sessions say goes up the delegation channel. Every return of [`run`]
/// closes it.
pub(crate) struct DelegatedSide {
    table: SessionTable,
    /// `None` where no attach loop feeds the lane, or once it closed.
    orders: Option<mpsc::Receiver<crate::delegate::WorkerOrder>>,
    /// The delegation channel's sender.
    channel: mpsc::Sender<ClientMsg>,
    /// B2 — sessions whose params said `keepable`, until their offer puts them
    /// on the table or their end comes. Bounded, oldest out.
    keepable: std::collections::VecDeque<meshharbor_id::ObjectId>,
}

/// More than the device's capacity can ever ask for at once.
const SIDE_KEEPABLE_CAP: usize = 64;

impl DelegatedSide {
    fn new(
        table: SessionTable,
        orders: Option<mpsc::Receiver<crate::delegate::WorkerOrder>>,
        channel: mpsc::Sender<ClientMsg>,
    ) -> Self {
        Self {
            table,
            orders,
            channel,
            keepable: std::collections::VecDeque::new(),
        }
    }

    /// B2 — a session's params arrived: one the daemon will claim is noted,
    /// and its messages go to this table.
    fn note_params(&mut self, session_id: meshharbor_id::ObjectId, keepable: bool) {
        self.keepable.retain(|s| *s != session_id);
        if keepable {
            self.keepable.push_back(session_id);
            while self.keepable.len() > SIDE_KEEPABLE_CAP {
                self.keepable.pop_front();
            }
        }
    }

    /// B2 — whether `msg` is about a session this side serves: noted from its
    /// params, or held.
    fn serves(&self, msg: &ServerMsg) -> bool {
        crate::delegate::server_session_id(msg)
            .is_some_and(|s| self.keepable.contains(&s) || self.table.holds(&s))
    }

    /// B2 — a message about `session_id` was served here: once the table holds
    /// it, or it ended, it needs no note.
    fn served(&mut self, session_id: meshharbor_id::ObjectId, ended: bool) {
        if ended || self.table.holds(&session_id) {
            self.keepable.retain(|s| *s != session_id);
        }
    }

    /// One of the daemon's orders, served by the delegated table.
    async fn obey(&mut self, order: crate::delegate::WorkerOrder) {
        self.table
            .obey(order, &self.channel, host_disconnect_grace())
            .await;
    }
}

/// FR-130 P2b — what the delegated side must act on next.
enum SideEvent {
    /// An order; `None` once the lane closed.
    Order(Option<crate::delegate::WorkerOrder>),
    Table(crate::session_table::TableEvent),
}

/// FR-130 P2b (B4) — the delegated side's next order or table event. Never,
/// for every process that is not a GUI worker. Cancel-safe.
async fn next_side(side: &mut Option<DelegatedSide>) -> SideEvent {
    let Some(side) = side.as_mut() else {
        return std::future::pending().await;
    };
    let orders = side.orders.as_mut();
    tokio::select! {
        order = next_order(orders) => SideEvent::Order(order),
        event = side.table.next_event() => SideEvent::Table(event),
    }
}

async fn next_order(
    rx: Option<&mut mpsc::Receiver<crate::delegate::WorkerOrder>>,
) -> Option<crate::delegate::WorkerOrder> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// FR-130 P2b — act on what [`next_side`] returned.
async fn serve_side(side: &mut Option<DelegatedSide>, event: SideEvent) {
    let Some(s) = side.as_mut() else {
        return;
    };
    match event {
        SideEvent::Table(event) => s.table.serve(event).await,
        // A closed lane is never polled again: it would ready at once.
        SideEvent::Order(None) => s.orders = None,
        SideEvent::Order(Some(order)) => s.obey(order).await,
    }
}

/// FR-130 P2b (B4) — `fut`, while the delegated side is served: what `run`
/// does wherever it waits.
async fn serving_delegated<F: std::future::Future>(
    fut: F,
    side: &mut Option<DelegatedSide>,
) -> F::Output {
    tokio::pin!(fut);
    loop {
        tokio::select! {
            out = &mut fut => return out,
            event = next_side(side) => serve_side(side, event).await,
        }
    }
}

/// FR-130 P2b (B8) — the delegated sessions close: an exit about the machine
/// itself (a stop, a resume from suspend), or the loop's end. The worker's own
/// row's goodbye, key rotation or refused token are about its own enrollment,
/// and leave them to the daemon.
async fn close_side(side: &mut Option<DelegatedSide>, why: &'static str) {
    if let Some(s) = side.as_mut() {
        s.table.close_all(why).await;
    }
}

/// FR-130 P2b — the delegated side holds a session, attached or kept: an end
/// at the device is served for it while this loop has no connection.
fn side_holds_any(side: &Option<DelegatedSide>) -> bool {
    side.as_ref().is_some_and(|s| s.table.len() > 0)
}

/// FR-130 P2b (B7) — the device ends a session of a GUI worker's delegated
/// table: ended through that table, up the channel, which never waits (F3).
/// With `last_sample` the audit's last sample goes up first, as the WS loop's
/// device-end arm sends it; [`end_in_gap`] sends none.
async fn end_delegated_by_device<P: crate::session_table::TablePeer>(
    table: &mut SessionTable<P>,
    sid: meshharbor_id::ObjectId,
    end: DeviceEnd,
    last_sample: bool,
) {
    match end {
        DeviceEnd::HostDisconnect => {
            info!(session_id = %sid, "viewee requested disconnect via overlay badge")
        }
        DeviceEnd::Idle => {
            info!(session_id = %sid, "idle limit reached — ending the session")
        }
    }
    if last_sample
        && let Some(peer) = table.get(&sid)
        && let Some(stats) = peer.final_stats(sid).await
    {
        table.queue_end(stats);
    }
    table.end_by_device(
        sid,
        end.terminate(sid),
        end.label(),
        host_disconnect_grace(),
    );
}

/// FR-130 — the person at the device ended a session while no connection is
/// up. A kept one stops serving at once, says `rc:ended` on its control
/// channel, closes after the grace, and its `rc:terminate` waits for the next
/// connection. One the table does not hold is said on the next connection, as
/// it would have been read off this channel there. FR-130 P2b (B7) — one of a
/// GUI worker's delegated table ends through that table, up the channel.
async fn end_in_gap(
    table: &mut SessionTable,
    side: &mut Option<DelegatedSide>,
    sid: meshharbor_id::ObjectId,
    end: DeviceEnd,
    indicator: &ViewerIndicator,
) {
    if let Some(s) = side.as_mut()
        && s.table.holds(&sid)
    {
        end_delegated_by_device(&mut s.table, sid, end, false).await;
        return;
    }
    if table.end_kept_by_device(
        sid,
        end.terminate(sid),
        end.label(),
        host_disconnect_grace(),
    ) {
        return;
    }
    match end {
        DeviceEnd::Idle => {
            debug!(session_id = %sid, "idle limit reached for a session no longer held — nothing to end");
        }
        DeviceEnd::HostDisconnect => {
            info!(
                session_id = %sid,
                reason = end.label(),
                "device end for a session this loop does not hold; the next connection says it"
            );
            #[cfg(feature = "recording")]
            crate::recording::remote::host_ended(sid);
            table.queue_end(end.terminate(sid));
            indicator.hide_session(sid.to_hex());
            notify_rc_session_lifecycle_changed();
        }
    }
}

/// Apply a server-initiated `rc:ssh.revoke` for an enrollment's `org_runtime_key` and
/// `tenant_id`: revokes stored remote session grants, broadcasts real-time
/// [`GrantRevocationNotice`] teardown to every active remote QUIC stream, and terminates
/// matching persistent PTY hosts and classic SSH sessions (`Board A R6-A2`).
pub(crate) async fn apply_ssh_revoke_for_org(
    org_runtime_key: &str,
    tenant_id: &str,
    scope: &str,
    principal: Option<&str>,
    sid: Option<&str>,
    reason: Option<&str>,
) -> (usize, usize) {
    let tid_str = tenant_id.trim();
    if let Ok(tenant_oid) = meshharbor_id::ObjectId::parse_str(tid_str)
        .or_else(|_| meshharbor_id::ObjectId::parse_str(org_runtime_key.trim()))
        && let Some(hub) = crate::local_http_api::primary_hub()
    {
        match scope {
            "principal" => {
                if let Some(p) = principal {
                    hub.session_stream
                        .revoke_remote_session_grants_for_principal(tenant_oid, p);
                }
            }
            "grant" | "session" => {
                if let Some(gid) = sid {
                    hub.session_stream.revoke_remote_session_grant(gid);
                }
            }
            _ => {
                hub.session_stream
                    .clear_remote_session_grants_for_tenant(tenant_oid);
            }
        }
    }

    let mut org_keys: Vec<&str> = Vec::with_capacity(2);
    if !org_runtime_key.trim().is_empty() {
        org_keys.push(org_runtime_key.trim());
    }
    if !tid_str.is_empty() && !org_keys.iter().any(|k| k.eq_ignore_ascii_case(tid_str)) {
        org_keys.push(tid_str);
    }

    let mut killed_persist = 0usize;
    for key in org_keys {
        killed_persist += match scope {
            "session" | "grant" => {
                if let Some(sid_hex) = sid {
                    crate::ssh_persist::terminate_session_in_org(
                        key,
                        sid_hex,
                        meshharbor_node_core::pty_resume::TerminateReason::Revoked,
                    )
                    .await
                } else {
                    0
                }
            }
            "principal" => {
                crate::ssh_persist::terminate_by_revoke(key, None, principal, false).await
            }
            _ => {
                crate::ssh_persist::terminate_org(
                    key,
                    meshharbor_node_core::pty_resume::TerminateReason::Revoked,
                )
                .await
            }
        };
    }

    let killed_classic = crate::ssh::revoke_classic_sessions(
        org_runtime_key,
        scope,
        principal,
        sid,
        reason,
    );
    (killed_persist, killed_classic)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-43 P3 — the unenrolled worker's control connection takes everything
    /// the loop writes and answers its keepalive, so the receive-liveness
    /// deadline (`WS_RX_DEADLINE`) never cycles a healthy worker. It sends
    /// nothing else: the loop's `ws.next()` arm sees only the pong.
    #[tokio::test]
    async fn the_loopback_control_sink_swallows_frames_and_answers_pings() {
        let mut ws = local_control_sink().await.expect("sink");
        send_msg(&mut ws, &ClientMsg::Ping { id: 1 })
            .await
            .expect("a frame is accepted");
        send_frame(&mut ws, Message::Ping(b"rtt".to_vec().into()))
            .await
            .expect("ping sent");
        let reply = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("the far end answers within the deadline")
            .expect("stream open")
            .expect("no error");
        assert_eq!(reply, Message::Pong(b"rtt".to_vec().into()));
        // And nothing else ever arrives.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), ws.next())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn auto_grant_consent_completion_records_parent_without_reviving_closed_or_denied() {
        use crate::consent::{ConsentBroker, Decision, Mode};
        use meshharbor_id::ObjectId;
        use meshharbor_remote_control::permissions::Permissions;

        let session_id = ObjectId::parse_str("111111111111111111111111").unwrap();
        let agent_id = "444444444444444444444444";
        let controller_id = ObjectId::parse_str("555555555555555555555555").unwrap();
        let dir = tempfile::tempdir().unwrap();
        // This is the actual auto_grant_session=true configuration mapping.
        let broker = ConsentBroker::new(Mode::from_config(true), dir.path().to_path_buf()).unwrap();
        for directive in [Some(Mode::AutoGrant), None] {
            let request: ServerMsg = serde_json::from_value(serde_json::json!({
                "t": "rc:request", "session_id": session_id.to_hex(),
                "controller_user_id": controller_id.to_hex(), "controller_name": "Synthetic",
                "permissions": "VIEW | FILES", "consent_timeout_secs": 30, "consent_mode": directive.map(|_| "auto"),
            }))
            .unwrap();
            let mode =
                crate::consent::strictest_of(directive, broker.mode(), Duration::from_secs(30));
            let (outbound, _receiver) = mpsc::channel::<ClientMsg>(1);
            let decision = tokio::time::timeout(
                Duration::from_secs(1),
                await_prompt_or_socket_end(
                    broker.request_with_mode(&session_id.to_hex(), mode),
                    &outbound,
                    &session_id.to_hex(),
                ),
            )
            .await
            .expect("real AutoGrant resolves without any GUI or sentinel approval");
            assert_eq!(decision, Decision::Granted);
            let pending =
                PendingFileChildParent::from_server_request(&request, agent_id, false).unwrap();
            assert!(
                pending.approved_scope().is_none(),
                "Request alone is not local consent"
            );
            // The shared PRODUCTION completion function must do the recording;
            // this test never calls note_local_consent itself.
            let reply =
                complete_local_consent(decision, false, None, session_id, Some(&pending)).unwrap();
            assert!(reply.granted);
            assert_eq!(reply.reason, None);
            let scope = pending
                .approved_scope()
                .expect("Auto completion must record its actual local grant");
            assert_eq!(scope.session_id, session_id);
            assert_eq!(scope.agent_id.to_hex(), agent_id);
            assert_eq!(scope.controller_user_id, controller_id);
            assert!(scope.permissions.contains(Permissions::FILES));

            for previous in ["closed", "denied", "cancelled"] {
                let pending =
                    PendingFileChildParent::from_server_request(&request, agent_id, false).unwrap();
                match previous {
                    "closed" => pending.close(),
                    "denied" => assert!(
                        !complete_local_consent(
                            Decision::Denied,
                            true,
                            None,
                            session_id,
                            Some(&pending)
                        )
                        .unwrap()
                        .granted
                    ),
                    "cancelled" => assert!(
                        complete_local_consent(
                            Decision::Cancelled,
                            true,
                            None,
                            session_id,
                            Some(&pending)
                        )
                        .is_none()
                    ),
                    _ => unreachable!(),
                }
                // Ordinary reply behavior is preserved; a late Granted cannot
                // resurrect the independent child authorization state.
                assert!(
                    complete_local_consent(decision, false, None, session_id, Some(&pending))
                        .unwrap()
                        .granted
                );
                assert!(
                    pending.approved_scope().is_none(),
                    "late AutoGrant revived {previous} parent"
                );
            }
        }
    }

    #[tokio::test]
    async fn ordinary_parent_request_consent_and_control_ack_bind_the_current_peer() {
        use crate::consent::{ConsentBroker, Mode};
        use crate::peer::{
            FileChildAuthorization, bind_file_child_parent, close_file_child_control,
            parse_control_envelope_with_reply,
        };
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use meshharbor_id::ObjectId;
        use meshharbor_remote_control::permissions::Permissions;
        use meshharbor_remote_control::signaling::{
            FileChildDirection, FileChildOfferProof, file_child_offer_transcript, peer_auth_verify,
        };
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use std::sync::Mutex;
        use tokio_util::sync::CancellationToken;

        const PARENT: &str = "111111111111111111111111";
        const AGENT: &str = "444444444444444444444444";
        const USER: &str = "555555555555555555555555";
        const CHILD: &str = "222222222222222222222222";
        const TRANSFER: &str = "synthetic-request-download";
        const SDP: &str = "v=0\r\na=fingerprint:sha-256 AA:BB:CC\r\n";
        async fn local_consent(
            broker: &ConsentBroker,
            pending: &PendingFileChildParent,
            sid: &str,
        ) {
            let (outbound, _receiver) = mpsc::channel::<ClientMsg>(1);
            let mode = crate::consent::strictest_of(
                Some(Mode::AutoGrant),
                broker.mode(),
                Duration::from_secs(30),
            );
            let decision = tokio::time::timeout(
                Duration::from_secs(1),
                await_prompt_or_socket_end(broker.request_with_mode(sid, mode), &outbound, sid),
            )
            .await
            .expect("the real local AutoGrant broker must resolve without a prompt");
            let reply =
                consent_reply(decision, true).expect("the broker produced a local decision");
            assert!(
                reply.granted,
                "fixture must reach a real local consent grant"
            );
            pending.note_local_consent(reply.granted);
        }
        let dir = tempfile::tempdir().unwrap();
        let broker = ConsentBroker::new(Mode::AutoGrant, dir.path().to_path_buf()).unwrap();
        let request_wire = serde_json::json!({
            "t":"rc:request", "session_id":PARENT, "controller_user_id":USER,
            "controller_name":"Synthetic", "permissions":"VIEW | FILES",
            "consent_timeout_secs":30, "consent_mode":"auto",
        });
        let request: ServerMsg = serde_json::from_value(request_wire.clone())
            .expect("fixture is a real typed Request envelope");
        let new_parent = |permissions, end| {
            Mutex::new(FileChildAuthorization::unavailable(
                ObjectId::parse_str(PARENT).unwrap(),
                permissions,
                end,
            ))
        };
        let pending = PendingFileChildParent::from_server_request(&request, AGENT, false).unwrap();
        let parent = new_parent(
            Permissions::VIEW | Permissions::FILES,
            CancellationToken::new(),
        );
        assert!(
            pending.approved_scope().is_none(),
            "a Request is not local consent"
        );
        assert!(bind_file_child_parent(&parent, Some(&pending)).is_err());
        assert!(
            bind_file_child_parent(&parent, None).is_err(),
            "missing Request metadata must deny"
        );

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let key = STANDARD.encode(pair.public_key().as_ref());
        let register =
            serde_json::to_vec(&serde_json::json!({"t":"rc:file.child.register", "key":key}))
                .unwrap();
        let prepare = serde_json::to_vec(&serde_json::json!({
            "t":"rc:file.child.prepare", "child_id":CHILD, "transfer_id":TRANSFER,
        }))
        .unwrap();
        assert!(
            parse_control_envelope_with_reply(&register, &parent).is_err(),
            "unapproved parent cannot register"
        );
        let mut no_identity = request_wire.clone();
        no_identity
            .as_object_mut()
            .unwrap()
            .remove("controller_user_id");
        assert!(
            serde_json::from_value::<ServerMsg>(no_identity).is_err(),
            "missing controller identity cannot enter the Request seam"
        );

        let mut cases = Vec::new();
        cases.push(("delegated", request_wire.clone(), true, AGENT));
        cases.push(("missing agent identity", request_wire.clone(), false, ""));
        for (label, field, value) in [
            (
                "shared",
                "shared_lease",
                serde_json::json!({"grant_id":"666666666666666666666666", "lease_epoch":"synthetic-epoch"}),
            ),
            (
                "external",
                "external",
                serde_json::json!({"attempt_id":"synthetic-login"}),
            ),
            ("no FILES", "permissions", serde_json::json!("VIEW")),
            ("owner email", "consent_mode", serde_json::json!("email")),
            ("owner push", "consent_mode", serde_json::json!("push")),
        ] {
            let mut changed = request_wire.clone();
            changed[field] = value;
            cases.push((label, changed, false, AGENT));
        }
        for (label, wire, delegated, agent) in cases {
            let request: ServerMsg =
                serde_json::from_value(wire).expect("negative fixture remains a typed Request");
            let candidate =
                PendingFileChildParent::from_server_request(&request, agent, delegated).unwrap();
            local_consent(&broker, &candidate, PARENT).await;
            assert!(
                candidate.approved_scope().is_none(),
                "{label} cannot inherit a child scope"
            );
            let rejected = new_parent(
                Permissions::VIEW | Permissions::FILES,
                CancellationToken::new(),
            );
            assert!(
                bind_file_child_parent(&rejected, Some(&candidate)).is_err(),
                "{label} must not bind"
            );
            assert!(
                parse_control_envelope_with_reply(&register, &rejected).is_err(),
                "{label} cannot get a positive control ACK"
            );
        }
        let mut masked =
            PendingFileChildParent::from_server_request(&request, AGENT, false).unwrap();
        masked.restrict_permissions(Permissions::VIEW);
        local_consent(&broker, &masked, PARENT).await;
        assert!(
            masked.approved_scope().is_none(),
            "the local policy's FILES ceiling is authoritative"
        );
        let closed = PendingFileChildParent::from_server_request(&request, AGENT, false).unwrap();
        closed.close();
        local_consent(&broker, &closed, PARENT).await;
        assert!(
            closed.approved_scope().is_none(),
            "a late consent grant cannot revive a closed Request"
        );
        assert!(bind_file_child_parent(&parent, Some(&closed)).is_err());
        let denied = PendingFileChildParent::from_server_request(&request, AGENT, false).unwrap();
        let denial = consent_reply(crate::consent::Decision::Denied, true).unwrap();
        denied.note_local_consent(denial.granted);
        local_consent(&broker, &denied, PARENT).await;
        assert!(
            denied.approved_scope().is_none(),
            "a denied Request cannot acquire a late grant"
        );
        assert!(bind_file_child_parent(&parent, Some(&denied)).is_err());

        local_consent(&broker, &pending, PARENT).await;
        let scope = pending
            .approved_scope()
            .expect("ordinary Request and actual local grant reached the candidate seam");
        assert_eq!(scope.session_id.to_hex(), PARENT);
        assert_eq!(scope.agent_id.to_hex(), AGENT);
        assert_eq!(scope.controller_user_id.to_hex(), USER);
        let denied_files = new_parent(Permissions::VIEW, CancellationToken::new());
        assert!(
            bind_file_child_parent(&denied_files, Some(&pending)).is_err(),
            "the real peer also needs FILES"
        );
        let wrong_parent = Mutex::new(FileChildAuthorization::unavailable(
            ObjectId::new(),
            Permissions::VIEW | Permissions::FILES,
            CancellationToken::new(),
        ));
        assert!(
            bind_file_child_parent(&wrong_parent, Some(&pending)).is_err(),
            "a Request cannot bind a different parent session"
        );
        let ended = CancellationToken::new();
        ended.cancel();
        let ended_parent = new_parent(Permissions::VIEW | Permissions::FILES, ended);
        assert!(
            bind_file_child_parent(&ended_parent, Some(&pending)).is_err(),
            "ended peer cannot bind"
        );
        let closed_control = new_parent(
            Permissions::VIEW | Permissions::FILES,
            CancellationToken::new(),
        );
        close_file_child_control(&closed_control);
        assert!(
            bind_file_child_parent(&closed_control, Some(&pending)).is_err(),
            "closed control cannot bind"
        );

        let binding = bind_file_child_parent(&parent, Some(&pending));
        let another_owner = new_parent(
            Permissions::VIEW | Permissions::FILES,
            CancellationToken::new(),
        );
        assert!(
            bind_file_child_parent(&another_owner, Some(&pending)).is_err(),
            "an accepted Request cannot be rebound to a second parent owner"
        );
        let registration = parse_control_envelope_with_reply(&register, &parent);
        let preparation = parse_control_envelope_with_reply(&prepare, &parent);
        let register_ack = registration
            .as_ref()
            .ok()
            .and_then(|(_, reply)| reply.as_ref());
        let prepare_ack = preparation
            .as_ref()
            .ok()
            .and_then(|(_, reply)| reply.as_ref());
        let register_matches = register_ack
            == Some(&serde_json::json!({
                "t":"rc:file.child.register.ack", "session_id":PARENT, "ok":true,
            }));
        let prepare_matches = prepare_ack
            == Some(&serde_json::json!({
                "t":"rc:file.child.prepare.ack", "session_id":PARENT, "child_id":CHILD,
                "transfer_id":TRANSFER, "ok":true,
            }));
        let nonce = URL_SAFE_NO_PAD.encode([71u8; 16]);
        let transcript =
            file_child_offer_transcript(PARENT, CHILD, TRANSFER, AGENT, USER, SDP, &nonce).unwrap();
        let signature = URL_SAFE_NO_PAD.encode(pair.sign(&rng, &transcript).unwrap().as_ref());
        assert!(
            peer_auth_verify(&key, &transcript, &signature),
            "the child fixture signature self-verifies"
        );
        let offer = ServerMsg::FileSdpOffer {
            session_id: ObjectId::parse_str(PARENT).unwrap(),
            child_id: ObjectId::parse_str(CHILD).unwrap(),
            transfer_id: TRANSFER.into(),
            direction: FileChildDirection::Download,
            sdp: SDP.into(),
            proof: FileChildOfferProof {
                nonce,
                key,
                sig: signature,
            },
        };
        let admission = check_file_child_offer(Some(&parent), &offer);
        assert!(
            check_file_child_offer(Some(&parent), &offer).is_err(),
            "accepted child is one-shot across policy modes"
        );
        close_file_child_control(&parent);
        assert!(
            parse_control_envelope_with_reply(&register, &parent).is_err(),
            "no registration ACK after actual close helper"
        );
        assert!(
            check_file_child_offer(Some(&parent), &offer).is_err(),
            "closed control rejects child proof"
        );
        assert!(
            binding.is_ok() && register_matches && prepare_matches && admission.is_ok(),
            "X14 Request/local-consent parent must bind and acknowledge before child admission; binding={binding:?}, registration={registration:?}, preparation={preparation:?}, child={admission:?}"
        );
    }

    #[tokio::test]
    async fn control_ack_failure_or_pending_close_cannot_revive_parent_binding() {
        use crate::consent::{ConsentBroker, Mode};
        use crate::peer::{
            FileChildAuthorization, bind_file_child_parent, file_child_control_reply_finished,
            parse_control_envelope_with_reply,
        };
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use meshharbor_id::ObjectId;
        use meshharbor_remote_control::permissions::Permissions;
        use meshharbor_remote_control::signaling::{
            FileChildDirection, FileChildOfferProof, file_child_offer_transcript, peer_auth_verify,
        };
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use std::sync::Mutex;
        use tokio_util::sync::CancellationToken;

        let session = ObjectId::new();
        let agent = ObjectId::new().to_hex();
        let user = ObjectId::new().to_hex();
        let child = ObjectId::new();
        let transfer = "synthetic-ack-completion";
        let sdp = "v=0\r\na=fingerprint:sha-256 AA:BB:CC\r\n";
        let request: ServerMsg = serde_json::from_value(serde_json::json!({
            "t":"rc:request", "session_id":session.to_hex(), "controller_user_id":user,
            "controller_name":"Synthetic", "permissions":"VIEW | FILES",
            "consent_timeout_secs":30, "consent_mode":"auto",
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let broker = ConsentBroker::new(Mode::AutoGrant, dir.path().to_path_buf()).unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let register = serde_json::to_vec(&serde_json::json!({
            "t":"rc:file.child.register", "key":STANDARD.encode(pair.public_key().as_ref()),
        }))
        .unwrap();
        for pending_closes_first in [false, true] {
            let pending =
                PendingFileChildParent::from_server_request(&request, &agent, false).unwrap();
            let (outbound, _receiver) = mpsc::channel::<ClientMsg>(1);
            let decision = await_prompt_or_socket_end(
                broker.request_with_mode(&session.to_hex(), Mode::AutoGrant),
                &outbound,
                &session.to_hex(),
            )
            .await;
            let reply = consent_reply(decision, true).unwrap();
            assert!(reply.granted);
            pending.note_local_consent(reply.granted);
            let parent = Mutex::new(FileChildAuthorization::unavailable(
                session,
                Permissions::VIEW | Permissions::FILES,
                CancellationToken::new(),
            ));
            bind_file_child_parent(&parent, Some(&pending)).unwrap();
            let (_, ack) = parse_control_envelope_with_reply(&register, &parent).unwrap();
            assert!(
                ack.is_some(),
                "the failure applies to a real positive registration ACK"
            );
            assert!(parse_control_envelope_with_reply(b"{", &parent).is_err());
            assert!(
                pending.binding_is_live(),
                "malformed input alone must not close a valid parent"
            );
            let prepare = serde_json::to_vec(&serde_json::json!({
                "t":"rc:file.child.prepare", "child_id":child.to_hex(), "transfer_id":transfer,
            }))
            .unwrap();
            assert!(
                parse_control_envelope_with_reply(&prepare, &parent)
                    .unwrap()
                    .1
                    .is_some()
            );
            let nonce = URL_SAFE_NO_PAD.encode([37u8; 16]);
            let transcript = file_child_offer_transcript(
                &session.to_hex(),
                &child.to_hex(),
                transfer,
                &agent,
                &user,
                sdp,
                &nonce,
            )
            .unwrap();
            let signature = URL_SAFE_NO_PAD.encode(pair.sign(&rng, &transcript).unwrap().as_ref());
            assert!(
                peer_auth_verify(
                    &STANDARD.encode(pair.public_key().as_ref()),
                    &transcript,
                    &signature
                ),
                "the proof rejected after closure is otherwise cryptographically valid"
            );
            let offer = ServerMsg::FileSdpOffer {
                session_id: session,
                child_id: child,
                transfer_id: transfer.into(),
                direction: FileChildDirection::Download,
                sdp: sdp.into(),
                proof: FileChildOfferProof {
                    nonce,
                    key: STANDARD.encode(pair.public_key().as_ref()),
                    sig: signature,
                },
            };
            if pending_closes_first {
                pending.close();
            } else {
                // Same completion function the real DC callback calls after
                // serialization/weak-upgrade/send_text returns a failure.
                file_child_control_reply_finished(&parent, false);
            }
            pending.note_local_consent(true);
            file_child_control_reply_finished(&parent, true); // a late send completion
            assert!(
                !pending.binding_is_live(),
                "late grant/ACK cannot resurrect a closed binding"
            );
            assert!(pending.approved_scope().is_none());
            assert_eq!(
                check_file_child_offer(Some(&parent), &offer),
                Err(crate::peer::FileChildDenial::ParentEnded),
                "valid prepared proof must reject after pending closure or ACK failure"
            );
            assert!(parse_control_envelope_with_reply(&register, &parent).is_err());
            let other = Mutex::new(FileChildAuthorization::unavailable(
                session,
                Permissions::VIEW | Permissions::FILES,
                CancellationToken::new(),
            ));
            assert!(bind_file_child_parent(&other, Some(&pending)).is_err());
            let (ordinary, child_reply) = parse_control_envelope_with_reply(
                br#"{"t":"rc:quality","quality":"sharp"}"#,
                &parent,
            )
            .unwrap();
            assert_eq!(ordinary["t"], "rc:quality");
            assert!(
                child_reply.is_none(),
                "the failure gate does not change ordinary control replies"
            );
        }
    }

    /// #2551 — a `ws.text` stage is refined to the message's wire tag, read
    /// straight from the JSON. Anything without a plain `t` gives `None`, and
    /// the arm then names `?` rather than failing.
    #[test]
    fn a_server_message_tag_is_read_from_its_json() {
        assert_eq!(
            server_msg_tag(r#"{"t":"rc:ssh.response","request_id":"x","port":2222}"#),
            Some("rc:ssh.response")
        );
        assert_eq!(
            server_msg_tag(r#"{"port":2222,"t":"rc:goodbye"}"#),
            Some("rc:goodbye")
        );
        assert_eq!(server_msg_tag(r#"{"request_id":"x"}"#), None);
        assert_eq!(server_msg_tag("not json"), None);
        // Every real tag parses: one the dispatch handles, serialised here.
        let msg = ServerMsg::Goodbye {
            reason: AgentCloseReason::AgentDeleted,
            message: "x".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert_eq!(server_msg_tag(&json), Some("rc:goodbye"));
    }

    /// FR-130 — while the org loop holds a kept session its next dial is at
    /// most [`KEPT_REDIAL`] away, wherever the ladder stands: the claim must be
    /// answered before the session's deadline, and the ladder's later steps
    /// alone outlast a 60 s window. With nothing kept the wait is the
    /// ladder's, to the millisecond.
    #[test]
    fn a_kept_session_holds_the_redial_flat() {
        for secs in [1, 2, 4, 8, 16, 32, 60] {
            let backoff = Duration::from_secs(secs);
            assert_eq!(kept_redial_wait(backoff, false), backoff, "{secs} s");
            assert_eq!(
                kept_redial_wait(backoff, true),
                backoff.min(KEPT_REDIAL),
                "{secs} s, kept"
            );
        }
        // A server back 25 s after it went is dialled within the window
        // whatever the ladder had reached: flat, the dials land every 5 s.
        let mut at = Duration::ZERO;
        let mut backoff = Duration::from_secs(1);
        let mut dials = Vec::new();
        while at < Duration::from_secs(60) {
            at += kept_redial_wait(backoff, true);
            dials.push(at.as_secs());
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
        assert_eq!(&dials[..5], &[1, 3, 7, 12, 17], "{dials:?}");
        assert!(
            dials
                .windows(2)
                .all(|w| w[1] - w[0] <= KEPT_REDIAL.as_secs()),
            "{dials:?}"
        );
    }

    /// #2221 — a dropped session that lived restarts the reconnect ladder. A
    /// quick drop, or a failure inside an outage, keeps climbing it.
    #[test]
    fn a_session_that_lived_restarts_the_ladder() {
        let climbed = Duration::from_secs(8);
        assert_eq!(
            ladder_after_drop(climbed, true, LADDER_PROVEN_AFTER),
            Duration::from_secs(1),
            "a session past the bar starts its outage at 1 s"
        );
        assert_eq!(
            ladder_after_drop(
                climbed,
                true,
                LADDER_PROVEN_AFTER - Duration::from_millis(1)
            ),
            climbed,
            "a server that accepts and drops at once must not reset the ladder"
        );
        assert_eq!(
            ladder_after_drop(climbed, false, LADDER_PROVEN_AFTER + Duration::from_secs(1)),
            climbed,
            "an attempt that never sent its hello keeps climbing, however long it hung"
        );
    }

    /// FR-102 P9d — the sample `send_one_session_stats` builds (via the shared
    /// `session_stats_msg`, for both the 30 s tick and the carrier-ready
    /// trigger) carries REAL telemetry and the recorded carrier. ⚠️ Never a
    /// zeros sample: `merge_live_stats` `$set`s every counter, so a zeros
    /// sample would overwrite the server's live totals. This locks that the
    /// builder copies the telemetry through rather than defaulting it.
    #[test]
    fn a_session_stats_sample_carries_real_telemetry_and_the_carrier() {
        let sid = meshharbor_id::ObjectId::new();
        let t = crate::peer::SessionTelemetry {
            bytes_sent: 1_234,
            bytes_recv: 5_678,
            rtt_ms: 42.0,
            fps: 30.0,
            keyframe_requests: 3,
            input_events: 7,
            shared_seconds: 0,
            mixed_dial_seconds: 0,
            carrier: Some(crate::session_carrier::SessionCarrier::OverlayTurn),
        };
        match session_stats_msg(sid, &t, Default::default()) {
            ClientMsg::SessionStats {
                session_id,
                bytes_sent,
                bytes_recv,
                rtt_ms,
                keyframe_requests,
                input_events,
                carrier,
                ..
            } => {
                assert_eq!(session_id, sid.to_hex());
                assert_eq!(bytes_sent, 1_234);
                assert_eq!(bytes_recv, 5_678);
                assert_eq!(rtt_ms, 42.0);
                assert_eq!(keyframe_requests, 3);
                assert_eq!(input_events, 7);
                // The whole point of P9d: the carrier rides the early sample.
                assert_eq!(carrier.as_deref(), Some("overlay_turn"));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// FR-102 P9d — a carrier the observation could not name still rides the
    /// sample: `unknown` recorded beats absent (P9c's "never direct for an
    /// unknown tier"), and the trigger sends it regardless. A session that
    /// never recorded one carries `None`, which the server reads as unknown.
    #[test]
    fn an_unknown_carrier_rides_the_sample_but_none_is_absent() {
        let unknown = crate::peer::SessionTelemetry {
            carrier: Some(crate::session_carrier::SessionCarrier::Unknown),
            ..Default::default()
        };
        match session_stats_msg(meshharbor_id::ObjectId::new(), &unknown, Default::default()) {
            ClientMsg::SessionStats { carrier, .. } => {
                assert_eq!(carrier.as_deref(), Some("unknown"))
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let none = crate::peer::SessionTelemetry::default();
        match session_stats_msg(meshharbor_id::ObjectId::new(), &none, Default::default()) {
            ClientMsg::SessionStats { carrier, .. } => assert_eq!(carrier, None),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// FR-102 P9d — a peer for `send_one_session_stats`: the production
    /// `AgentPeer`, built as `handle_server_msg` builds one, with `tx` as the
    /// sender it is constructed with (the FR-43 P2b-2 seam). Never offered
    /// anything, so it gathers no ICE and its telemetry answers at once.
    async fn peer_with_sender(
        session_id: meshharbor_id::ObjectId,
        tx: mpsc::Sender<ClientMsg>,
    ) -> AgentPeer {
        AgentPeer::new(
            session_id,
            &[],
            tx,
            crate::encode::EncoderPreference::Software,
            "h264".into(),
            "h264".into(),
            None,
            None,
            false,
            false,
            meshharbor_remote_control::permissions::Permissions::VIEW,
            "p9d-unit".into(),
            None,
            crate::rc_overlay::RcOverlay::default(),
            crate::rc_sessions::RcSessionRegistry::new(),
            // The carrier-ready signal: nothing reads it here, the test calls
            // the helper the arm would call.
            mpsc::channel(1).0,
        )
        .await
        .expect("AgentPeer::new")
    }

    /// FR-102 P9d — a session's stats follow THE PEER'S OWN SENDER (the FR-43
    /// seam), not the loop's WS. Without a supervised Mac this is the only
    /// proof of the delegated road: a peer built with sender `A` — on a
    /// worker, the delegation channel to the daemon — puts its sample, the
    /// carrier riding it, on `A` and nowhere else. The helper is the real one
    /// both the 30 s tick and the carrier-ready arm call.
    #[tokio::test]
    async fn a_session_stats_sample_leaves_through_the_peers_own_sender() {
        let sid = meshharbor_id::ObjectId::new();
        let (a_tx, mut a_rx) = mpsc::channel::<ClientMsg>(8);
        let peer = peer_with_sender(sid, a_tx).await;
        peer.record_carrier_for_test(crate::session_carrier::SessionCarrier::OverlayTurn);

        let queued = send_one_session_stats(sid, &peer, "p9d-test").await;
        let first = a_rx.try_recv();
        let second = a_rx.try_recv();
        // A WebRTC peer frees nothing on drop: close it before any assertion
        // can panic.
        peer.close().await;

        assert!(queued, "the sample is queued on the peer's sender");
        match first.expect("one message on the peer's sender") {
            ClientMsg::SessionStats {
                session_id,
                carrier,
                ..
            } => {
                assert_eq!(session_id, sid.to_hex());
                assert_eq!(
                    carrier.as_deref(),
                    Some("overlay_turn"),
                    "the recorded carrier rides the sample"
                );
            }
            other => panic!("not a session stats sample: {other:?}"),
        }
        assert!(
            second.is_err(),
            "exactly one sample, nothing else: {second:?}"
        );
    }

    /// FR-102 P9d — `try_send`, never an await: a sender whose queue is full
    /// (the loop that calls this drains it, so awaiting would wait on itself)
    /// or closed queues nothing this round, hands the FR-101 P3 file notes
    /// back for the next tick, and panics on nothing.
    #[tokio::test]
    async fn a_full_or_closed_sender_restores_the_file_notes_and_sends_nothing() {
        use meshharbor_remote_control::signaling::TransferDirection;
        let sid = meshharbor_id::ObjectId::new();
        // Capacity one: the first sample fills it.
        let (a_tx, mut a_rx) = mpsc::channel::<ClientMsg>(1);
        let peer = peer_with_sender(sid, a_tx).await;
        let filled = send_one_session_stats(sid, &peer, "p9d-test").await;

        // Full: the note the sample took comes back for the next tick.
        crate::session_telemetry::counters(sid).note_file(
            TransferDirection::ToHost,
            "report.pdf",
            1234,
        );
        let queued_full = send_one_session_stats(sid, &peer, "p9d-test").await;
        let after_full = crate::session_telemetry::counters(sid).take_transfers();
        let still_queued = a_rx.try_recv();

        // Closed: the receiver is gone.
        drop(a_rx);
        crate::session_telemetry::counters(sid).note_file(
            TransferDirection::FromHost,
            "salaries.xlsx",
            99,
        );
        let queued_closed = send_one_session_stats(sid, &peer, "p9d-test").await;
        let after_closed = crate::session_telemetry::counters(sid).take_transfers();
        peer.close().await;

        assert!(filled, "the first sample fills the one-slot queue");
        assert!(!queued_full, "a full queue takes no sample");
        assert_eq!(after_full.files.len(), 1, "the file note is handed back");
        assert_eq!(after_full.files[0].bytes, 1234);
        assert!(
            matches!(still_queued, Ok(ClientMsg::SessionStats { .. })),
            "the first sample is still the only thing queued: {still_queued:?}"
        );
        assert!(!queued_closed, "a closed queue takes no sample");
        assert_eq!(after_closed.files.len(), 1, "… and hands its note back too");
        assert_eq!(after_closed.files[0].bytes, 99);
    }

    /// #2221 — `note_ws_down` says whether a failure STARTED an outage: the
    /// first failure after a hello does, every later one in that outage does
    /// not.
    #[test]
    fn only_the_first_failure_after_a_hello_starts_an_outage() {
        let ctx = OrgCtx::primary(crate::token_slot::TokenSlot::new("t"));
        assert!(ctx.note_ws_down(), "the first failure starts an outage");
        assert!(!ctx.note_ws_down(), "the next one is inside it");
        ctx.note_ws_up_and_maybe_recheck_update();
        assert!(
            ctx.note_ws_down(),
            "after a hello, the next failure starts a new one"
        );
    }

    /// FR-27 P10 — the host's Disconnect names itself on the wire. The
    /// viewer's "the person at the device ended the session" notice and the
    /// audit both key on this spelling; `agent_hangup` would read as the
    /// daemon giving the session up, which is a different story.
    #[test]
    fn a_host_disconnect_terminates_as_host_disconnect() {
        let sid = meshharbor_id::ObjectId::new();
        let msg = host_disconnect_terminate(sid);
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""t":"rc:terminate""#), "{json}");
        assert!(json.contains(r#""reason":"host_disconnect""#), "{json}");
        match msg {
            ClientMsg::Terminate {
                session_id,
                reason,
                limit,
            } => {
                assert_eq!(session_id, sid);
                assert_eq!(reason, EndReason::HostDisconnect);
                assert_eq!(limit, None, "a host disconnect is no limit");
            }
            other => panic!("wrong message: {other:?}"),
        }
    }

    /// FR-101 P4b-2 — the idle end on the wire: `idle_timeout`, the reason
    /// every server knows, naming `limit: "idle"`, which the hub honours from
    /// the agent. The host's Disconnect is untouched by it.
    #[test]
    fn an_idle_end_terminates_as_idle_timeout_naming_the_limit() {
        let sid = meshharbor_id::ObjectId::new();
        let json = serde_json::to_string(&DeviceEnd::Idle.terminate(sid)).unwrap();
        assert!(json.contains(r#""t":"rc:terminate""#), "{json}");
        assert!(json.contains(r#""reason":"idle_timeout""#), "{json}");
        assert!(json.contains(r#""limit":"idle""#), "{json}");
        let json = serde_json::to_string(&DeviceEnd::HostDisconnect.terminate(sid)).unwrap();
        assert!(json.contains(r#""reason":"host_disconnect""#), "{json}");
        assert!(!json.contains("limit"), "{json}");
        assert_eq!(DeviceEnd::Idle.label(), "idle_timeout");
        assert_eq!(DeviceEnd::HostDisconnect.label(), "host_disconnect");
    }

    /// FR-101 P4b-2 — either channel ends a session, each under its own
    /// reason: the overlay's Disconnect and an idle watcher's hand-back.
    #[tokio::test]
    async fn either_channel_ends_a_session() {
        let (kill_tx, mut kill_rx) = mpsc::channel(1);
        let (idle_tx, mut idle_rx) = mpsc::channel(1);
        let (a, b) = (meshharbor_id::ObjectId::new(), meshharbor_id::ObjectId::new());
        idle_tx.send(a).await.unwrap();
        assert_eq!(
            device_end(&mut kill_rx, &mut idle_rx).await,
            Some((a, DeviceEnd::Idle))
        );
        kill_tx.send(b).await.unwrap();
        assert_eq!(
            device_end(&mut kill_rx, &mut idle_rx).await,
            Some((b, DeviceEnd::HostDisconnect))
        );
    }

    /// The grace is a field knob with a kill switch (`0`), never longer than
    /// the close budget, and anything unparseable falls back to the default.
    /// Tested on the parser, not the environment: a test that sets a process
    /// variable races every other test in this binary (#1787).
    #[test]
    fn host_disconnect_grace_is_bounded_and_switchable() {
        assert_eq!(
            host_disconnect_grace_from(None),
            HOST_DISCONNECT_GRACE_DEFAULT
        );
        assert_eq!(host_disconnect_grace_from(Some("0")), Duration::ZERO);
        assert_eq!(
            host_disconnect_grace_from(Some(" 250 ")),
            Duration::from_millis(250)
        );
        assert_eq!(host_disconnect_grace_from(Some("99999")), PEER_CLOSE_BUDGET);
        assert_eq!(
            host_disconnect_grace_from(Some("soon")),
            HOST_DISCONNECT_GRACE_DEFAULT
        );
        assert_eq!(
            host_disconnect_grace_from(Some("")),
            HOST_DISCONNECT_GRACE_DEFAULT
        );
    }

    fn gone(label: &str, reason: AgentCloseReason) -> SecondaryGoodbye {
        SecondaryGoodbye {
            label: label.into(),
            reason,
            message: "agent has been deleted".into(),
        }
    }

    /// #1750 — what `mh status` shows for a refused secondary org names
    /// every way out, with THAT org's label, and keeps the `server goodbye
    /// (<reason>)` prefix operators and docs already search for.
    #[test]
    fn a_secondary_goodbye_names_every_way_out() {
        let text = gone("demo", AgentCloseReason::AgentDeleted).to_string();
        for want in [
            "server goodbye (AgentDeleted): agent has been deleted",
            "meshharbord re-enroll --org demo --token <new-jwt>",
            "meshharbord org disable demo",
            "meshharbord org enable demo",
            "meshharbord org rm demo",
        ] {
            assert!(text.contains(want), "{want:?} missing from: {text}");
        }
    }

    /// The supervisors choose the log level by TYPE, which must survive
    /// `anyhow` and a `.context()` layer. The same words without the type — the
    /// pre-#1750 error, or any other text — must not pass for one: a fault
    /// quietly demoted to DEBUG is the one outcome worse than the noise.
    #[test]
    fn a_secondary_goodbye_is_recognised_by_type_not_text() {
        let e = anyhow::Error::from(gone("demo", AgentCloseReason::PolicyRejected));
        assert!(is_secondary_goodbye(&e));
        assert!(is_secondary_goodbye(&e.context("org loop")));

        let lookalike = anyhow::anyhow!("{}", gone("demo", AgentCloseReason::AgentDeleted));
        assert!(
            !is_secondary_goodbye(&lookalike),
            "text alone never classifies"
        );
        assert!(!is_secondary_goodbye(&anyhow::anyhow!(
            "duplicate-instance duel: displaced 3× in the window"
        )));
    }

    /// A QUIC tunnel peer on loopback, as the `TunnelQuicSetup` arm builds
    /// one, for the map helpers below.
    fn quic_peer_for(
        sid: meshharbor_id::ObjectId,
        reap_tx: &crate::tunnel::reap::ReapSender,
    ) -> Arc<crate::tunnel::quic_peer::AgentQuicPeer> {
        Arc::new(
            crate::tunnel::quic_peer::AgentQuicPeer::setup(
                sid,
                "tok".to_string(),
                "127.0.0.1:0".parse().unwrap(),
                reap_tx.clone(),
            )
            .expect("quic peer on loopback"),
        )
    }

    /// #1754 — the reap arm's decision. A report for a session no map holds
    /// is `None`, so the arm sends nothing; a held session comes back once
    /// and is gone from BOTH maps, so its own close's echo (the same
    /// handlers fire again) is `None` too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reap_for_an_unknown_or_already_reaped_session_takes_nothing() {
        let mut tunnel_peers = HashMap::new();
        let mut quic_peers: TunnelQuicPeers = HashMap::new();
        let (reap_tx, _reap_rx) = mpsc::channel(8);

        let unknown = meshharbor_id::ObjectId::new();
        assert!(
            take_reaped_tunnel_peer(unknown, &mut tunnel_peers, &mut quic_peers).is_none(),
            "a session no map holds takes nothing"
        );

        let sid = meshharbor_id::ObjectId::new();
        quic_peers.insert(sid, quic_peer_for(sid, &reap_tx));
        let first = take_reaped_tunnel_peer(sid, &mut tunnel_peers, &mut quic_peers)
            .expect("the held session is taken");
        assert_eq!(first.transport(), "quic");
        assert!(
            tunnel_peers.is_empty() && quic_peers.is_empty(),
            "taken out of both maps"
        );
        assert!(
            take_reaped_tunnel_peer(sid, &mut tunnel_peers, &mut quic_peers).is_none(),
            "a second report for the same session is a no-op"
        );
        if let ReapedTunnelPeer::Quic(peer) = first {
            peer.close();
        }
    }

    /// #1754 — the R3 reclaim re-adopts only parked peers whose connection
    /// is still open; one whose accept task ended while parked is closed and
    /// dropped instead of living on until a terminate that never comes.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_reclaim_drops_a_parked_quic_peer_whose_connection_ended() {
        let (reap_tx, _reap_rx) = mpsc::channel(8);
        let live_sid = meshharbor_id::ObjectId::new();
        let dead_sid = meshharbor_id::ObjectId::new();
        let live = quic_peer_for(live_sid, &reap_tx);
        let dead = quic_peer_for(dead_sid, &reap_tx);
        // End the dead one's accept task the way a client's departure
        // does from the task's point of view: it is over.
        dead.close();
        for _ in 0..100 {
            if dead.accept_ended() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(dead.accept_ended(), "the aborted accept task has ended");
        assert!(!live.accept_ended(), "the live one has not");

        let mut map: TunnelQuicPeers = HashMap::from([(live_sid, live), (dead_sid, dead)]);
        assert_eq!(drop_parked_quic_corpses(&mut map), 1, "one corpse dropped");
        assert!(map.contains_key(&live_sid), "the live peer is re-adopted");
        assert!(!map.contains_key(&dead_sid), "the corpse is not");
        map[&live_sid].close();
    }

    /// #2416 — a prompt whose control socket closes before an answer is
    /// withdrawn. The waiting task gets `Cancelled` (nothing goes on the wire),
    /// and dropping the prompt clears the broker's entry and the companion's
    /// `.pending` marker. On 0.4.141 it stood, answerable, beside the redialled
    /// session's own question.
    #[tokio::test]
    async fn a_prompt_whose_socket_closes_is_withdrawn() {
        use crate::consent::{ConsentBroker, Decision, Mode};
        let dir = tempfile::tempdir().unwrap();
        let mode = Mode::Prompt {
            timeout: std::time::Duration::from_secs(300),
        };
        let broker = ConsentBroker::new(mode, dir.path().to_path_buf()).unwrap();
        let hex = "6ad3d602aabbccddeeff0011";
        let prompt = broker.request_with_mode(hex, mode);
        let marker = broker.write_pending(hex, "{}").unwrap();
        assert!(marker.exists());
        let (outbound, rx) = mpsc::channel::<ClientMsg>(1);
        drop(rx); // the connection's loop ended with it
        let decision = await_prompt_or_socket_end(prompt, &outbound, hex).await;
        assert_eq!(decision, Decision::Cancelled);
        assert_eq!(
            consent_reply(decision, true),
            None,
            "nothing goes on the wire"
        );
        assert!(!broker.cancel(hex), "the broker no longer holds the prompt");
        assert!(!marker.exists(), "the companion's marker is gone");
    }

    /// #2416 — while the socket lives the prompt's own answer stands, and an
    /// answer ready as the socket closes still wins.
    #[tokio::test]
    async fn a_prompt_on_a_live_socket_keeps_its_answer() {
        use crate::consent::Decision;
        let (live, _rx) = mpsc::channel::<ClientMsg>(1);
        assert_eq!(
            await_prompt_or_socket_end(async { Decision::Granted }, &live, "a").await,
            Decision::Granted
        );
        let (closed, rx) = mpsc::channel::<ClientMsg>(1);
        drop(rx);
        assert_eq!(
            await_prompt_or_socket_end(async { Decision::Denied }, &closed, "b").await,
            Decision::Denied
        );
    }

    /// #2416 — a socket that lives never withdraws a standing prompt.
    #[tokio::test(start_paused = true)]
    async fn a_live_socket_leaves_a_standing_prompt_alone() {
        let (live, _rx) = mpsc::channel::<ClientMsg>(1);
        let waited = tokio::time::timeout(
            std::time::Duration::from_secs(600),
            await_prompt_or_socket_end(std::future::pending(), &live, "c"),
        )
        .await;
        assert!(waited.is_err(), "still standing after ten minutes");
    }

    /// #1632 — `Cancelled` is the ONE decision that puts nothing on the wire:
    /// the session was terminated while the prompt stood, so no verdict is
    /// owed. Every other decision still answers, and the FR-27 shape holds —
    /// a timeout is never a bare `granted:false` (that reads as "the user
    /// denied you"); it carries `timeout`, or `no_prompt_surface` when nobody
    /// could have been asked.
    #[test]
    fn a_cancelled_prompt_sends_no_consent_and_the_others_keep_their_reason() {
        use crate::consent::Decision;
        use meshharbor_remote_control::consent::ConsentDenyReason;

        for have_surface in [true, false] {
            assert_eq!(
                consent_reply(Decision::Cancelled, have_surface),
                None,
                "cancelled (surface={have_surface}): nothing is sent"
            );
            assert_eq!(
                consent_reply(Decision::Granted, have_surface),
                Some(ConsentReply {
                    granted: true,
                    reason: None
                })
            );
            assert_eq!(
                consent_reply(Decision::Denied, have_surface),
                Some(ConsentReply {
                    granted: false,
                    reason: None
                })
            );
        }
        assert_eq!(
            consent_reply(Decision::Timeout, true),
            Some(ConsentReply {
                granted: false,
                reason: Some(ConsentDenyReason::HostTimeout)
            }),
            "an unanswered prompt says so"
        );
        assert_eq!(
            consent_reply(Decision::Timeout, false),
            Some(ConsentReply {
                granted: false,
                reason: Some(ConsentDenyReason::NoPromptSurface)
            }),
            "a prompt nobody could see says THAT, not timeout"
        );
    }

    /// Slowness-cycle treadmill (field winhost-a 2026-08-17): cycling on RTT
    /// degradation is allowed twice; a THIRD young-connection conviction
    /// holds instead — but a connection that ran healthy past the fresh
    /// window re-arms the counter (the 2026-08-15 escape-the-zombie regime
    /// must keep working).
    #[test]
    fn slowness_treadmill_caps_young_reconvictions_and_rearms_on_aged_connections() {
        let young = Duration::from_secs(120);
        let aged = WS_TREADMILL_FRESH_WINDOW + Duration::from_secs(1);
        let mut cycles = 0u32;

        // First two young convictions cycle (the proven-useful regime).
        assert!(!slowness_treadmill_holds(&mut cycles, young));
        assert_eq!(cycles, 1);
        assert!(!slowness_treadmill_holds(&mut cycles, young));
        assert_eq!(cycles, 2);
        // Third young conviction: the fresh connections ALSO went slow —
        // cycling is a treadmill; hold.
        assert!(slowness_treadmill_holds(&mut cycles, young));
        // Further convictions on the same held connection keep holding.
        assert!(slowness_treadmill_holds(&mut cycles, young));

        // A connection that stayed healthy past the window before
        // degrading is a NEW episode: counter re-arms at 1 and the cycle
        // fires again.
        assert!(!slowness_treadmill_holds(&mut cycles, aged));
        assert_eq!(cycles, 1);
        // And the treadmill can re-latch from there.
        assert!(!slowness_treadmill_holds(&mut cycles, young));
        assert!(slowness_treadmill_holds(&mut cycles, young));

        // The outer loop's resets (clean close / netstate Major) restore
        // full cycling credit.
        cycles = 0;
        assert!(!slowness_treadmill_holds(&mut cycles, young));
    }

    /// The keepalive ping payload must round-trip through [`pong_rtt`] as a
    /// near-zero RTT, and foreign pong shapes must abstain rather than
    /// vote — the zombie-slow-WS detector (field winhost-a 2026-08-15) only
    /// ever acts on pongs that echo OUR stamp.
    #[test]
    fn pong_rtt_round_trips_and_rejects_foreign_payloads() {
        let epoch = std::time::Instant::now();
        let p = ping_payload(epoch);
        assert_eq!(p.len(), 8);
        let rtt = pong_rtt(&p, epoch).expect("own stamp decodes");
        assert!(
            rtt < WS_PONG_RTT_DEGRADED,
            "an immediate echo must read healthy, got {rtt:?}"
        );
        assert_eq!(
            pong_rtt(&[], epoch),
            None,
            "empty (unsolicited) pong abstains"
        );
        assert_eq!(
            pong_rtt(&[1, 2, 3], epoch),
            None,
            "short foreign payload abstains"
        );
        // A stamp from 25 s ago reads as a degraded round trip. Use an
        // epoch shifted into the past so "now" is ~30 s along it — a fresh
        // epoch's elapsed() is ~0 and the stale stamp would saturate to 0.
        let old_epoch = std::time::Instant::now()
            .checked_sub(Duration::from_secs(30))
            .expect("30 s before now is representable");
        let stale = ((old_epoch.elapsed().as_millis() as u64) - 25_000)
            .to_be_bytes()
            .to_vec();
        let slow = pong_rtt(&stale, old_epoch).expect("stamped payload decodes");
        assert!(
            slow >= WS_PONG_RTT_DEGRADED,
            "a 25 s echo must read degraded, got {slow:?}"
        );
    }

    #[test]
    fn late_pong_for_timed_out_ping_does_not_clear_replacement_or_double_strike() {
        let epoch = std::time::Instant::now();
        let mut tracker = KeepalivePingTracker::default();

        // Ping A goes out and times out (strike 1 booked by caller).
        let ping_a = tracker.next_payload(epoch);
        tracker.record_sent(epoch, ping_a.clone());
        tracker.mark_current_timed_out();

        // Replacement Ping B goes out immediately after.
        let ping_b = tracker.next_payload(epoch);
        assert_ne!(
            ping_a, ping_b,
            "replacement ping must have a distinct stamp"
        );
        tracker.record_sent(epoch, ping_b.clone());

        // Delayed Pong A arrives: must be classified as LateAlreadyCounted and
        // MUST leave Ping B in flight instead of clearing it or striking twice.
        assert_eq!(
            tracker.on_pong(&ping_a, epoch),
            PongVerdict::LateAlreadyCounted
        );
        assert!(
            tracker.is_in_flight(),
            "late pong for A must not clear replacement ping B"
        );

        // Prompt Pong B arrives: clears in_flight and measures healthy RTT.
        match tracker.on_pong(&ping_b, epoch) {
            PongVerdict::Measured(rtt) => assert!(rtt < Duration::from_secs(1)),
            other => panic!("expected Measured for ping B, got {other:?}"),
        }
        assert!(!tracker.is_in_flight());
    }

    #[test]
    fn auth_backoff_ladder_pins_each_step() {
        // Step 1 covers both 0 and 1 because the counter is bumped
        // *before* the lookup; first failure passes 1 in.
        assert_eq!(auth_backoff_for(0), Duration::from_secs(30));
        assert_eq!(auth_backoff_for(1), Duration::from_secs(30));
        assert_eq!(auth_backoff_for(2), Duration::from_secs(60));
        assert_eq!(auth_backoff_for(3), Duration::from_secs(5 * 60));
        assert_eq!(auth_backoff_for(4), Duration::from_secs(60 * 60));
        assert_eq!(auth_backoff_for(99), Duration::from_secs(60 * 60));
    }

    #[test]
    fn expired_temporary_auth_rejected_reap_requires_three_401s_and_expiry() {
        use meshharbor_node_core::device_invite::{GrantInfo, TemporaryInfo};
        let marker = TemporaryInfo {
            access_until_ms: 10_000,
            inviter: "owner".into(),
            org: "org".into(),
            grants: vec![GrantInfo {
                invite_id: "a".repeat(24),
                inviter: "owner".into(),
                org: "org".into(),
                access_until_ms: 10_000,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }],
        };
        assert!(!should_reap_expired_temporary_on_auth_rejected(
            3, None, 20_000
        ));
        assert!(!should_reap_expired_temporary_on_auth_rejected(
            2,
            Some(&marker),
            20_000
        ));
        assert!(!should_reap_expired_temporary_on_auth_rejected(
            3,
            Some(&marker),
            9_999
        ));
        assert!(should_reap_expired_temporary_on_auth_rejected(
            3,
            Some(&marker),
            10_000
        ));
        assert!(should_reap_expired_temporary_on_auth_rejected(
            4,
            Some(&marker),
            20_000
        ));
    }

    #[test]
    fn temporary_offline_revocation_triggers_confirmation_before_expiry() {
        use meshharbor_node_core::device_invite::{GrantInfo, TemporaryInfo};
        let future_marker = TemporaryInfo {
            access_until_ms: 9_999_999_999_999,
            inviter: "owner".into(),
            org: "org".into(),
            grants: vec![GrantInfo {
                invite_id: "b".repeat(24),
                inviter: "owner".into(),
                org: "org".into(),
                access_until_ms: 9_999_999_999_999,
                features: None,
                features_revision: 0,
                revocation_pending: false,
            }],
        };
        assert!(!should_confirm_temporary_on_auth_rejected(0, Some(&future_marker), false));
        assert!(should_confirm_temporary_on_auth_rejected(1, Some(&future_marker), false));
        assert!(should_confirm_temporary_on_auth_rejected(1, None, true));
        assert!(!should_confirm_temporary_on_auth_rejected(3, None, false));
    }

    #[test]
    fn auth_backoff_is_monotonic_non_decreasing() {
        // Fleet stability: a regression that swapped two ladder
        // entries (e.g. 5min + 1h) would silently flap agents.
        let mut last = Duration::ZERO;
        for n in 1..=10u32 {
            let d = auth_backoff_for(n);
            assert!(
                d >= last,
                "ladder must be monotonic non-decreasing; failed at n={n}"
            );
            last = d;
        }
    }

    /// W4(d) — the displacement ladder pins each rung, stays monotonic and
    /// PARKS at 15 min: a sustained duel must never re-accelerate, and the
    /// default path never escalates to a process exit at any count.
    #[test]
    fn replaced_ladder_parks_at_fifteen_minutes() {
        assert_eq!(replaced_backoff_for(1), Duration::from_secs(60));
        assert_eq!(replaced_backoff_for(2), Duration::from_secs(60));
        assert_eq!(replaced_backoff_for(3), Duration::from_secs(120));
        assert_eq!(replaced_backoff_for(4), Duration::from_secs(240));
        assert_eq!(replaced_backoff_for(5), Duration::from_secs(480));
        assert_eq!(replaced_backoff_for(6), Duration::from_secs(900));
        assert_eq!(replaced_backoff_for(500), Duration::from_secs(900));
        let mut last = Duration::ZERO;
        for n in 1..=20usize {
            let d = replaced_backoff_for(n);
            assert!(d >= last, "ladder must be monotonic; failed at n={n}");
            last = d;
        }
    }

    // ─── rc.58 regression tests ──────────────────────────────────────────────

    #[test]
    fn ws_connect_timeout_is_long_enough_for_healthy_handshake() {
        // A healthy WSS handshake is <1 s typical; the bound exists
        // to catch hangs, not to clip latency. 30 s gives 30× headroom
        // and matches the field-tested value from the rc.58 fix.
        // A regression dropping this below ~5 s would start clipping
        // legitimate slow handshakes (e.g. cold-cache TLS to a far-
        // geo LB) and produce a fresh round of false-positive ws-
        // connect-timeout warnings.
        assert!(
            WS_CONNECT_TIMEOUT >= Duration::from_secs(10),
            "WS_CONNECT_TIMEOUT must give legitimate handshakes room; \
             current={WS_CONNECT_TIMEOUT:?}"
        );
    }

    #[test]
    fn ws_send_timeout_fits_inside_the_watchdog_budget() {
        // The signaling pump's stall threshold is 90 s (main.rs
        // registration). The worst un-ticked dwell in one select arm was
        // TWO bounded sends back-to-back (heartbeat + first session-stats
        // frame). Since FR-102 P9d a session's stats are `try_send`-queued
        // on the peer's own sender, so the heartbeat arm writes ONE frame
        // (plus a ticked 3 s telemetry budget per peer) and the new
        // carrier-ready arm's worst dwell is that 3 s telemetry budget with
        // no WS write in it at all; 2×WS_SEND_TIMEOUT stays the bound, now
        // with margin. It must leave the watchdog real headroom, or
        // the WINHOST-A 2026-08-15 failure comes back: wedged send →
        // stalled=signaling → exit(2) → full overlay teardown on a mere
        // VPN route capture. The lower bound keeps a slow-but-alive
        // link (a few missed RTOs) from being cycled spuriously.
        assert!(
            WS_SEND_TIMEOUT >= Duration::from_secs(5),
            "WS_SEND_TIMEOUT too aggressive — would cycle slow-but-alive \
             links; current={WS_SEND_TIMEOUT:?}"
        );
        assert!(
            2 * WS_SEND_TIMEOUT <= Duration::from_secs(45),
            "2×WS_SEND_TIMEOUT must stay well inside the 90 s signaling \
             stall budget; current={WS_SEND_TIMEOUT:?}"
        );
    }

    #[test]
    fn error_chain_walks_anyhow_context_layers() {
        // The whole point of this helper is to surface root causes
        // that `Display` hides. Pin the format so a future refactor
        // (e.g. swap colon-join for newline-join) doesn't silently
        // change field log shape that operators grep.
        let inner = std::io::Error::other("ECONNREFUSED");
        let middle = anyhow::Error::new(inner).context("tls handshake");
        let outer = middle.context("ws connect");
        let chain = error_chain(outer.as_ref());
        // Each layer present and ordered outer→inner.
        assert!(
            chain.starts_with("ws connect"),
            "outer must lead the chain; got: {chain}"
        );
        assert!(
            chain.contains("tls handshake"),
            "middle layer missing; got: {chain}"
        );
        assert!(
            chain.contains("ECONNREFUSED"),
            "root cause missing; got: {chain}"
        );
        assert!(
            chain.matches(": ").count() >= 2,
            "expected at least two layer separators; got: {chain}"
        );
    }

    #[test]
    fn error_chain_handles_single_layer_error() {
        // A bare error with no `.source()` chain must round-trip its
        // own message — the helper shouldn't panic or emit empty.
        let bare = std::io::Error::other("simple");
        let chain = error_chain(&bare);
        assert_eq!(chain, "simple");
    }

    #[tokio::test]
    async fn listener_watch_wakes_heartbeat_and_closed_publisher_does_not_spin() {
        let (tx, rx) = watch::channel(Some(3478));
        let mut rx = Some(rx);
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(30));
        heartbeat.tick().await;
        tx.send_replace(None);
        assert!(relay_listener_changed(&mut rx).await);
        heartbeat.reset_immediately();
        tokio::time::timeout(std::time::Duration::from_secs(1), heartbeat.tick())
            .await
            .unwrap();
        drop(tx);
        assert!(!relay_listener_changed(&mut rx).await);
        assert!(rx.is_none());
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                relay_listener_changed(&mut rx)
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn temporary_primary_end_exit_code_restarts_supervised_daemons_into_standby() {
        use crate::supervision::{Supervision, SystemdUnit};
        use crate::watchdog::RESTART_REQUESTED_EXIT_CODE;

        // launchd KeepAlive{SuccessfulExit:false} MUST see non-zero to respawn into standby!
        assert_eq!(
            temporary_primary_end_exit_code(Supervision::Launchd, false),
            RESTART_REQUESTED_EXIT_CODE
        );
        assert_eq!(
            temporary_primary_end_exit_code(Supervision::Launchd, true),
            RESTART_REQUESTED_EXIT_CODE
        );
        assert_eq!(
            temporary_primary_end_exit_code(
                Supervision::Systemd(SystemdUnit {
                    name: "meshharbor.service",
                    user: true,
                }),
                false
            ),
            RESTART_REQUESTED_EXIT_CODE
        );
        assert_eq!(
            temporary_primary_end_exit_code(Supervision::MacosSupervisor, false),
            RESTART_REQUESTED_EXIT_CODE
        );
        assert_eq!(
            temporary_primary_end_exit_code(Supervision::WindowsTask, false),
            RESTART_REQUESTED_EXIT_CODE
        );
        // Windows SCM respawns immediately with no backoff on exit 0.
        assert_eq!(
            temporary_primary_end_exit_code(Supervision::WindowsScm, false),
            0
        );
        assert_eq!(
            temporary_primary_end_exit_code(Supervision::WindowsScm, true),
            0
        );
        // Unsupervised runs exit 0 on standby and 75 on promotion.
        assert_eq!(temporary_primary_end_exit_code(Supervision::None, false), 0);
        assert_eq!(temporary_primary_end_exit_code(Supervision::None, true), 75);
    }

    #[tokio::test]
    async fn live_netmap_waiter_ignores_cached_view_until_post_netmap_publish_and_resets_on_drop() {
        let live_flag = Arc::new(AtomicBool::new(true));
        let (view_tx, _view_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.2".into()), // seeded from local cache BEFORE live netmap!
            ..Default::default()
        });
        {
            let _guard = LiveNetmapResetGuard::enter(live_flag.clone());
            assert!(
                !live_flag.load(Ordering::SeqCst),
                "entering a new connection must reset live_netmap_applied to false"
            );

            // Subscribe and mark the cached view seen right before forwarding live OverlayNetmap.
            let mut sub = view_tx.subscribe();
            sub.borrow_and_update();
            let mut pending = Some(sub);

            // Must NOT resolve on the cached view alone!
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(20),
                    wait_live_netmap_applied(&mut pending),
                )
                .await
                .is_err(),
                "cached overlay IP must not mark live_netmap_applied"
            );

            // OverlayRuntime applies the live netmap and publishes a fresh OverlayView.
            view_tx.send_replace(OverlayView {
                self_ip: Some("100.64.0.2".into()),
                ..Default::default()
            });
            assert!(
                tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    wait_live_netmap_applied(&mut pending),
                )
                .await
                .unwrap(),
                "fresh post-netmap view publish must resolve waiter"
            );
            live_flag.store(true, Ordering::SeqCst);
            assert!(live_flag.load(Ordering::SeqCst));
        }
        assert!(
            !live_flag.load(Ordering::SeqCst),
            "dropping connection guard must reset live_netmap_applied to false"
        );
    }

    #[test]
    fn fatal_goodbye_captures_immutable_session_token_not_mutated_slot() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        // Connection started with `tok-old`, then another process installed
        // a replacement credential (`tok-new`) on disk AND refreshed `ctx.token`.
        let slot = crate::token_slot::TokenSlot::new("tok-old");
        let captured_session_token = slot.get();
        slot.set("tok-new".into());

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://app.example.com".into();
        cfg.tenant_id = "tid-1".into();
        cfg.agent_id = "aid-same".into();
        cfg.agent_token = "tok-new".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let err = ConnectError::FatalGoodbye {
            reason: AgentCloseReason::AgentDeleted,
            message: "removed".into(),
            session_token: captured_session_token,
        };
        let ConnectError::FatalGoodbye { session_token, .. } = err else {
            unreachable!();
        };
        assert_eq!(session_token, "tok-old");
        assert_eq!(slot.get(), "tok-new");

        // Exact-credential retirement using `session_token` MUST NOT touch the replacement!
        let done = meshharbor_node_core::device_invite::retire_matching_enrollment_locally(
            &cfg_path,
            &cfg.agent_id,
            &cfg.server_url,
            &session_token,
        )
        .unwrap();
        assert_eq!(done, meshharbor_node_core::device_invite::LocalEnd::NotFound);
        let still_new = crate::config::load(&cfg_path).unwrap();
        assert_eq!(still_new.agent_token, "tok-new");
    }

    #[test]
    fn late_401_from_outgoing_profile_a_never_marks_active_profile_b_reauth_required() {
        use meshharbor_node_core::profiles::{
            ProfileCredentialState, load_manifest_for_config, mark_profile_reauth_required,
            upsert_active_from_config,
        };

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg_a = crate::config::test_fixture();
        cfg_a.server_url = "https://app.example.com".into();
        cfg_a.tenant_id = "tid-a".into();
        cfg_a.agent_id = "aid-a".into();
        cfg_a.agent_token = "tok-a".into();
        let m_a = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@example.com".into()),
            Some("sub-a".into()),
            Some("OrgA".into()),
            None,
        )
        .unwrap();
        let pid_a = m_a.active_profile_id.unwrap();

        // While A is active, resolve_active_profile_id_for_agent matches pid_a.
        assert_eq!(
            resolve_active_profile_id_for_agent(
                &cfg_path,
                &cfg_a.server_url,
                &cfg_a.tenant_id,
                &cfg_a.agent_id
            ),
            ActiveProfileMatch::Matched(pid_a.clone())
        );

        // Activate B (same server or different tenant).
        let mut cfg_b = crate::config::test_fixture();
        cfg_b.server_url = "https://app.example.com".into();
        cfg_b.tenant_id = "tid-b".into();
        cfg_b.agent_id = "aid-b".into();
        cfg_b.agent_token = "tok-b".into();
        let m_b = upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("bob@example.com".into()),
            Some("sub-b".into()),
            Some("OrgB".into()),
            None,
        )
        .unwrap();
        let pid_b = m_b.active_profile_id.unwrap();

        // Late 401 from A must see that active profile now belongs to B.
        assert_eq!(
            resolve_active_profile_id_for_agent(
                &cfg_path,
                &cfg_a.server_url,
                &cfg_a.tenant_id,
                &cfg_a.agent_id
            ),
            ActiveProfileMatch::ActiveBelongsToOtherProfile
        );

        // Even if A's exact pid_a were marked, B stays Active!
        mark_profile_reauth_required(&cfg_path, Some(&pid_a)).unwrap();
        let manifest = load_manifest_for_config(&cfg_path).unwrap();
        let rec_b = manifest.profiles.iter().find(|p| p.profile_id == pid_b).unwrap();
        assert_eq!(rec_b.credential_state, ProfileCredentialState::Active);
    }

    #[tokio::test]
    async fn stub_caps_advertises_frontier_caps_and_negotiates_subset() {
        let caps = stub_caps(false, true, false, false, true);
        assert!(caps.rpc.iter().any(|c| c == "invite-cleanup-retry"));
        for v in ["lossless-tiles", "dc-fec", "frame-telemetry"] {
            assert!(
                caps.video.iter().any(|c| c == v),
                "missing video cap {v} in {:?}",
                caps.video
            );
        }
        assert!(caps.input.iter().any(|c| c == "cursor-clip"));
        assert_eq!(
            caps.supports_service_gateway,
            cfg!(feature = "overlay-netstack")
        );

        let detected = tokio::task::spawn_blocking(crate::encode::caps::detect)
            .await
            .expect("detect task panicked");
        for v in ["lossless-tiles", "dc-fec", "frame-telemetry"] {
            assert!(
                detected.video.iter().any(|c| c == v),
                "detect() missing video cap {v} in {:?}",
                detected.video
            );
        }
        assert!(detected.input.iter().any(|c| c == "cursor-clip"));
        assert_eq!(
            detected.supports_service_gateway,
            cfg!(feature = "overlay-netstack")
        );

        // (a) Legacy browser_caps omitting ext:* tokens MUST yield all 4 false even on framed DC.
        let legacy_caps = vec!["h264".to_string(), "h265".to_string()];
        let legacy_wire = negotiate_wire_caps(true, true, &legacy_caps, &detected);
        assert_eq!(legacy_wire, crate::peer::SessionWireCaps::default());

        // (b) Explicit ext:* tokens activate all 4 when detect() advertises them.
        let ext_caps = vec![
            "h264".to_string(),
            "ext:dc-fec".to_string(),
            "ext:lossless-tiles".to_string(),
            "ext:frame-telemetry".to_string(),
            "ext:cursor-clip".to_string(),
        ];
        let dc_wire = negotiate_wire_caps(true, true, &ext_caps, &detected);
        assert!(dc_wire.lossless_tiles);
        assert!(dc_wire.dc_fec);
        assert!(dc_wire.frame_telemetry);
        assert!(dc_wire.cursor_clip);

        // RTP transport keeps DC-only extensions disabled while preserving cursor-clip.
        let rtp_wire = negotiate_wire_caps(false, false, &ext_caps, &detected);
        assert!(!rtp_wire.lossless_tiles);
        assert!(!rtp_wire.dc_fec);
        assert!(!rtp_wire.frame_telemetry);
        assert!(rtp_wire.cursor_clip);
    }

    #[test]
    fn clear_pending_session_removes_pending_wire_caps_and_siblings() {
        let sid = meshharbor_id::ObjectId::new();
        let other = meshharbor_id::ObjectId::new();
        let mut codecs = HashMap::new();
        let mut transports = HashMap::new();
        let mut chroma = HashMap::new();
        let mut chunk_framing = HashMap::new();
        let mut wire_caps = HashMap::new();
        let mut audio = HashMap::new();
        let mut permissions = HashMap::new();
        let mut session_meta = HashMap::new();

        for id in [sid, other] {
            codecs.insert(id, "h264".to_string());
            transports.insert(id, Some("data-channel-h264".to_string()));
            chroma.insert(id, None);
            chunk_framing.insert(id, true);
            wire_caps.insert(
                id,
                crate::peer::SessionWireCaps {
                    lossless_tiles: true,
                    dc_fec: true,
                    frame_telemetry: true,
                    cursor_clip: true,
                },
            );
            audio.insert(id, false);
            permissions.insert(id, Default::default());
            session_meta.insert(
                id,
                (
                    "ctrl".to_string(),
                    None,
                    None,
                    None,
                    crate::rc_overlay::RcOverlay::default(),
                    None,
                    None,
                    None,
                    None,
                    false,
                    String::new(),
                ),
            );
        }

        clear_pending_session(
            &sid,
            &mut codecs,
            &mut transports,
            &mut chroma,
            &mut chunk_framing,
            &mut wire_caps,
            &mut audio,
            &mut permissions,
            &mut session_meta,
        );

        assert!(!wire_caps.contains_key(&sid));
        assert!(!codecs.contains_key(&sid));
        assert!(!transports.contains_key(&sid));
        assert!(!chroma.contains_key(&sid));
        assert!(!chunk_framing.contains_key(&sid));
        assert!(!audio.contains_key(&sid));
        assert!(!permissions.contains_key(&sid));
        assert!(!session_meta.contains_key(&sid));

        assert!(wire_caps.contains_key(&other));
    }

    fn ws_http_error(status: u16) -> tokio_tungstenite::tungstenite::Error {
        let resp = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(status)
            .body(None)
            .unwrap();
        tokio_tungstenite::tungstenite::Error::Http(Box::new(resp))
    }

    #[test]
    fn ws_dial_error_is_auth_rejection_classifies_only_401_and_403() {
        assert!(ws_dial_error_is_auth_rejection(&ws_http_error(401)));
        assert!(ws_dial_error_is_auth_rejection(&ws_http_error(403)));
        for non_auth in [302, 400, 404, 429, 500, 502, 503, 504] {
            assert!(
                !ws_dial_error_is_auth_rejection(&ws_http_error(non_auth)),
                "HTTP {non_auth} must not be treated as auth rejection"
            );
        }
        assert!(!ws_dial_error_is_auth_rejection(
            &tokio_tungstenite::tungstenite::Error::Io(std::io::Error::other("reset")),
        ));
    }

    #[tokio::test]
    async fn dial_plan_candidates_non_auth_http_falls_through_without_note_connected() {
        use meshharbor_node_core::management_path::Candidate;
        let entry: std::net::SocketAddr = "101.32.177.214:18443".parse().unwrap();

        // Non-auth HTTP errors (500/502/503/504) on Direct must NOT call note_connected and
        // must fall through to remaining entry candidates.
        for status in [500u16, 502, 503, 504] {
            let mut attempted = Vec::new();
            let mut noted = Vec::new();
            let res = dial_plan_candidates(
                "primary",
                vec![Candidate::Direct, Candidate::Entry(entry)],
                false,
                Duration::from_secs(5),
                |c| {
                    attempted.push(c);
                    async move {
                        match c {
                            Candidate::Direct => CandidateAttempt::Failed(ws_http_error(status)),
                            Candidate::Entry(_) => CandidateAttempt::Connected("entry-ok"),
                        }
                    }
                },
                |c, last_resort| noted.push((c, last_resort)),
            )
            .await;

            assert_eq!(res.unwrap().unwrap(), "entry-ok");
            assert_eq!(attempted, vec![Candidate::Direct, Candidate::Entry(entry)]);
            assert_eq!(noted, vec![(Candidate::Entry(entry), false)]);
        }

        // If Direct returns 502 and the fallback Entry times out, note_connected must still never
        // have been called for the failed Direct path.
        let mut attempted = Vec::new();
        let mut noted = Vec::new();
        let res: Result<Result<&str, _>, ()> = dial_plan_candidates(
            "primary",
            vec![Candidate::Direct, Candidate::Entry(entry)],
            false,
            Duration::from_secs(5),
            |c| {
                attempted.push(c);
                async move {
                    match c {
                        Candidate::Direct => CandidateAttempt::Failed(ws_http_error(502)),
                        Candidate::Entry(_) => CandidateAttempt::TimedOut,
                    }
                }
            },
            |c, last_resort| noted.push((c, last_resort)),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(attempted, vec![Candidate::Direct, Candidate::Entry(entry)]);
        assert!(noted.is_empty());

        // Auth rejections (401/403) still short-circuit the walk immediately as before.
        for auth_status in [401u16, 403] {
            let mut attempted = Vec::new();
            let mut noted = Vec::new();
            let res: Result<Result<&str, _>, ()> = dial_plan_candidates(
                "primary",
                vec![Candidate::Direct, Candidate::Entry(entry)],
                false,
                Duration::from_secs(5),
                |c| {
                    attempted.push(c);
                    async move { CandidateAttempt::Failed(ws_http_error(auth_status)) }
                },
                |c, last_resort| noted.push((c, last_resort)),
            )
            .await;
            let err = res.expect("not timeout").expect_err("auth error");
            assert!(
                matches!(
                    err,
                    tokio_tungstenite::tungstenite::Error::Http(ref r)
                        if r.status().as_u16() == auth_status
                ),
                "expected HTTP {auth_status}, got {err:?}"
            );
            assert_eq!(attempted, vec![Candidate::Direct]);
            assert_eq!(noted, vec![(Candidate::Direct, false)]);
        }

        // Non-auth HTTP 502 on an Entry in strict mode falls through to Direct as last resort.
        let mut attempted = Vec::new();
        let mut noted = Vec::new();
        let res = dial_plan_candidates(
            "primary",
            vec![Candidate::Entry(entry), Candidate::Direct],
            true,
            Duration::from_secs(5),
            |c| {
                attempted.push(c);
                async move {
                    match c {
                        Candidate::Entry(_) => CandidateAttempt::Failed(ws_http_error(502)),
                        Candidate::Direct => CandidateAttempt::Connected("direct-last-resort"),
                    }
                }
            },
            |c, last_resort| noted.push((c, last_resort)),
        )
        .await;
        assert_eq!(res.unwrap().unwrap(), "direct-last-resort");
        assert_eq!(attempted, vec![Candidate::Entry(entry), Candidate::Direct]);
        assert_eq!(noted, vec![(Candidate::Direct, true)]);
    }

    #[tokio::test(start_paused = true)]
    async fn direct_recovery_probe_false_to_true_retries_periodically_and_stops_on_entries_only() {
        use std::sync::atomic::AtomicUsize;

        let direct_back = Arc::new(tokio::sync::Notify::new());
        let trigger = Arc::new(tokio::sync::Notify::new());
        let direct_allowed = Arc::new(AtomicBool::new(false));
        let probe_answer = Arc::new(AtomicBool::new(false));
        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_done = Arc::new(tokio::sync::Notify::new());

        let task = AbortOnDrop(tokio::spawn(run_direct_recovery_probe(
            direct_back.clone(),
            trigger.clone(),
            {
                let direct_allowed = direct_allowed.clone();
                move || direct_allowed.load(Ordering::SeqCst).then_some(Duration::from_secs(120))
            },
            {
                let probe_calls = probe_calls.clone();
                let probe_answer = probe_answer.clone();
                let probe_done = probe_done.clone();
                move || {
                    let probe_calls = probe_calls.clone();
                    let probe_answer = probe_answer.clone();
                    let probe_done = probe_done.clone();
                    async move {
                        probe_calls.fetch_add(1, Ordering::SeqCst);
                        let ok = probe_answer.load(Ordering::SeqCst);
                        probe_done.notify_one();
                        ok
                    }
                }
            },
        )));

        // Started under `direct = false`: must stay parked with zero probes.
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 0);

        // Policy transitions `direct: false -> true`: immediate probe runs right away and fails.
        direct_allowed.store(true, Ordering::SeqCst);
        trigger.notify_one();
        probe_done.notified().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // Failed initial probe MUST arm periodic `direct_retry_after` (120 s) retries.
        tokio::time::advance(Duration::from_secs(119)).await;
        tokio::task::yield_now().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_secs(2)).await;
        probe_done.notified().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 2);

        tokio::time::advance(Duration::from_secs(120)).await;
        probe_done.notified().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 3);

        // Policy flips back to `entries_only` (`direct = false`): periodic probes must stop.
        direct_allowed.store(false, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 3);

        // Policy flips `false -> true` again and direct now answers: wakes this connection's
        // `direct_back` immediately.
        probe_answer.store(true, Ordering::SeqCst);
        direct_allowed.store(true, Ordering::SeqCst);
        trigger.notify_one();
        direct_back.notified().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 4);

        // Connection exit drops `AbortOnDrop` and cleanly stops any further retries.
        drop(task);
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        assert_eq!(probe_calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn direct_recovery_probe_aborts_in_flight_probe_on_connection_drop() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let direct_back_conn1 = Arc::new(tokio::sync::Notify::new());
        let direct_back_conn2 = Arc::new(tokio::sync::Notify::new());
        let trigger_conn1 = Arc::new(tokio::sync::Notify::new());
        let probe_started = Arc::new(tokio::sync::Notify::new());
        let probe_cancelled = Arc::new(AtomicBool::new(false));

        let task_conn1 = AbortOnDrop(tokio::spawn(run_direct_recovery_probe(
            direct_back_conn1.clone(),
            trigger_conn1.clone(),
            || Some(Duration::from_secs(120)),
            {
                let probe_started = probe_started.clone();
                let probe_cancelled = probe_cancelled.clone();
                move || {
                    let probe_started = probe_started.clone();
                    let probe_cancelled = probe_cancelled.clone();
                    async move {
                        let _cancel_guard = DropFlag(probe_cancelled);
                        probe_started.notify_one();
                        std::future::pending::<()>().await;
                        true
                    }
                }
            },
        )));

        // Kick off an in-flight slow probe on connection #1 and wait until it is mid-flight.
        trigger_conn1.notify_one();
        probe_started.notified().await;
        assert!(!probe_cancelled.load(Ordering::SeqCst));

        // Dropping connection #1's `AbortOnDrop` cancels the in-flight probe immediately and
        // never wakes either connection #1 or a replacement connection #2.
        drop(task_conn1);
        for _ in 0..8 {
            if probe_cancelled.load(Ordering::SeqCst) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            probe_cancelled.load(Ordering::SeqCst),
            "in-flight direct probe must be aborted when its connection exits"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), direct_back_conn1.notified())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), direct_back_conn2.notified())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rpc_cancel_dispatch_encodes_exact_job_id_and_fails_when_offline() {
        let encoded = encode_rpc_cancel_frame("job-abc-123", "gpu-box", true);
        let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["t"], "rc:rpc.cancel");
        assert_eq!(parsed["request_id"], "job-abc-123");
        assert_eq!(parsed["target"], "gpu-box");
        assert_eq!(parsed["force"], true);

        // When no signaling sink is registered, send_rpc_cancel fails cleanly.
        let (tx, mut rx) = mpsc::channel::<RpcCancelDispatch>(4);
        {
            let _guard = register_rpc_cancel_sink(tx);
            let recv_task = tokio::spawn(async move {
                let req = rx.recv().await.expect("cancel request received");
                assert_eq!(req.request_id, "job-abc-123");
                assert_eq!(req.target, "gpu-box");
                assert!(req.force);
                let _ = req.ack_tx.send(Ok(()));
            });
            send_rpc_cancel("job-abc-123".into(), "gpu-box".into(), true)
                .await
                .expect("dispatch succeeds when primary signaling sink is live");
            recv_task.await.unwrap();
        }
        // Guard drop clears sink cleanly so subsequent cancel returns explicit offline error.
        let offline_err = send_rpc_cancel("job-abc-123".into(), "gpu-box".into(), false)
            .await
            .expect_err("offline signaling must return error");
        assert!(offline_err.contains("offline"), "got: {offline_err}");
    }

    #[test]
    fn server_frame_attestation_superadmin_sovereignty_and_secondary_isolation() {
        // Ordinary secondary-org frame (no attestation) MUST remain blocked for VPN and account relay.
        let ordinary = extract_server_frame_attestation(
            r#"{"t":"rc:vpn.command","request_id":"r1","envelope":{"command_id":"c1"}}"#,
        );
        assert!(!ordinary.superadmin_override);
        assert!(ordinary.auth_basis.is_none());
        assert!(!ordinary.allow_contained);
        assert!(ordinary.allows_vpn_on_enrollment(true, false, false));
        assert!(!ordinary.allows_vpn_on_enrollment(false, false, false));
        assert!(ordinary.allows_account_relay_on_enrollment(true, false, false));
        assert!(!ordinary.allows_account_relay_on_enrollment(false, false, false));

        // Server-attested top-level superadmin_override unlocks secondary-org VPN control/panel frames
        // while still NOT unlocking unrelated account relay without auth_basis == "superadmin".
        let vpn_sa = extract_server_frame_attestation(
            r#"{"t":"rc:vpn.local_api_proxy.req","request_id":"r2","superadmin_override":true}"#,
        );
        assert!(vpn_sa.superadmin_override);
        assert!(vpn_sa.allows_vpn_on_enrollment(false, false, false));
        assert!(!vpn_sa.allows_account_relay_on_enrollment(false, false, false));

        // Envelope-nested superadmin_override on VpnCommand unlocks secondary-org VPN commands.
        let cmd_sa = extract_server_frame_attestation(
            r#"{"t":"rc:vpn.command","request_id":"r3","envelope":{"superadmin_override":true}}"#,
        );
        assert!(cmd_sa.allows_vpn_on_enrollment(false, false, false));

        // AccountClipboardSync & QuickDropSignal tagged with auth_basis=="superadmin" unlock secondary delivery.
        let clip_sa = extract_server_frame_attestation(
            r#"{"t":"rc:account.clipboard_sync","item":{"id":"i1","auth_basis":"superadmin"}}"#,
        );
        assert!(clip_sa.allows_account_relay_on_enrollment(false, false, false));

        let qd_share = extract_server_frame_attestation(
            r#"{"t":"rc:quick_drop.signal","payload":{"transfer_id":"t1","auth_basis":"share_grant"}}"#,
        );
        assert!(!qd_share.allows_account_relay_on_enrollment(false, false, false));

        // PublicIngressAccept server-attested allow_contained flag.
        let ingress_sa = extract_server_frame_attestation(
            r#"{"t":"rc:public_ingress.accept","stream_id":"s1","allow_contained":true}"#,
        );
        assert!(ingress_sa.allow_contained);

        // P1-R3-07: Retired or unenrolled hosts ALWAYS fail closed across VPN & account relay,
        // even on primary enrollments and even with superadmin_override / auth_basis=="superadmin"!
        assert!(!ordinary.allows_vpn_on_enrollment(true, true, false));
        assert!(!ordinary.allows_vpn_on_enrollment(true, false, true));
        assert!(!vpn_sa.allows_vpn_on_enrollment(true, true, false));
        assert!(!vpn_sa.allows_vpn_on_enrollment(false, true, false));
        assert!(!vpn_sa.allows_vpn_on_enrollment(false, false, true));
        assert!(!clip_sa.allows_account_relay_on_enrollment(true, true, false));
        assert!(!clip_sa.allows_account_relay_on_enrollment(false, true, false));
        assert!(!clip_sa.allows_account_relay_on_enrollment(false, false, true));

        // Lifecycle-aware OrgCtx dispatch predicates (authorize_vpn_command_frame,
        // authorize_account_relay_frame, resolve_vpn_for_frame).
        let superadmin_env = serde_json::json!({
            "command_id": "c-sa",
            "superadmin_override": true,
            "auth_basis": "superadmin"
        });
        let superadmin_relay = serde_json::json!({
            "id": "i-sa",
            "auth_basis": "superadmin"
        });
        let ordinary_body = serde_json::json!({ "id": "i-1" });

        let active_primary = OrgCtx::primary(crate::token_slot::TokenSlot::new("tok"));
        assert!(authorize_vpn_command_frame(
            &active_primary,
            &ordinary,
            &ordinary_body
        ));
        assert!(authorize_account_relay_frame(
            &active_primary,
            &ordinary,
            &ordinary_body
        ));

        let retired_flag = Arc::new(AtomicBool::new(true));
        let retired_primary = OrgCtx::primary(crate::token_slot::TokenSlot::new("tok"))
            .with_retired(Arc::clone(&retired_flag));
        assert!(!retired_primary.is_active_enrolled_host());
        assert!(resolve_vpn_for_frame(&retired_primary, &vpn_sa).is_none());
        assert!(!authorize_vpn_command_frame(
            &retired_primary,
            &cmd_sa,
            &superadmin_env
        ));
        assert!(!authorize_account_relay_frame(
            &retired_primary,
            &clip_sa,
            &superadmin_relay
        ));

        let unenrolled_primary =
            OrgCtx::primary(crate::token_slot::TokenSlot::new("tok")).unenrolled(true);
        assert!(!unenrolled_primary.is_active_enrolled_host());
        assert!(resolve_vpn_for_frame(&unenrolled_primary, &vpn_sa).is_none());
        assert!(!authorize_vpn_command_frame(
            &unenrolled_primary,
            &cmd_sa,
            &superadmin_env
        ));
        assert!(!authorize_account_relay_frame(
            &unenrolled_primary,
            &clip_sa,
            &superadmin_relay
        ));

        let active_secondary =
            OrgCtx::secondary("partner", crate::token_slot::TokenSlot::new("tok"));
        assert!(!authorize_vpn_command_frame(
            &active_secondary,
            &ordinary,
            &ordinary_body
        ));
        assert!(authorize_vpn_command_frame(
            &active_secondary,
            &cmd_sa,
            &superadmin_env
        ));
        assert!(!authorize_account_relay_frame(
            &active_secondary,
            &ordinary,
            &ordinary_body
        ));
        assert!(authorize_account_relay_frame(
            &active_secondary,
            &clip_sa,
            &superadmin_relay
        ));

        let retired_secondary =
            OrgCtx::secondary("partner", crate::token_slot::TokenSlot::new("tok"))
                .with_retired(retired_flag);
        assert!(!authorize_vpn_command_frame(
            &retired_secondary,
            &cmd_sa,
            &superadmin_env
        ));
        assert!(!authorize_account_relay_frame(
            &retired_secondary,
            &clip_sa,
            &superadmin_relay
        ));
    }

    #[tokio::test]
    async fn p1_r5_10_rc_quic_host_wired_into_org_ctx_and_rc_ready_consent_payloads() {
        let (ov_tx, ov_rx) = tokio::sync::watch::channel(tunnel_core::localapi::OverlayView {
            self_ip: Some("100.64.9.10".into()),
            ..Default::default()
        });
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let ctrl = crate::rc_quic_host::RcQuicHostListener::start_production(
            std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)),
            ov_rx,
            sd_rx,
        )
        .unwrap();
        let ctx = OrgCtx::primary(crate::token_slot::TokenSlot::new("tok"))
            .with_rc_quic_host(ctrl.clone());
        let quic = ctx.effective_rc_quic_host().expect("rc_quic_host attached");

        let sid = meshharbor_id::ObjectId::new();
        let (sig_tx, _sig_rx) = tokio::sync::mpsc::channel(4);
        let grant = quic.register_live_rc_session_with_context(
            crate::rc_quic_host::RcQuicSessionBridgeContext {
                session_id: sid,
                permissions: meshharbor_remote_control::permissions::Permissions::VIEW
                    | meshharbor_remote_control::permissions::Permissions::INPUT,
                controller_name: "Alice".into(),
                input_mode: Some(crate::input::arbiter::Mode::Free),
                silent_monitor: false,
                tenant_id: "tenant-1".into(),
                encoder_preference: crate::encode::EncoderPreference::Auto,
                signaling_outbound: Some(sig_tx),
            },
        );
        assert!(quic.is_session_registered(&sid.to_hex()));
        assert!(grant.quic_endpoint.starts_with("100.64.9.10:"));
        assert_eq!(grant.quic_cert_sha256.len(), 64);

        // Production outbound `rc:consent` carries additive QUIC fields while still deserializing
        // cleanly into `ClientMsg::Consent` (zero dead test-only helpers, zero breaking changes)!
        let consent = ClientMsg::Consent {
            session_id: sid,
            granted: true,
            reason: None,
        };
        let encoded = encode_msg_with_rc_quic_grant(&consent, &grant).unwrap();
        let parsed_val: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed_val["t"], "rc:consent");
        assert_eq!(parsed_val["quic_endpoint"], grant.quic_endpoint);
        assert_eq!(parsed_val["quic_cert_sha256"], grant.quic_cert_sha256);
        assert_eq!(parsed_val["quic_auth_token"], grant.quic_auth_token);
        let roundtrip: ClientMsg = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            roundtrip,
            ClientMsg::Consent {
                session_id,
                granted: true,
                ..
            } if session_id == sid
        ));

        quic.revoke_session(&sid.to_hex());
        assert!(!quic.is_session_registered(&sid.to_hex()));
        drop(ov_tx);
        let _ = sd_tx.send(true);
    }
}
