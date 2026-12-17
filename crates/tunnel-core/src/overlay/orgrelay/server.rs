// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-19 P2c — the org-relay server: one UDP socket that answers probes, runs
//! the authenticated bind, and forwards ciphertext between bound members.
//!
//! This is the first point in FR-19 where a relay carries traffic, so it is
//! also where the three hardening commitments from the spec land together:
//!
//! * **Shape first, rate-limit second, crypto last.** A datagram that is not
//!   org-relay shaped costs a header decode and nothing else; one that is
//!   shaped but over its source's budget costs a table lookup; only a datagram
//!   past both is allowed to cost a MAC. The order is the point — it is what
//!   keeps a flood from turning the cheap path into the expensive one.
//! * **One bad datagram costs one datagram.** [`RelayServer::handle`] is a pure
//!   function and it is called under `catch_unwind`, so a parser bug degrades
//!   the relay by one packet rather than ending the service. This daemon runs
//!   as SYSTEM on Windows and root under systemd, alongside remote desktop,
//!   tunnels and SSH; a panic on this socket must never reach them.
//! * **Every drop has a reason, and every reason has a counter with a reader.**
//!   [`RelayStats::snapshot`] is that reader. A counter without one is the
//!   FR-18 `dropped_stale` failure: an acceptance criterion nobody can
//!   evaluate.
//!
//! Sessions arrive **only** through [`RelayHandle`] — the server mints them and
//! (in P3) pushes them over the authenticated control WS. Nothing an inbound
//! packet can do creates one.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::bind::{BindRefusal, BindVerifier, CookieKey};
use super::responder::{ProbeGate, ProbeVerdict, ResponderCounts, ResponderStats};
use super::session::{DropReason, Inbound, RelayAction, Session, SessionTable};
use super::wire::{
    ControlFrame, OrgRelayHeader, is_org_relay_shaped, parse_burst_cap_probe, parse_burst_probe,
    parse_data,
};
pub use crate::overlay::sockbuf::{Grant as SockBufGrant, SockBufReport};
use crate::overlay::udp_batch::{
    self, BatchRecv, COMPACT_SLOTS_CONSTRAINED, COMPACT_SLOTS_DEFAULT, GSO_MAX_CAP,
    SEND_BATCH_MAX, SendDatagram,
};
pub use crate::overlay::udp_batch::{UdpSocketTelemetry, UdpSocketTelemetrySnapshot};

/// How often expired sessions are swept. Expiry is also checked on every
/// datagram, so this only bounds how long a *silent* dead session lingers.
pub const REAP_EVERY: Duration = Duration::from_secs(30);

/// Maximum UDP datagrams processed per turn before checking control commands
/// (session installs / revocations), side-channel frames, and expiry timers.
pub const FAIRNESS_BUDGET: usize = 64;

/// Maximum side-channel frames drained non-blockingly between UDP slices while
/// a large GRO batch is in flight.
const SIDE_FAIRNESS_SLICE: usize = 16;

/// Tune an org-relay UDP socket (`8 MiB` RX/TX normal, `256 KiB` constrained)
/// and return the kernel's effective `getsockopt` grants.
pub fn tune_relay_socket(sock: &tokio::net::UdpSocket) -> SockBufReport {
    crate::overlay::sockbuf::tune_relay_socket(sock, crate::env::is_constrained_memory_host())
}

/// Counters for everything the relay does and refuses. All cumulative since
/// start; readers DIFF two snapshots, they never judge an absolute.
#[derive(Debug, Default)]
pub struct RelayStats {
    /// The probe responder's own counters (answered / refused-by-reason).
    pub probe: ResponderStats,
    forwarded: AtomicU64,
    bound: AtomicU64,
    sessions_installed: AtomicU64,
    sessions_refused_cap: AtomicU64,
    sessions_revoked: AtomicU64,
    sessions_reaped: AtomicU64,
    refused_not_shaped: AtomicU64,
    refused_unknown_control: AtomicU64,
    refused_rate_limited: AtomicU64,
    drop_unknown_vni: AtomicU64,
    drop_unbound_source: AtomicU64,
    drop_not_yet_bound: AtomicU64,
    drop_session_expired: AtomicU64,
    drop_session_idle: AtomicU64,
    drop_bind_deadline: AtomicU64,
    drop_bad_tag1: AtomicU64,
    drop_bad_cookie: AtomicU64,
    drop_bad_tag2: AtomicU64,
    panics_caught: AtomicU64,
    /// Per-socket batched UDP I/O telemetry (RX/TX datagrams, GSO runs,
    /// GRO segments, partial sends, kernel RXQ overflows, errors).
    pub(crate) udp: UdpSocketTelemetry,
    #[cfg(feature = "path-trial-test-support")]
    rejected_data_fixture: std::sync::Mutex<Option<RejectedDataFixture>>,
}

#[cfg(feature = "path-trial-test-support")]
#[derive(Debug)]
struct RejectedDataFixture {
    source: SocketAddr,
    vni: u32,
    wg_len: usize,
    count: u64,
}

/// A plain snapshot — the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RelayCounts {
    pub probe: ResponderCounts,
    pub forwarded: u64,
    pub bound: u64,
    pub sessions_installed: u64,
    pub sessions_refused_cap: u64,
    pub sessions_revoked: u64,
    pub sessions_reaped: u64,
    pub refused_not_shaped: u64,
    pub refused_unknown_control: u64,
    pub refused_rate_limited: u64,
    pub drop_unknown_vni: u64,
    /// The open-proxy tripwire: data on a known VNI from a source that is not
    /// one of its two bound members. Nonzero means someone is *trying*.
    pub drop_unbound_source: u64,
    pub drop_not_yet_bound: u64,
    pub drop_session_expired: u64,
    pub drop_session_idle: u64,
    pub drop_bind_deadline: u64,
    pub drop_bad_tag1: u64,
    pub drop_bad_cookie: u64,
    pub drop_bad_tag2: u64,
    /// Handler panics survived. Every one is a bug; the relay is still up.
    pub panics_caught: u64,
}

impl RelayStats {
    /// Fixture-only observation; scoped to one source, VNI and WG data length.
    #[cfg(feature = "path-trial-test-support")]
    pub fn fixture_watch_rejected_data(&self, source: SocketAddr, vni: u32, wg_len: usize) {
        *self
            .rejected_data_fixture
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(RejectedDataFixture {
            source,
            vni,
            wg_len,
            count: 0,
        });
    }

    #[cfg(feature = "path-trial-test-support")]
    pub fn fixture_rejected_data_count(&self) -> u64 {
        self.rejected_data_fixture
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, |fixture| fixture.count)
    }

    /// Snapshot of per-socket batched UDP I/O telemetry.
    pub fn udp_telemetry(&self) -> UdpSocketTelemetrySnapshot {
        self.udp.snapshot()
    }

    pub fn snapshot(&self) -> RelayCounts {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        RelayCounts {
            probe: self.probe.snapshot(),
            forwarded: l(&self.forwarded),
            bound: l(&self.bound),
            sessions_installed: l(&self.sessions_installed),
            sessions_refused_cap: l(&self.sessions_refused_cap),
            sessions_revoked: l(&self.sessions_revoked),
            sessions_reaped: l(&self.sessions_reaped),
            refused_not_shaped: l(&self.refused_not_shaped),
            refused_unknown_control: l(&self.refused_unknown_control),
            refused_rate_limited: l(&self.refused_rate_limited),
            drop_unknown_vni: l(&self.drop_unknown_vni),
            drop_unbound_source: l(&self.drop_unbound_source),
            drop_not_yet_bound: l(&self.drop_not_yet_bound),
            drop_session_expired: l(&self.drop_session_expired),
            drop_session_idle: l(&self.drop_session_idle),
            drop_bind_deadline: l(&self.drop_bind_deadline),
            drop_bad_tag1: l(&self.drop_bad_tag1),
            drop_bad_cookie: l(&self.drop_bad_cookie),
            drop_bad_tag2: l(&self.drop_bad_tag2),
            panics_caught: l(&self.panics_caught),
        }
    }

    fn record_drop(&self, r: DropReason) {
        let c = match r {
            DropReason::UnknownVni => &self.drop_unknown_vni,
            DropReason::UnboundSource => &self.drop_unbound_source,
            DropReason::NotYetBound => &self.drop_not_yet_bound,
            DropReason::SessionExpired => &self.drop_session_expired,
            DropReason::SessionIdle => &self.drop_session_idle,
            DropReason::BindDeadlinePassed => &self.drop_bind_deadline,
            DropReason::Bind(BindRefusal::BadTag1) => &self.drop_bad_tag1,
            DropReason::Bind(BindRefusal::BadCookie) => &self.drop_bad_cookie,
            DropReason::Bind(BindRefusal::BadTag2) => &self.drop_bad_tag2,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// The only way a session enters or leaves a running relay.
pub enum RelayCommand {
    /// Boxed: a Session is ~250 bytes and Revoke is small, so clippy is right that
    /// every queued Revoke should not pay for the larger variant.
    Install(Box<Session>),
    Revoke {
        vni: u32,
        generation: u64,
    },
}

/// A cloneable handle to a running [`RelayServer`]. P3 holds one per relay and
/// drives it from the control-WS mint/revoke messages.
#[derive(Clone)]
pub struct RelayHandle {
    tx: mpsc::UnboundedSender<RelayCommand>,
}

impl RelayHandle {
    /// `false` if the server has stopped.
    pub fn install(&self, s: Session) -> bool {
        self.tx.send(RelayCommand::Install(Box::new(s))).is_ok()
    }

    pub fn revoke(&self, vni: u32, generation: u64) -> bool {
        self.tx
            .send(RelayCommand::Revoke { vni, generation })
            .is_ok()
    }
}

/// FR-142 — the source address a relay gives a member that reached it over a
/// side channel (the member's `/derp` socket) rather than UDP: a stable IPv6
/// address in `100::/64`, the discard-only prefix (RFC 6666), derived from
/// the member's pubkey and the session's VNI.
///
/// The relay's UDP socket is IPv4-only, so no datagram it receives can carry
/// such a source: a side address cannot be forged from the network, and a
/// forward to one can only leave by the side channel. Per (member, VNI), like
/// the UDP path's socket per session, so the per-source control budget is
/// what one UDP session would have had.
pub fn side_addr(member: &[u8; 32], vni: u32) -> SocketAddr {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"meshharbor/fr142/side-addr/v1");
    h.update(member);
    h.update(vni.to_be_bytes());
    let d = h.finalize();
    let seg = |i: usize| u16::from_be_bytes([d[i], d[i + 1]]);
    let ip = std::net::Ipv6Addr::new(0x0100, 0, 0, 0, seg(0), seg(2), seg(4), seg(6));
    SocketAddr::new(std::net::IpAddr::V6(ip), seg(8) | 0x8000)
}

/// FR-142 — is `a` a side-channel member address ([`side_addr`])?
pub fn is_side_addr(a: &SocketAddr) -> bool {
    matches!(a.ip(), std::net::IpAddr::V6(v6) if v6.segments()[..4] == [0x0100, 0, 0, 0])
}

/// FR-142 — frames a relay takes from, and puts back on, a side channel:
/// `(side address, whole org-relay frame)`.
pub type SideFrame = (SocketAddr, Vec<u8>);

/// Something to put on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

/// Outcome of deciding a single inbound datagram without forcing a heap copy
/// on immediate verbatim data forwards.
enum HandleOutcome {
    None,
    /// Forward the exact inbound slice verbatim to `to` (zero heap allocation).
    ForwardVerbatim { to: SocketAddr },
    /// Owned reply frame (challenge, probe echo, burst echo).
    Owned(Outbound),
}

/// Zero-alloc borrowed descriptor pointing directly into the active
/// [`BatchRecv`] receive arena. Must ALWAYS be flushed before the batch arena
/// is recycled by the next `recv` call.
#[derive(Debug, Clone, Copy)]
struct ForwardRef {
    slot: usize,
    offset: usize,
    len: usize,
    dst: SocketAddr,
}

/// Cursor tracking unread datagrams inside the current [`BatchRecv`] arena so
/// we enforce [`FAIRNESS_BUDGET`] per turn across multi-slot / GRO batches.
#[derive(Debug, Default, Clone, Copy)]
struct PendingBatch {
    msgs: usize,
    slot: usize,
    offset: usize,
}

impl PendingBatch {
    fn has_more(&self) -> bool {
        self.slot < self.msgs
    }

    fn reset(&mut self, msgs: usize) {
        self.msgs = msgs;
        self.slot = 0;
        self.offset = 0;
    }

    /// Pop the next individual datagram `(src, slot, offset, len)` from `batch`,
    /// decomposing GRO super-packets along `stride`.
    fn next_datagram(&mut self, batch: &BatchRecv) -> Option<(SocketAddr, usize, usize, usize)> {
        while self.slot < self.msgs {
            let (src, total_len, stride) = batch.msg_meta(self.slot);
            if self.offset >= total_len {
                self.slot += 1;
                self.offset = 0;
                continue;
            }
            let slot = self.slot;
            let offset = self.offset;
            let end = (offset + stride).min(total_len);
            let len = end - offset;
            self.offset = end;
            if self.offset >= total_len {
                self.slot += 1;
                self.offset = 0;
            }
            return Some((src, slot, offset, len));
        }
        None
    }
}

pub struct RelayServer {
    gate: ProbeGate,
    sessions: SessionTable,
    stats: Arc<RelayStats>,
    cmd_rx: Option<mpsc::UnboundedReceiver<RelayCommand>>,
    /// FR-142 — frames from members on a side channel ([`side_addr`]
    /// sources), and where frames for such members go. Both `None` unless the
    /// host wires one ([`Self::with_side_channel`]).
    side_in: Option<mpsc::Receiver<SideFrame>>,
    side_out: Option<mpsc::Sender<SideFrame>>,
    /// Set when the caller already tuned the listener socket at bind time.
    pre_tuned_socket: bool,
    /// Test-only: make `handle` panic on this VNI, so `catch_unwind` is
    /// verified rather than assumed.
    #[cfg(test)]
    panic_on_vni: Option<u32>,
}

impl RelayServer {
    pub fn new(cookie_key: CookieKey, stats: Arc<RelayStats>) -> (Self, RelayHandle) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                gate: ProbeGate::new(),
                sessions: SessionTable::new(BindVerifier::new(cookie_key, None)),
                stats,
                cmd_rx: Some(rx),
                side_in: None,
                side_out: None,
                pre_tuned_socket: false,
                #[cfg(test)]
                panic_on_vni: None,
            },
            RelayHandle { tx },
        )
    }

    /// Mark that the caller already ran [`tune_relay_socket`] on the bound
    /// listener socket before calling [`Self::serve`].
    pub fn with_pre_tuned_socket(mut self) -> Self {
        self.pre_tuned_socket = true;
        self
    }

    /// FR-142 — also serve members whose frames arrive on `side_in` from a
    /// [`side_addr`] source; frames for such a member are put on `side_out`
    /// (never blocking the relay: a full queue drops, like UDP).
    pub fn with_side_channel(
        mut self,
        side_in: mpsc::Receiver<SideFrame>,
        side_out: mpsc::Sender<SideFrame>,
    ) -> Self {
        self.side_in = Some(side_in);
        self.side_out = Some(side_out);
        self
    }

    pub fn sessions_active(&self) -> usize {
        self.sessions.len()
    }

    pub fn apply(&mut self, cmd: RelayCommand) {
        match cmd {
            RelayCommand::Install(s) => match self.sessions.insert(*s) {
                Ok(()) => {
                    self.stats
                        .sessions_installed
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    self.stats
                        .sessions_refused_cap
                        .fetch_add(1, Ordering::Relaxed);
                }
            },
            RelayCommand::Revoke { vni, generation } => {
                if self.sessions.revoke(vni, generation) {
                    self.stats.sessions_revoked.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn reap(&mut self, now: Instant) {
        let n = self.sessions.reap(now) as u64;
        if n > 0 {
            self.stats.sessions_reaped.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// The source budget for a Bind or Answer on `vni`.
    ///
    /// Only a source that is a stranger to a LIVE session draws from the
    /// shared [`ProbeGate`] table. The other two cases never reach a MAC from
    /// an unauthenticated party, so charging them would protect nothing:
    ///
    /// * no live session — [`SessionTable::decide`] drops the frame on the
    ///   VNI lookup or the deadline check, before any MAC;
    /// * a bound member re-binding from the address it holds — the idle
    ///   re-bind and every liveness round of its carrier. A spoofer of that
    ///   address gets exactly what spoofing a data frame gets it (one hash
    ///   probe, one same-size reply to the real member), with no table entry.
    ///
    /// Field, 2026-11-17 (po0-gz, ~210 member sockets): bound members' in-band
    /// re-binds shared the 64-entry table with everyone else, filled it, and
    /// 57k binds were refused in five hours. A member reads an unanswered
    /// liveness bind as a dead relay, so each refusal tore down a healthy
    /// carrier and sent the pair back through the server's re-mint — the
    /// one-way and flapping cross-zone pairs of that day.
    fn admit_control(&mut self, vni: u32, src: SocketAddr, now: Instant) -> bool {
        match self.sessions.standing(vni, &src, now) {
            None | Some(true) => true,
            Some(false) => self.gate.admit(src, now),
        }
    }

    /// The whole per-datagram decision. Pure: no I/O, no clock of its own.
    pub fn handle(&mut self, src: SocketAddr, pkt: &[u8], now: Instant) -> Option<Outbound> {
        match self.handle_inner(src, pkt, now) {
            HandleOutcome::None => None,
            HandleOutcome::ForwardVerbatim { to } => Some(Outbound {
                to,
                bytes: pkt.to_vec(),
            }),
            HandleOutcome::Owned(o) => Some(o),
        }
    }

    /// Zero-alloc core of [`Self::handle`]: data forwards return
    /// [`HandleOutcome::ForwardVerbatim`] so the batch server can send
    /// straight out of the receive arena without copying `pkt` onto the heap.
    fn handle_inner(&mut self, src: SocketAddr, pkt: &[u8], now: Instant) -> HandleOutcome {
        // 1. Shape. Costs a header decode; refuses everything that is not ours
        //    before any table is consulted.
        if !is_org_relay_shaped(pkt) {
            self.stats
                .refused_not_shaped
                .fetch_add(1, Ordering::Relaxed);
            return HandleOutcome::None;
        }
        let hdr = OrgRelayHeader::decode(pkt).expect("shaped implies decodable");

        #[cfg(test)]
        if self.panic_on_vni == Some(hdr.vni) {
            panic!("test-induced handler panic on vni {}", hdr.vni);
        }

        if hdr.control {
            if parse_burst_cap_probe(pkt).is_some() || parse_burst_probe(pkt).is_some() {
                // Burst capability pings (64B) and MTU burst probes (1200B)
                // use the gate's dedicated bounded burst budget and echo
                // verbatim (strict <=1.0x anti-amplification).
                let v = self.gate.classify(src, pkt, now);
                self.stats.probe.record(&v);
                return match v {
                    ProbeVerdict::Answer(bytes) => HandleOutcome::Owned(Outbound { to: src, bytes }),
                    _ => HandleOutcome::None,
                };
            }
            let Some((vni, frame)) = ControlFrame::decode(pkt) else {
                self.stats
                    .refused_unknown_control
                    .fetch_add(1, Ordering::Relaxed);
                return HandleOutcome::None;
            };
            match frame {
                ControlFrame::Probe { .. } => {
                    // The gate does shape + length + rate limit itself.
                    let v = self.gate.classify(src, pkt, now);
                    self.stats.probe.record(&v);
                    match v {
                        ProbeVerdict::Answer(bytes) => {
                            HandleOutcome::Owned(Outbound { to: src, bytes })
                        }
                        _ => HandleOutcome::None,
                    }
                }
                ControlFrame::Bind { nonce, tag1 } => {
                    // 2. Rate limit, BEFORE the MAC: a bind costs a MAC only if
                    //    the source still has budget.
                    if !self.admit_control(vni, src, now) {
                        self.stats
                            .refused_rate_limited
                            .fetch_add(1, Ordering::Relaxed);
                        return HandleOutcome::None;
                    }
                    match self
                        .sessions
                        .decide(vni, src, Inbound::Bind { nonce, tag1 }, now)
                    {
                        RelayAction::Challenge(cookie) => HandleOutcome::Owned(Outbound {
                            to: src,
                            bytes: ControlFrame::Challenge { nonce, cookie }
                                .encode(vni)
                                .to_vec(),
                        }),
                        RelayAction::Drop(r) => {
                            self.stats.record_drop(r);
                            HandleOutcome::None
                        }
                        RelayAction::Bound | RelayAction::Forward { .. } => HandleOutcome::None,
                    }
                }
                ControlFrame::Answer {
                    nonce,
                    cookie,
                    tag2,
                } => {
                    if !self.admit_control(vni, src, now) {
                        self.stats
                            .refused_rate_limited
                            .fetch_add(1, Ordering::Relaxed);
                        return HandleOutcome::None;
                    }
                    match self.sessions.decide(
                        vni,
                        src,
                        Inbound::Answer {
                            nonce,
                            cookie,
                            tag2,
                        },
                        now,
                    ) {
                        RelayAction::Bound => {
                            self.stats.bound.fetch_add(1, Ordering::Relaxed);
                            HandleOutcome::None
                        }
                        RelayAction::Drop(r) => {
                            self.stats.record_drop(r);
                            HandleOutcome::None
                        }
                        RelayAction::Challenge(_) | RelayAction::Forward { .. } => {
                            HandleOutcome::None
                        }
                    }
                }
                // A relay issues challenges; it never receives one. Anything
                // sending us one is confused or probing, and is counted as
                // such rather than silently ignored.
                ControlFrame::Challenge { .. } => {
                    self.stats
                        .refused_unknown_control
                        .fetch_add(1, Ordering::Relaxed);
                    HandleOutcome::None
                }
            }
        } else {
            let Some((vni, payload)) = parse_data(pkt) else {
                self.stats
                    .refused_not_shaped
                    .fetch_add(1, Ordering::Relaxed);
                return HandleOutcome::None;
            };
            // No rate limit on data: the lookup is a hash probe, and a data
            // frame from an unbound source is dropped BY the lookup. Limiting
            // here would let a flooder starve a bound member's real traffic.
            match self.sessions.decide(vni, src, Inbound::Data(payload), now) {
                RelayAction::Forward { to } => {
                    self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
                    // The WHOLE frame, verbatim. The relay never re-frames, so
                    // it can never emit more than it received.
                    HandleOutcome::ForwardVerbatim { to }
                }
                RelayAction::Drop(r) => {
                    #[cfg(feature = "path-trial-test-support")]
                    if r == DropReason::UnknownVni
                        && let Some(fixture) = self
                            .stats
                            .rejected_data_fixture
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_mut()
                        && fixture.source == src
                        && fixture.vni == vni
                        && fixture.wg_len == payload.len()
                        && payload.starts_with(&[4, 0, 0, 0])
                    {
                        fixture.count = fixture.count.saturating_add(1);
                    }
                    self.stats.record_drop(r);
                    HandleOutcome::None
                }
                RelayAction::Challenge(_) | RelayAction::Bound => HandleOutcome::None,
            }
        }
    }

    /// [`Self::handle_inner`] under `catch_unwind`: one bad frame costs one frame.
    fn handle_inner_guarded(&mut self, src: SocketAddr, pkt: &[u8], now: Instant) -> HandleOutcome {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.handle_inner(src, pkt, now)
        })) {
            Ok(out) => out,
            Err(_) => {
                let n_panics = self.stats.panics_caught.fetch_add(1, Ordering::Relaxed) + 1;
                // Every one is a bug worth a report; a flood of them is not
                // worth a flood of log lines.
                if n_panics <= 10 || n_panics.is_multiple_of(1000) {
                    tracing::error!(%src, len = pkt.len(), n_panics,
                        "org-relay: handler PANICKED on a datagram -- caught, the relay \
                         keeps serving. This is a parser bug: report it with the len.");
                }
                HandleOutcome::None
            }
        }
    }

    /// Process one side-channel frame without blocking the UDP loop.
    fn handle_side_frame(
        &mut self,
        sock: &tokio::net::UdpSocket,
        side_out: Option<&mpsc::Sender<SideFrame>>,
        src: SocketAddr,
        frame: Vec<u8>,
        now: Instant,
        max_len: usize,
    ) {
        if !is_side_addr(&src) || frame.len() > max_len {
            self.stats
                .refused_not_shaped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        match self.handle_inner_guarded(src, &frame, now) {
            HandleOutcome::None => {}
            HandleOutcome::ForwardVerbatim { to } => {
                emit_nonblocking(sock, side_out, to, frame, &self.stats.udp);
            }
            HandleOutcome::Owned(o) => {
                emit_nonblocking(sock, side_out, o.to, o.bytes, &self.stats.udp);
            }
        }
    }

    /// Own `sock` and serve until it dies.
    ///
    /// Bounded batched pipeline:
    /// - Tunes socket RX/TX buffers (`8 MiB` normal, `256 KiB` constrained)
    ///   and logs effective kernel `getsockopt` grants.
    /// - Receives via [`BatchRecv::new_gro`] (or [`BatchRecv::new_compact`]`(8)`
    ///   when constrained), decomposing GRO super-packets into individual
    ///   datagrams and validating every frame identically to [`Self::handle`].
    /// - Collects immediate data forwards as zero-alloc [`ForwardRef`]s
    ///   referencing the receive arena and flushes them via `UDP_SEGMENT` GSO /
    ///   `sendmmsg` BEFORE recycling the arena.
    /// - Enforces [`FAIRNESS_BUDGET`] (64 datagrams per turn) before draining
    ///   control commands (installs / revocations), side-channel traffic, and
    ///   expiry timers.
    pub async fn serve(mut self, sock: Arc<tokio::net::UdpSocket>) {
        let local = sock.local_addr().ok();
        let constrained = crate::env::is_constrained_memory_host();
        if !self.pre_tuned_socket {
            let report = crate::overlay::sockbuf::tune_relay_socket(&sock, constrained);
            tracing::info!(
                ?local,
                requested = report.requested,
                effective_recv = report.effective_recv,
                effective_send = report.effective_send,
                recv_how = ?report.recv_how,
                send_how = ?report.send_how,
                rxq_ovfl = report.rxq_ovfl_enabled,
                "org-relay server listening (probes, authenticated bind, batched forwarding; a \
                 successful bind does NOT prove reachability -- a DNAT can eat this port \
                 upstream of the socket)"
            );
        } else {
            tracing::info!(
                ?local,
                "org-relay server listening (probes, authenticated bind, batched forwarding; a \
                 successful bind does NOT prove reachability -- a DNAT can eat this port \
                 upstream of the socket)"
            );
        }

        let mut batch = if constrained {
            BatchRecv::new_compact(&sock, COMPACT_SLOTS_CONSTRAINED)
        } else {
            BatchRecv::new_gro(&sock)
                .or_else(|_| BatchRecv::new_compact(&sock, COMPACT_SLOTS_DEFAULT))
        }
        .expect("BatchRecv allocation cannot fail");

        let mut cmd_rx = self.cmd_rx.take().expect("serve is called once");
        let mut cmd_open = true;
        let mut side_in = self.side_in.take();
        let side_out = self.side_out.clone();
        const READ_BUF: usize = 2048;
        const MAX_CONSECUTIVE_ERRORS: u32 = 64;

        let mut consecutive_errors: u32 = 0;
        let mut reaper = tokio::time::interval(REAP_EVERY);
        reaper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut next_reap = Instant::now() + REAP_EVERY;

        let mut pending = PendingBatch::default();
        let mut forwards: Vec<ForwardRef> = Vec::with_capacity(FAIRNESS_BUDGET);
        let mut ctrl_replies: Vec<Outbound> = Vec::with_capacity(16);
        let mut gso_scratch: Option<Vec<u8>> =
            (!constrained).then(|| Vec::with_capacity(64 * 1024));

        loop {
            if !pending.has_more() {
                tokio::select! {
                    r = batch.recv_with_telemetry(&sock, Some(&self.stats.udp)) => {
                        match r {
                            Ok(msgs) => {
                                consecutive_errors = 0;
                                pending.reset(msgs);
                            }
                            Err(e) => {
                                consecutive_errors += 1;
                                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                                    tracing::warn!(?local, error = %e, consecutive_errors,
                                        "org-relay server giving up: the socket keeps failing");
                                    return;
                                }
                                tracing::debug!(?local, error = %e, "org-relay recv error (transient)");
                                continue;
                            }
                        }
                    }
                    side = recv_side(&mut side_in) => {
                        match side {
                            Some((src, frame)) => {
                                self.handle_side_frame(&sock, side_out.as_ref(), src, frame, Instant::now(), READ_BUF);
                            }
                            None => side_in = None,
                        }
                        continue;
                    }
                    cmd = recv_cmd(&mut cmd_rx, cmd_open) => {
                        match cmd {
                            Some(cmd) => self.apply(cmd),
                            None => cmd_open = false,
                        }
                        continue;
                    }
                    _ = reaper.tick() => {
                        let now = Instant::now();
                        self.reap(now);
                        next_reap = now + REAP_EVERY;
                        continue;
                    }
                }
            }

            // Fairness checkpoint BEFORE every slice of up to FAIRNESS_BUDGET
            // datagrams: control commands (especially revocations!), expiry
            // reaping, and side-channel frames are never starved by heavy UDP
            // bursts or large GRO batches.
            if cmd_open {
                loop {
                    match cmd_rx.try_recv() {
                        Ok(cmd) => self.apply(cmd),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            cmd_open = false;
                            break;
                        }
                    }
                }
            }

            let now = Instant::now();
            if now >= next_reap {
                self.reap(now);
                next_reap = now + REAP_EVERY;
            }

            if let Some(rx) = side_in.as_mut() {
                let mut side_closed = false;
                for _ in 0..SIDE_FAIRNESS_SLICE {
                    match rx.try_recv() {
                        Ok((src, frame)) => {
                            self.handle_side_frame(
                                &sock,
                                side_out.as_ref(),
                                src,
                                frame,
                                now,
                                READ_BUF,
                            );
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            side_closed = true;
                            break;
                        }
                    }
                }
                if side_closed {
                    side_in = None;
                }
            }

            forwards.clear();
            ctrl_replies.clear();
            let mut processed = 0usize;
            while processed < FAIRNESS_BUDGET {
                let Some((src, slot, offset, len)) = pending.next_datagram(&batch) else {
                    break;
                };
                processed += 1;
                // A UDP datagram never carries a side source (the socket
                // is IPv4); the check keeps that structural, not assumed.
                if is_side_addr(&src) {
                    continue;
                }
                if len > READ_BUF {
                    self.stats
                        .refused_not_shaped
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let pkt = batch.slot_slice(slot, offset, len);
                match self.handle_inner_guarded(src, pkt, now) {
                    HandleOutcome::None => {}
                    HandleOutcome::ForwardVerbatim { to } => {
                        if is_side_addr(&to) {
                            if let Some(tx) = side_out.as_ref() {
                                let _ = tx.try_send((to, pkt.to_vec()));
                            }
                        } else {
                            forwards.push(ForwardRef {
                                slot,
                                offset,
                                len,
                                dst: to,
                            });
                        }
                    }
                    HandleOutcome::Owned(o) => {
                        if is_side_addr(&o.to) {
                            if let Some(tx) = side_out.as_ref() {
                                let _ = tx.try_send((o.to, o.bytes));
                            }
                        } else {
                            ctrl_replies.push(o);
                        }
                    }
                }
            }

            if !ctrl_replies.is_empty() {
                flush_owned(&sock, &ctrl_replies, &self.stats.udp).await;
                ctrl_replies.clear();
            }
            if !forwards.is_empty() {
                flush_forwards(
                    &sock,
                    &batch,
                    &forwards,
                    gso_scratch.as_mut(),
                    &self.stats.udp,
                )
                .await;
                forwards.clear();
            }

            // If more datagrams remain in the current receive arena, yield so
            // sibling tasks (control WS, DERP bridge, timers) run fairly.
            if pending.has_more() {
                tokio::task::yield_now().await;
            }
        }
    }
}

/// Non-blocking emit for side-channel-originated frames: never stalls the UDP
/// relay loop when one peer's socket or side queue is backpressured.
fn emit_nonblocking(
    sock: &tokio::net::UdpSocket,
    side_out: Option<&mpsc::Sender<SideFrame>>,
    to: SocketAddr,
    bytes: Vec<u8>,
    telemetry: &UdpSocketTelemetry,
) {
    if is_side_addr(&to) {
        if let Some(tx) = side_out {
            let _ = tx.try_send((to, bytes));
        }
        return;
    }
    match sock.try_send_to(&bytes, to) {
        Ok(_) => telemetry.record_tx(1),
        Err(e) => {
            telemetry.record_error();
            tracing::debug!(%to, error = %e, "org-relay nonblocking send failed");
        }
    }
}

/// Flush owned control replies (Challenges, Probe/Burst echoes) via `sendmmsg`.
async fn flush_owned(
    sock: &tokio::net::UdpSocket,
    replies: &[Outbound],
    telemetry: &UdpSocketTelemetry,
) {
    let mut batch = [SendDatagram {
        dst: SocketAddr::from(([0, 0, 0, 0], 0)),
        payload: &[],
    }; SEND_BATCH_MAX];
    for chunk in replies.chunks(SEND_BATCH_MAX) {
        for (slot, o) in batch.iter_mut().zip(chunk.iter()) {
            *slot = SendDatagram {
                dst: o.to,
                payload: &o.bytes,
            };
        }
        udp_batch::send_batch_mmsg_best_effort(sock, &batch[..chunk.len()], Some(telemetry)).await;
    }
}

/// Flush zero-alloc borrowed [`ForwardRef`]s referencing `batch` BEFORE `batch`
/// is recycled:
/// - Same-destination equal-length runs (final segment may be shorter) emit as
///   one Linux `UDP_SEGMENT` GSO `sendmsg` (zero-copy directly out of `batch`
///   when contiguous inside a GRO slot, or packed into the reusable
///   `gso_scratch` arena when spread across slots), with automatic fallback to
///   `sendmmsg` on `EIO`/`EINVAL`/`EMSGSIZE`.
/// - All remaining / mixed-destination / mixed-length forwards flush together
///   in zero-copy `sendmmsg` batches while strictly preserving FIFO order.
async fn flush_forwards(
    sock: &tokio::net::UdpSocket,
    batch: &BatchRecv,
    forwards: &[ForwardRef],
    mut gso_scratch: Option<&mut Vec<u8>>,
    telemetry: &UdpSocketTelemetry,
) {
    let max_gso = if forwards.len() >= 2 {
        udp_batch::gso_cap_for_batch(GSO_MAX_CAP)
    } else {
        1
    };
    let mut mmsg_buf = [SendDatagram {
        dst: SocketAddr::from(([0, 0, 0, 0], 0)),
        payload: &[],
    }; SEND_BATCH_MAX];
    let mut mmsg_len = 0usize;

    let mut i = 0usize;
    while i < forwards.len() {
        let first = forwards[i];
        if max_gso >= 2 && first.len > 0 && i + 1 < forwards.len() {
            let seg = first.len;
            let cap = max_gso.min((u16::MAX as usize - 512) / seg).max(1);
            let mut j = i + 1;
            while j < forwards.len()
                && (j - i) < cap
                && forwards[j].dst == first.dst
                && forwards[j].len > 0
                && forwards[j].len <= seg
            {
                let last = forwards[j].len < seg;
                j += 1;
                if last {
                    break;
                }
            }
            if j - i >= 2 {
                let run = &forwards[i..j];
                let contiguous = run
                    .windows(2)
                    .all(|w| w[0].slot == w[1].slot && w[0].offset + w[0].len == w[1].offset);
                if contiguous || gso_scratch.is_some() {
                    if mmsg_len > 0 {
                        udp_batch::send_batch_mmsg_best_effort(
                            sock,
                            &mmsg_buf[..mmsg_len],
                            Some(telemetry),
                        )
                        .await;
                        mmsg_len = 0;
                    }
                    let gso_res = if contiguous {
                        let total_len =
                            run[run.len() - 1].offset + run[run.len() - 1].len - first.offset;
                        let run_bytes = batch.slot_slice(first.slot, first.offset, total_len);
                        udp_batch::send_segments(sock, first.dst, run_bytes, seg).await
                    } else {
                        let scratch = gso_scratch.as_deref_mut().expect("checked above");
                        scratch.clear();
                        for f in run {
                            scratch.extend_from_slice(batch.slot_slice(f.slot, f.offset, f.len));
                        }
                        udp_batch::send_segments(sock, first.dst, scratch, seg).await
                    };
                    match gso_res {
                        Ok(()) => {
                            telemetry.record_gso_run(run.len() as u64);
                        }
                        Err(_) => {
                            telemetry.record_error();
                            // Automatic fallback to zero-copy sendmmsg for the
                            // exact original datagrams so nothing is dropped.
                            let mut fb = [SendDatagram {
                                dst: first.dst,
                                payload: &[],
                            }; SEND_BATCH_MAX];
                            for (slot, f) in fb.iter_mut().zip(run.iter()) {
                                *slot = SendDatagram {
                                    dst: f.dst,
                                    payload: batch.slot_slice(f.slot, f.offset, f.len),
                                };
                            }
                            udp_batch::send_batch_mmsg_best_effort(
                                sock,
                                &fb[..run.len()],
                                Some(telemetry),
                            )
                            .await;
                        }
                    }
                    i = j;
                    continue;
                }
            }
        }

        mmsg_buf[mmsg_len] = SendDatagram {
            dst: first.dst,
            payload: batch.slot_slice(first.slot, first.offset, first.len),
        };
        mmsg_len += 1;
        if mmsg_len == SEND_BATCH_MAX {
            udp_batch::send_batch_mmsg_best_effort(sock, &mmsg_buf[..mmsg_len], Some(telemetry))
                .await;
            mmsg_len = 0;
        }
        i += 1;
    }

    if mmsg_len > 0 {
        udp_batch::send_batch_mmsg_best_effort(sock, &mmsg_buf[..mmsg_len], Some(telemetry)).await;
    }
}

/// The next control command, or never once all handles have been dropped.
async fn recv_cmd(rx: &mut mpsc::UnboundedReceiver<RelayCommand>, open: bool) -> Option<RelayCommand> {
    if open {
        rx.recv().await
    } else {
        std::future::pending().await
    }
}

/// The next side frame, or never when there is no side channel (or it closed).
async fn recv_side(rx: &mut Option<mpsc::Receiver<SideFrame>>) -> Option<SideFrame> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::orgrelay::bind::{BindSecret, Nonce, tag1, tag2};
    use crate::overlay::orgrelay::session::{IDLE_REFRESH, Member};
    use crate::overlay::orgrelay::wire::{build_data, build_probe, parse_data};
    use tokio::net::UdpSocket;
    use tokio::time::{Duration as TDuration, timeout};

    const VNI: u32 = 0x0042_4242;
    const N: Nonce = [0x33; 16];

    fn session(now: Instant) -> Session {
        Session {
            vni: VNI,
            generation: 1,
            members: [
                Member {
                    wg_public: [0xA; 32],
                    secret: BindSecret::from_bytes([0xA1; 32]),
                },
                Member {
                    wg_public: [0xB; 32],
                    secret: BindSecret::from_bytes([0xB1; 32]),
                },
            ],
            bound: [None, None],
            max_lifetime: now + Duration::from_secs(3600),
            idle_deadline: now + IDLE_REFRESH,
            bind_deadline: now + Duration::from_secs(30),
        }
    }

    #[cfg(feature = "path-trial-test-support")]
    #[test]
    fn rejected_data_fixture_is_scoped_and_requires_unknown_vni() {
        let now = Instant::now();
        let stats = Arc::new(RelayStats::default());
        let (mut server, _) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        let source: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let mut data = vec![0u8; 48];
        data[0] = 4;
        stats.fixture_watch_rejected_data(source, VNI, data.len());
        assert!(
            server
                .handle(source, &build_data(VNI, &data), now)
                .is_none()
        );
        assert_eq!(stats.fixture_rejected_data_count(), 1);
        server.handle(other, &build_data(VNI, &data), now);
        server.handle(source, &build_data(VNI + 1, &data), now);
        server.handle(source, &build_data(VNI, &data[..47]), now);
        let mut wrong_type = data.clone();
        wrong_type[0] = 1;
        server.handle(source, &build_data(VNI, &wrong_type), now);
        assert_eq!(stats.fixture_rejected_data_count(), 1);
        server.apply(RelayCommand::Install(Box::new(session(now))));
        server.handle(source, &build_data(VNI, &data), now);
        assert_eq!(
            stats.fixture_rejected_data_count(),
            1,
            "an existing unbound session is not UnknownVni"
        );
        server.apply(RelayCommand::Revoke {
            vni: VNI,
            generation: 1,
        });
        server.handle(source, &build_data(VNI, &data), now);
        assert_eq!(stats.fixture_rejected_data_count(), 2);
    }

    /// The CLIENT side of the handshake, over a real socket, knowing nothing
    /// about its own mapped address -- which is the property that forced the
    /// P2a design change.
    async fn client_bind(sock: &UdpSocket, relay: SocketAddr, secret: &BindSecret) {
        let t1 = tag1(secret, VNI, 1, &N);
        sock.send_to(
            &ControlFrame::Bind { nonce: N, tag1: t1 }.encode(VNI),
            relay,
        )
        .await
        .unwrap();
        let mut buf = [0u8; 256];
        let n = timeout(TDuration::from_secs(5), sock.recv(&mut buf))
            .await
            .expect("no challenge from the relay")
            .unwrap();
        let (vni, frame) = ControlFrame::decode(&buf[..n]).expect("a challenge frame");
        assert_eq!(vni, VNI);
        let ControlFrame::Challenge { nonce, cookie } = frame else {
            panic!("expected a Challenge, got {frame:?}");
        };
        assert_eq!(nonce, N, "the challenge must echo our nonce");
        let t2 = tag2(secret, &cookie, &N);
        sock.send_to(
            &ControlFrame::Answer {
                nonce: N,
                cookie,
                tag2: t2,
            }
            .encode(VNI),
            relay,
        )
        .await
        .unwrap();
    }

    async fn wait_until(stats: &RelayStats, pred: impl Fn(&RelayCounts) -> bool) {
        timeout(TDuration::from_secs(5), async {
            loop {
                if pred(&stats.snapshot()) {
                    return;
                }
                tokio::time::sleep(TDuration::from_millis(10)).await;
            }
        })
        .await
        .expect("counter never reached the expected value");
    }

    async fn expect_silence(sock: &UdpSocket, what: &str) {
        let mut buf = [0u8; 256];
        assert!(
            timeout(TDuration::from_millis(300), sock.recv(&mut buf))
                .await
                .is_err(),
            "{what}"
        );
    }

    /// The spec's `three_node_relay_roundtrip`, in the crate that can actually
    /// compile the data plane: three loopback sockets, no TUN, no root.
    #[tokio::test]
    async fn three_sockets_relay_ciphertext_between_bound_members_and_nobody_else() {
        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay = relay_sock.local_addr().unwrap();
        let stats = Arc::new(RelayStats::default());
        let (server, handle) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        tokio::spawn(server.serve(relay_sock));

        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let intruder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sa = BindSecret::from_bytes([0xA1; 32]);
        let sb = BindSecret::from_bytes([0xB1; 32]);

        // A session exists only because the SERVER minted it.
        assert!(handle.install(session(Instant::now())));
        wait_until(&stats, |c| c.sessions_installed == 1).await;

        client_bind(&a, relay, &sa).await;
        client_bind(&b, relay, &sb).await;
        wait_until(&stats, |c| c.bound == 2).await;

        // A -> B, and the frame B receives is A's frame, untouched.
        let from_a = b"ciphertext-from-a";
        a.send_to(&build_data(VNI, from_a), relay).await.unwrap();
        let mut buf = [0u8; 256];
        let n = timeout(TDuration::from_secs(5), b.recv(&mut buf))
            .await
            .expect("B never received A's frame")
            .unwrap();
        let (v, got) = parse_data(&buf[..n]).unwrap();
        assert_eq!((v, got), (VNI, &from_a[..]));

        // B -> A.
        let from_b = b"ciphertext-from-b";
        b.send_to(&build_data(VNI, from_b), relay).await.unwrap();
        let n = timeout(TDuration::from_secs(5), a.recv(&mut buf))
            .await
            .expect("A never received B's frame")
            .unwrap();
        assert_eq!(parse_data(&buf[..n]).unwrap().1, &from_b[..]);
        wait_until(&stats, |c| c.forwarded == 2).await;

        // An intruder on the KNOWN vni: forwarded to nobody, counted by the
        // open-proxy tripwire.
        intruder
            .send_to(&build_data(VNI, b"not-a-member"), relay)
            .await
            .unwrap();
        wait_until(&stats, |c| c.drop_unbound_source == 1).await;
        expect_silence(&a, "A must not receive the intruder's frame").await;
        expect_silence(&b, "B must not receive the intruder's frame").await;

        // The intruder cannot bind either: no secret ⇒ tag1 refused.
        let bogus = tag1(&BindSecret::from_bytes([0xEE; 32]), VNI, 1, &N);
        intruder
            .send_to(
                &ControlFrame::Bind {
                    nonce: N,
                    tag1: bogus,
                }
                .encode(VNI),
                relay,
            )
            .await
            .unwrap();
        wait_until(&stats, |c| c.drop_bad_tag1 == 1).await;
        expect_silence(&intruder, "a refused bind draws no reply at all").await;

        // Revocation kills the LIVE session: A's next frame goes nowhere.
        assert!(handle.revoke(VNI, 1));
        wait_until(&stats, |c| c.sessions_revoked == 1).await;
        a.send_to(&build_data(VNI, b"after-revoke"), relay)
            .await
            .unwrap();
        wait_until(&stats, |c| c.drop_unknown_vni >= 1).await;
        expect_silence(&b, "a revoked session must forward nothing").await;

        // And through all of it the relay still answers a probe -- alive.
        intruder
            .send_to(&build_probe(7, &[9; 16]), relay)
            .await
            .unwrap();
        let n = timeout(TDuration::from_secs(5), intruder.recv(&mut buf))
            .await
            .expect("relay died")
            .unwrap();
        assert_eq!(n, 64);
    }

    /// `catch_unwind` verified, not assumed: a handler panic on one datagram
    /// costs that datagram, increments a counter, and the relay keeps serving.
    #[tokio::test]
    async fn a_handler_panic_costs_one_datagram_not_the_service() {
        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay = relay_sock.local_addr().unwrap();
        let stats = Arc::new(RelayStats::default());
        let (mut server, _handle) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        server.panic_on_vni = Some(0x0BAD);
        tokio::spawn(server.serve(relay_sock));

        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(&build_probe(0x0BAD, &[0; 16]), relay)
            .await
            .unwrap();
        wait_until(&stats, |c| c.panics_caught == 1).await;

        // Still alive: a probe on a healthy VNI is echoed.
        c.send_to(&build_probe(7, &[1; 16]), relay).await.unwrap();
        let mut buf = [0u8; 256];
        let n = timeout(TDuration::from_secs(5), c.recv(&mut buf))
            .await
            .expect("relay did not survive a handler panic")
            .unwrap();
        assert_eq!(n, 64);
    }

    /// The reply to a bind is the same size as the bind; a probe echoes
    /// itself; nothing else replies. Asserted over the socket so it covers the
    /// framing the relay actually emits, not just what `wire` promises.
    #[tokio::test]
    async fn no_control_reply_is_larger_than_its_request() {
        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay = relay_sock.local_addr().unwrap();
        let stats = Arc::new(RelayStats::default());
        let (server, handle) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        tokio::spawn(server.serve(relay_sock));
        handle.install(session(Instant::now()));
        wait_until(&stats, |c| c.sessions_installed == 1).await;

        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sa = BindSecret::from_bytes([0xA1; 32]);
        let req = ControlFrame::Bind {
            nonce: N,
            tag1: tag1(&sa, VNI, 1, &N),
        }
        .encode(VNI);
        c.send_to(&req, relay).await.unwrap();
        let mut buf = [0u8; 256];
        let n = timeout(TDuration::from_secs(5), c.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            n <= req.len(),
            "a {}-byte bind drew a {n}-byte reply -- amplification",
            req.len()
        );
    }

    /// "Shape first, rate-limit second, crypto last" as a measurement rather
    /// than a comment: a flood of BAD binds from one source costs exactly the
    /// per-source allowance in MAC computations, and every bind past that is
    /// refused before the MAC runs. Mutation-verified — moving the limiter
    /// after the session decision makes all fifty reach the MAC.
    #[test]
    fn a_bind_flood_is_rate_limited_before_it_can_cost_a_mac() {
        use crate::overlay::orgrelay::responder::PER_SOURCE_PER_WINDOW;
        let stats = Arc::new(RelayStats::default());
        let (mut server, _h) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        let now = Instant::now();
        server.apply(RelayCommand::Install(Box::new(session(now))));

        let src: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        let bogus = ControlFrame::Bind {
            nonce: N,
            tag1: [0xEE; 16],
        }
        .encode(VNI);
        for _ in 0..50 {
            assert!(server.handle(src, &bogus, now).is_none());
        }
        let c = stats.snapshot();
        assert_eq!(
            c.drop_bad_tag1, PER_SOURCE_PER_WINDOW as u64,
            "only the allowance may reach the MAC"
        );
        assert_eq!(
            c.refused_rate_limited,
            50 - PER_SOURCE_PER_WINDOW as u64,
            "everything past the allowance is refused pre-crypto"
        );
    }

    /// Run one member's full bind (Bind → Challenge → Answer) through the
    /// pure handler. `false` when the relay did not challenge.
    fn bind_via_handle(
        server: &mut RelayServer,
        from: SocketAddr,
        key: u8,
        nonce: Nonce,
        now: Instant,
    ) -> bool {
        let s = BindSecret::from_bytes([key; 32]);
        let req = ControlFrame::Bind {
            nonce,
            tag1: tag1(&s, VNI, 1, &nonce),
        }
        .encode(VNI);
        let Some(out) = server.handle(from, &req, now) else {
            return false;
        };
        let Some((_, ControlFrame::Challenge { cookie, .. })) = ControlFrame::decode(&out.bytes)
        else {
            return false;
        };
        let ans = ControlFrame::Answer {
            nonce,
            cookie,
            tag2: tag2(&s, &cookie, &nonce),
        }
        .encode(VNI);
        assert!(server.handle(from, &ans, now).is_none());
        true
    }

    /// Field, 2026-11-17: a bound member's in-band re-binds (idle re-bind,
    /// liveness rounds) drew from the same source table as every stranger,
    /// so a busy relay refused them and the member declared a healthy relay
    /// dead. A bound member re-binding from the address it holds must be
    /// answered however full the table is and however often it asks; a
    /// stranger on the same session is still refused by the full table.
    #[test]
    fn a_bound_members_rebind_is_answered_even_when_the_source_table_is_full() {
        use crate::overlay::orgrelay::responder::MAX_SOURCES;
        let stats = Arc::new(RelayStats::default());
        let (mut server, _h) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        let now = Instant::now();
        server.apply(RelayCommand::Install(Box::new(session(now))));
        let a: SocketAddr = "198.51.100.10:4000".parse().unwrap();
        let b: SocketAddr = "198.51.100.11:4000".parse().unwrap();
        assert!(bind_via_handle(&mut server, a, 0xA1, N, now));
        assert!(bind_via_handle(&mut server, b, 0xB1, N, now));

        // Fill the shared table with LIVE strangers.
        let p = build_probe(VNI, &[7; 16]);
        for n in 0..MAX_SOURCES as u32 {
            let src = SocketAddr::from(([203, 0, 113, (n % 250 + 1) as u8], 1024 + n as u16));
            let _ = server.handle(src, &p, now);
        }
        assert_eq!(server.gate.tracked_sources(), MAX_SOURCES);

        // A stranger's bind on the live session: refused pre-MAC (the bound holds).
        let stranger: SocketAddr = "192.0.2.77:9".parse().unwrap();
        let before = stats.snapshot().refused_rate_limited;
        assert!(!bind_via_handle(
            &mut server,
            stranger,
            0xA1,
            [0x44; 16],
            now
        ));
        assert_eq!(stats.snapshot().refused_rate_limited, before + 1);

        // Both bound members re-bind far past the per-source allowance.
        for i in 0..20u8 {
            assert!(
                bind_via_handle(&mut server, a, 0xA1, [i; 16], now),
                "a re-bind {i}"
            );
            assert!(
                bind_via_handle(&mut server, b, 0xB1, [i; 16], now),
                "b re-bind {i}"
            );
        }
        assert_eq!(stats.snapshot().refused_rate_limited, before + 1);
        assert_eq!(
            server.gate.tracked_sources(),
            MAX_SOURCES,
            "no table entry for members"
        );
    }

    /// A Bind for a VNI the relay does not hold is dropped on the lookup,
    /// before any MAC, so it must not spend a slot of the shared table that a
    /// fresh session's first bind needs.
    #[test]
    fn an_unknown_vni_bind_costs_no_source_table_entry() {
        let stats = Arc::new(RelayStats::default());
        let (mut server, _h) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        let now = Instant::now();
        let req = ControlFrame::Bind {
            nonce: N,
            tag1: [0xEE; 16],
        }
        .encode(VNI);
        for n in 0..100u16 {
            let src = SocketAddr::from(([203, 0, 113, 9], 2000 + n));
            assert!(server.handle(src, &req, now).is_none());
        }
        assert_eq!(server.gate.tracked_sources(), 0);
        let c = stats.snapshot();
        assert_eq!(c.drop_unknown_vni, 100);
        assert_eq!(c.refused_rate_limited, 0);
    }

    /// Sessions are minted by the server and capped; the cap refuses rather
    /// than grows, and the refusal is counted.
    #[tokio::test]
    async fn the_handle_cannot_push_the_table_past_its_cap() {
        let stats = Arc::new(RelayStats::default());
        let (mut server, _h) = RelayServer::new(CookieKey::from_bytes([1; 32]), stats.clone());
        let now = Instant::now();
        for vni in 1..=crate::overlay::orgrelay::session::MAX_SESSIONS as u32 {
            let mut s = session(now);
            s.vni = vni;
            server.apply(RelayCommand::Install(Box::new(s)));
        }
        let mut extra = session(now);
        extra.vni = 0x00FF_0000;
        server.apply(RelayCommand::Install(Box::new(extra)));
        let c = stats.snapshot();
        assert_eq!(
            c.sessions_installed as usize,
            crate::overlay::orgrelay::session::MAX_SESSIONS
        );
        assert_eq!(c.sessions_refused_cap, 1);
        assert_eq!(
            server.sessions_active(),
            crate::overlay::orgrelay::session::MAX_SESSIONS
        );
    }

    #[tokio::test]
    async fn server_echoes_burst_probes_verbatim_with_rate_limit_and_table_cap() {
        use crate::overlay::orgrelay::responder::{
            BURST_PER_SOURCE_PER_WINDOW, BURST_WINDOW, MAX_SOURCES,
        };
        use crate::overlay::orgrelay::wire::{
            BURST_PROBE_LEN, CONTROL_FRAME_LEN, build_burst_cap_probe, build_burst_probe,
        };

        let stats = Arc::new(RelayStats::default());
        let (mut server, _h) = RelayServer::new(CookieKey::from_bytes([7; 32]), stats.clone());
        let t0 = Instant::now();
        let src: SocketAddr = "198.51.100.42:5500".parse().unwrap();

        // Non-shaped flood must never touch either gate table.
        for _ in 0..32 {
            assert!(server.handle(src, &[0xAB; 1200], t0).is_none());
        }
        assert_eq!(server.gate.tracked_sources(), 0);
        assert_eq!(server.gate.tracked_burst_sources(), 0);
        assert_eq!(stats.snapshot().refused_not_shaped, 32);

        // Valid 64B cap probe and 1200B MTU probe echo verbatim (zero amplification).
        let cap = build_burst_cap_probe(1, &[0x11; 16]);
        let out_cap = server.handle(src, &cap, t0).expect("cap probe answered");
        assert_eq!(out_cap.to, src);
        assert_eq!(out_cap.bytes, cap.to_vec());
        assert_eq!(out_cap.bytes.len(), CONTROL_FRAME_LEN);

        let mtu = build_burst_probe(1, &[0x22; 16], 3, 10);
        let out_mtu = server.handle(src, &mtu, t0).expect("mtu probe answered");
        assert_eq!(out_mtu.to, src);
        assert_eq!(out_mtu.bytes, mtu.to_vec());
        assert_eq!(out_mtu.bytes.len(), BURST_PROBE_LEN);

        // Wrong-length burst packet is refused as unknown control, never amplified.
        assert!(server.handle(src, &mtu[..700], t0).is_none());
        assert_eq!(stats.snapshot().refused_unknown_control, 1);

        // Remaining burst budget for `src` is BURST_PER_SOURCE_PER_WINDOW - 2.
        for _ in 2..BURST_PER_SOURCE_PER_WINDOW {
            assert!(server.handle(src, &mtu, t0).is_some());
        }
        assert!(
            server.handle(src, &mtu, t0).is_none(),
            "17th burst packet within 10s must be rate-limited"
        );
        assert_eq!(stats.snapshot().probe.refused_rate_limited, 1);

        // Distinct sources cap burst table strictly at MAX_SOURCES.
        for n in 0..(MAX_SOURCES as u16 + 50) {
            let s: SocketAddr = format!("203.0.113.{}:{}", n % 250 + 1, 30000 + n)
                .parse()
                .unwrap();
            let _ = server.handle(s, &mtu, t0);
            assert!(server.gate.tracked_burst_sources() <= MAX_SOURCES);
        }
        assert_eq!(server.gate.tracked_burst_sources(), MAX_SOURCES);

        // Reclaimed after BURST_WINDOW.
        let t1 = t0 + BURST_WINDOW + Duration::from_millis(1);
        assert!(server.handle(src, &mtu, t1).is_some());

        // Real UDP socket round-trip via RelayServer::serve handles 1200B frames cleanly.
        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let serve_stats = Arc::new(RelayStats::default());
        let (srv, _handle) =
            RelayServer::new(CookieKey::from_bytes([8; 32]), serve_stats.clone());
        let srv_task = tokio::spawn(srv.serve(relay_sock));

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&cap, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let n = timeout(TDuration::from_secs(5), client.recv(&mut rbuf))
            .await
            .expect("cap echo timeout")
            .unwrap();
        assert_eq!(&rbuf[..n], &cap[..]);

        client.send_to(&mtu, relay_addr).await.unwrap();
        let n2 = timeout(TDuration::from_secs(5), client.recv(&mut rbuf))
            .await
            .expect("mtu echo timeout")
            .unwrap();
        assert_eq!(&rbuf[..n2], &mtu[..]);
        srv_task.abort();
    }

    /// Batched forwarding across two independent sessions verifies:
    /// - GSO / `sendmmsg` bursts preserve exact per-datagram Geneve headers & order,
    /// - strict session isolation (session 1 traffic never leaks into session 2),
    /// - revoking session 1 drops subsequent frames while session 2 continues,
    /// - interleaved bind/rebind control frames and data frames both succeed.
    #[tokio::test]
    async fn batched_forwarding_preserves_session_isolation_revocation_and_bind_interleaving() {
        const VNI_1: u32 = 0x0011_1111;
        const VNI_2: u32 = 0x0022_2222;
        let now = Instant::now();
        let make_session = |vni: u32, sa: u8, sb: u8| Session {
            vni,
            generation: 1,
            members: [
                Member {
                    wg_public: [sa; 32],
                    secret: BindSecret::from_bytes([sa; 32]),
                },
                Member {
                    wg_public: [sb; 32],
                    secret: BindSecret::from_bytes([sb; 32]),
                },
            ],
            bound: [None, None],
            max_lifetime: now + Duration::from_secs(3600),
            idle_deadline: now + IDLE_REFRESH,
            bind_deadline: now + Duration::from_secs(30),
        };

        let relay_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay = relay_sock.local_addr().unwrap();
        let stats = Arc::new(RelayStats::default());
        let (server, handle) = RelayServer::new(CookieKey::from_bytes([9; 32]), stats.clone());
        let srv_task = tokio::spawn(server.serve(relay_sock));

        assert!(handle.install(make_session(VNI_1, 0xA1, 0xB1)));
        assert!(handle.install(make_session(VNI_2, 0xC1, 0xD1)));
        wait_until(&stats, |c| c.sessions_installed == 2).await;

        let a1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        async fn bind_vni(sock: &UdpSocket, relay: SocketAddr, vni: u32, key: u8) {
            let secret = BindSecret::from_bytes([key; 32]);
            let nonce = [key; 16];
            let t1 = tag1(&secret, vni, 1, &nonce);
            sock.send_to(
                &ControlFrame::Bind { nonce, tag1: t1 }.encode(vni),
                relay,
            )
            .await
            .unwrap();
            let mut buf = [0u8; 256];
            let n = timeout(TDuration::from_secs(5), sock.recv(&mut buf))
                .await
                .expect("challenge")
                .unwrap();
            let (got_vni, ControlFrame::Challenge { nonce: echoed, cookie }) =
                ControlFrame::decode(&buf[..n]).expect("challenge frame")
            else {
                panic!("expected challenge");
            };
            assert_eq!(got_vni, vni);
            assert_eq!(echoed, nonce);
            let t2 = tag2(&secret, &cookie, &nonce);
            sock.send_to(
                &ControlFrame::Answer {
                    nonce,
                    cookie,
                    tag2: t2,
                }
                .encode(vni),
                relay,
            )
            .await
            .unwrap();
        }

        bind_vni(&a1, relay, VNI_1, 0xA1).await;
        bind_vni(&b1, relay, VNI_1, 0xB1).await;
        bind_vni(&a2, relay, VNI_2, 0xC1).await;
        bind_vni(&b2, relay, VNI_2, 0xD1).await;
        wait_until(&stats, |c| c.bound == 4).await;

        // Blast a 20-packet equal-length batch on VNI_1 (triggers GSO on Linux)
        // interleaved with mixed-length datagrams on VNI_2 and a re-bind on VNI_1!
        let hdr1 = OrgRelayHeader {
            control: false,
            vni: VNI_1,
        }
        .encode();
        let mut wire1 = Vec::new();
        let mut slices1 = Vec::new();
        for i in 0..20usize {
            let off = wire1.len();
            let plen = if i == 19 { 512 } else { 1312 };
            wire1.extend_from_slice(&hdr1);
            wire1.extend(std::iter::repeat_n(i as u8, plen));
            slices1.push((off, 8 + plen));
        }
        udp_batch::send_same_dst_packed(&a1, relay, &wire1, &slices1, GSO_MAX_CAP, None)
            .await
            .unwrap();

        // Interleave mixed-length packets on VNI_2 and a re-bind Bind from a1.
        let mut wire2 = Vec::new();
        let mut slices2 = Vec::new();
        let lens2 = [48usize, 1312, 256, 1312, 96];
        let hdr2 = OrgRelayHeader {
            control: false,
            vni: VNI_2,
        }
        .encode();
        for (idx, &plen) in lens2.iter().enumerate() {
            let off = wire2.len();
            wire2.extend_from_slice(&hdr2);
            wire2.extend(std::iter::repeat_n(0x80 + idx as u8, plen));
            slices2.push((off, 8 + plen));
        }
        udp_batch::send_same_dst_packed(&a2, relay, &wire2, &slices2, GSO_MAX_CAP, None)
            .await
            .unwrap();

        // Re-bind a1 interleaved right after the data burst: must still answer Challenge.
        let rebind_nonce = [0xFE; 16];
        let rebind_secret = BindSecret::from_bytes([0xA1; 32]);
        a1.send_to(
            &ControlFrame::Bind {
                nonce: rebind_nonce,
                tag1: tag1(&rebind_secret, VNI_1, 1, &rebind_nonce),
            }
            .encode(VNI_1),
            relay,
        )
        .await
        .unwrap();

        let mut rbuf = [0u8; 2048];
        let n = timeout(TDuration::from_secs(5), a1.recv(&mut rbuf))
            .await
            .expect("interleaved rebind challenge")
            .unwrap();
        assert!(matches!(
            ControlFrame::decode(&rbuf[..n]),
            Some((VNI_1, ControlFrame::Challenge { nonce, .. })) if nonce == rebind_nonce
        ));

        // Verify b1 received ALL 20 VNI_1 frames verbatim and NONE of VNI_2.
        for i in 0..20usize {
            let n = timeout(TDuration::from_secs(5), b1.recv(&mut rbuf))
                .await
                .expect("b1 batch datagram")
                .unwrap();
            let (vni, payload) = parse_data(&rbuf[..n]).expect("valid data frame");
            assert_eq!(vni, VNI_1);
            let expected_len = if i == 19 { 512 } else { 1312 };
            assert_eq!(payload.len(), expected_len);
            assert!(payload.iter().all(|&b| b == i as u8));
        }

        // Verify b2 received ALL 5 VNI_2 frames verbatim and NONE of VNI_1.
        for (idx, &expected_len) in lens2.iter().enumerate() {
            let n = timeout(TDuration::from_secs(5), b2.recv(&mut rbuf))
                .await
                .expect("b2 batch datagram")
                .unwrap();
            let (vni, payload) = parse_data(&rbuf[..n]).expect("valid data frame");
            assert_eq!(vni, VNI_2);
            assert_eq!(payload.len(), expected_len);
            assert!(payload.iter().all(|&b| b == 0x80 + idx as u8));
        }

        // Revoke VNI_1: VNI_1 drops immediately while VNI_2 keeps forwarding.
        assert!(handle.revoke(VNI_1, 1));
        wait_until(&stats, |c| c.sessions_revoked == 1).await;

        a1.send_to(&build_data(VNI_1, b"revoked-1"), relay)
            .await
            .unwrap();
        a2.send_to(&build_data(VNI_2, b"still-live-2"), relay)
            .await
            .unwrap();
        let n = timeout(TDuration::from_secs(5), b2.recv(&mut rbuf))
            .await
            .expect("b2 continues after VNI_1 revoke")
            .unwrap();
        assert_eq!(parse_data(&rbuf[..n]), Some((VNI_2, &b"still-live-2"[..])));
        wait_until(&stats, |c| c.drop_unknown_vni >= 1).await;
        expect_silence(&b1, "revoked VNI_1 must forward nothing").await;

        let tel = stats.udp_telemetry();
        assert!(tel.rx_datagrams >= 25);
        assert!(tel.tx_datagrams >= 25);
        srv_task.abort();
    }
}
