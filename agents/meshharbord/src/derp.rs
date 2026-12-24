// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Agent-side `/derp` WebSocket owner (NAT-traversal Phase D, DERP).
//!
//! When DERP is enabled (`MESHHARBORD_OVERLAY_DERP=1`) the agent opens ONE
//! persistent WSS to the server's `/derp` relay, registers its WG pubkey, and
//! bridges it to the node's [`DerpMux`]: outbound carrier frames drain to the
//! socket, inbound frames are demuxed by source pubkey to the right peer's
//! [`DerpConn`](tunnel_core::transport::derp::DerpConn). This is the transport
//! the [`RelayCoordinator`](tunnel_core::overlay::relay_link) uses to carry WG
//! between two BOTH-UDP-blocked peers — both dial OUT over TCP/TLS-443, so no
//! UDP is needed anywhere.
//!
//! The mux + this task are created per overlay connection (in
//! [`crate::overlay::maybe_start`]); the task holds only a `Weak<DerpMux>` and
//! owns the outbound receiver, so when the runtime tears down (its strong
//! `Arc<DerpMux>` + all `DerpConn`s drop) the outbound channel closes and this
//! task exits — no leak across the agent's WS reconnects.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use futures::{Sink, SinkExt, StreamExt};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

use crate::relay_probe::DerpTicketSlot;
use tunnel_core::transport::derp::DerpMux;

/// Bounded per-connection data-frame queue depth for the dedicated `/derp`
/// writer task. When full, the oldest queued frame is evicted so slow peers
/// never block the main `select!` loop or starve keepalive/control frames.
const DERP_WRITE_QUEUE_CAP: usize = 256;
/// Bounded priority queue depth for WS control frames (`Ping` / `Pong`).
const DERP_CTRL_QUEUE_CAP: usize = 16;
/// Maximum time the dedicated writer task allows one WS frame write to stall
/// before declaring the `/derp` TCP stream wedged and cycling the connection.
const DERP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Non-blocking, priority-aware outbound queue decoupling `/derp` WS writes
/// from the main `select!` loop.
///
/// * `enqueue_ctrl` queues `Ping`/`Pong` frames in a priority lane always
///   drained ahead of data frames (drop-oldest if saturated).
/// * `enqueue_data` queues `(queued_at, frame)` with drop-oldest eviction when
///   capacity is reached and accounts backpressure drops.
/// * Neither method ever awaits or blocks on TCP backpressure.
#[derive(Debug)]
pub(crate) struct DerpWriteQueue {
    state: Mutex<DerpWriteQueueInner>,
    notify: Notify,
    dropped_backpressure: AtomicU64,
    dropped_stale: AtomicU64,
}

#[derive(Debug)]
struct DerpWriteQueueInner {
    ctrl: VecDeque<Message>,
    data: VecDeque<(Instant, Vec<u8>)>,
    data_cap: usize,
    closed: bool,
}

impl DerpWriteQueue {
    pub(crate) fn new(data_cap: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(DerpWriteQueueInner {
                ctrl: VecDeque::with_capacity(DERP_CTRL_QUEUE_CAP),
                data: VecDeque::with_capacity(data_cap.min(DERP_WRITE_QUEUE_CAP)),
                data_cap: data_cap.max(1),
                closed: false,
            }),
            notify: Notify::new(),
            dropped_backpressure: AtomicU64::new(0),
            dropped_stale: AtomicU64::new(0),
        })
    }

    /// Non-blocking enqueue of a priority control frame (`Ping` / `Pong`).
    /// Returns `false` if the writer has closed.
    pub(crate) fn enqueue_ctrl(&self, msg: Message) -> bool {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return false;
        }
        if inner.ctrl.len() >= DERP_CTRL_QUEUE_CAP {
            inner.ctrl.pop_front();
        }
        inner.ctrl.push_back(msg);
        drop(inner);
        self.notify.notify_one();
        true
    }

    /// Non-blocking enqueue of a binary carrier data frame with drop-oldest
    /// backpressure eviction. Returns `false` if the writer has closed.
    pub(crate) fn enqueue_data(&self, queued_at: Instant, frame: Vec<u8>) -> bool {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if inner.closed {
            return false;
        }
        if inner.data.len() >= inner.data_cap {
            inner.data.pop_front();
            self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
        }
        inner.data.push_back((queued_at, frame));
        drop(inner);
        self.notify.notify_one();
        true
    }

    /// Close the queue and wake any waiting writer task.
    pub(crate) fn close(&self) {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.closed = true;
        drop(inner);
        self.notify.notify_waiters();
    }

    pub(crate) fn dropped_backpressure(&self) -> u64 {
        self.dropped_backpressure.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn dropped_stale(&self) -> u64 {
        self.dropped_stale.load(Ordering::Relaxed)
    }

    /// Pop the next frame to write (control frames strictly before data
    /// frames), shedding stale data frames older than `max_queue_age`.
    fn pop_next(&self, max_queue_age: Option<Duration>, mux: &Weak<DerpMux>) -> Option<PopItem> {
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ctrl) = inner.ctrl.pop_front() {
            return Some(PopItem::Msg(ctrl));
        }
        while let Some((queued_at, frame)) = inner.data.pop_front() {
            if let Some(max_age) = max_queue_age
                && queued_at.elapsed() > max_age
            {
                self.dropped_stale.fetch_add(1, Ordering::Relaxed);
                if let Some(m) = mux.upgrade() {
                    m.note_stale_drop();
                }
                continue;
            }
            return Some(PopItem::Msg(Message::Binary(frame.into())));
        }
        if inner.closed {
            Some(PopItem::Closed)
        } else {
            None
        }
    }

    async fn next_msg(&self, max_queue_age: Option<Duration>, mux: &Weak<DerpMux>) -> Option<Message> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.pop_next(max_queue_age, mux) {
                Some(PopItem::Msg(m)) => return Some(m),
                Some(PopItem::Closed) => return None,
                None => notified.await,
            }
        }
    }
}

enum PopItem {
    Msg(Message),
    Closed,
}

/// Dedicated `/derp` writer loop owning the WebSocket sink so slow/stalled
/// TCP writes never stall the main `select!` loop (inbound reads, keepalive
/// checks, and drop-oldest queue eviction remain non-blocking).
async fn run_writer_loop<S, E>(
    mut tx: S,
    queue: Arc<DerpWriteQueue>,
    max_queue_age: Option<Duration>,
    mux: Weak<DerpMux>,
    write_timeout: Duration,
    done_tx: oneshot::Sender<&'static str>,
) where
    S: Sink<Message, Error = E> + Unpin,
{
    let mut exit_reason = "writer closed";
    while let Some(msg) = queue.next_msg(max_queue_age, &mux).await {
        match tokio::time::timeout(write_timeout, tx.send(msg)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                exit_reason = "ws send failed";
                break;
            }
            Err(_) => {
                exit_reason = "ws send timed out";
                break;
            }
        }
    }
    queue.close();
    let _ = done_tx.send(exit_reason);
}

/// Hard upper bound on a single `/derp` connect attempt (mirrors the control
/// WS's `WS_CONNECT_TIMEOUT`): a hung TLS handshake must not stall the backoff.
const DERP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// FR-18 — ceiling for the `/derp` TCP socket's send buffer. Sized well above
/// the bandwidth-delay product of the paths this carrier actually serves
/// (3 Mbps × 200 ms ≈ 75 KB) so throughput is untouched, and far below the
/// megabytes autotuning would otherwise allow to accumulate as latency.
const DERP_SNDBUF_BYTES: usize = 256 * 1024;

/// Reconnect backoff ceiling. Deliberately LOW: the `/derp` WS is the relay
/// FLOOR — with a force-DERP pin active the pinned pair has no other tier, and
/// (post-#497) its build is withheld for exactly as long as this mux is down.
/// At the old 60 s ceiling a VPN capture pushed attempts to ~90 s spacing
/// (30 s connect timeout + 60 s backoff), so the floor could lag the network's
/// recovery by minutes (field 2026-08-16: multi-minute dark windows on pinned
/// pairs through a Check Point cycle). One TLS dial per 10 s while the path is
/// actually broken is noise; a fast floor restoration is the whole point.
const DERP_BACKOFF_MAX: Duration = Duration::from_secs(10);
/// Keepalive Ping cadence on the established `/derp` WS. An idle DERP socket
/// is legitimately silent (frames only flow while a both-UDP-blocked pair is
/// relaying), so WITHOUT our own pings the RX deadline below would false-fire
/// on healthy idle links. The server auto-pongs, giving a healthy link an
/// inbound frame at least this often.
const DERP_KEEPALIVE: Duration = Duration::from_secs(25);
/// Receive-liveness deadline (3 keepalive periods + margin). Same rationale
/// as `signaling::WS_RX_DEADLINE`: a TLS-inspecting corp middlebox keeps
/// ACKing our pings after its upstream leg died, so send-success proves
/// nothing — reconnect must key on frames RECEIVED.
const DERP_RX_DEADLINE: Duration = Duration::from_secs(80);

/// FR-18 — request the [`DERP_SNDBUF_BYTES`] ceiling on the socket under the
/// (possibly TLS-wrapped) WebSocket. Best-effort by design: an OS may clamp or
/// ignore the request, and a carrier that works with a big buffer must not fail
/// to start because we could not shrink it.
fn cap_send_buffer(
    ws: &tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    relay: &str,
) {
    use socket2::SockRef;
    use tokio_tungstenite::MaybeTlsStream;
    let tcp = match ws.get_ref() {
        MaybeTlsStream::Plain(s) => s,
        MaybeTlsStream::Rustls(s) => s.get_ref().0,
        // `MaybeTlsStream` is `#[non_exhaustive]`; an unknown wrapper just
        // keeps the OS default rather than blocking the connection.
        _ => {
            debug!(%relay, "overlay derp: unrecognised TLS wrapper — send buffer left at the OS default");
            return;
        }
    };
    tunnel_core::tcp_perf::tune_tcp_stream(tcp, false);
    if let Err(e) = SockRef::from(tcp).set_send_buffer_size(DERP_SNDBUF_BYTES) {
        debug!(%relay, %e, "overlay derp: set_send_buffer_size failed — OS default retained");
    }
}

/// Derive the `/derp` WSS URL from the control `ws_url` (`wss://host/ws`).
fn derp_url_from_ws(ws_url: &str) -> String {
    match ws_url.strip_suffix("/ws") {
        Some(base) => format!("{base}/derp"),
        // An operator override that isn't `/ws`-suffixed: swap the last segment.
        None => match ws_url.rsplit_once('/') {
            Some((base, _)) => format!("{base}/derp"),
            None => format!("{ws_url}/derp"),
        },
    }
}

/// The central `/derp` URL for one dial. S6 — `tid` = tenant-affinity key for
/// the front LB. DERP relays are pod-local, so both mesh peers must land on
/// the SAME pod; hashing every /derp socket by tenant guarantees it. Pre-S6
/// servers ignore the param.
fn central_url(derp_base: &str, token: &str, tenant_id: &str) -> String {
    format!(
        "{derp_base}?token={}&role=agent&tid={}",
        crate::signaling::urlencode(token),
        crate::signaling::urlencode(tenant_id)
    )
}

/// FR-103 — the central URL, built per ATTEMPT from the live token: the WS
/// owner outlives the connection that spawned it, and a URL fixed at spawn
/// would keep dialling with a token renewed since.
///
/// #2512 — and NO URL while the control socket's verdict on that token is
/// "refused" (`TokenSlot::is_refused`): a dial then is a request the server
/// will only 401, and a device whose row was gone re-dialled every 10 s,
/// forever. `run` backs off (≤ `DERP_BACKOFF_MAX`) and asks again, so a new
/// token or the socket's next accepted upgrade brings the carrier back within
/// one step. ⚠️ Never this dialer's own 401: `/derp` answers 401 for ANY
/// lookup error, so a dialer that believed it would drop every device's DERP
/// floor on one database wobble.
fn central_url_per_attempt(
    ws_url: &str,
    token: crate::token_slot::TokenSlot,
    tenant_id: &str,
) -> Box<dyn Fn() -> Option<String> + Send> {
    let (base, tenant_id) = (derp_url_from_ws(ws_url), tenant_id.to_string());
    Box::new(move || {
        if token.is_refused() {
            return None;
        }
        Some(central_url(&base, &token.get(), &tenant_id))
    })
}

/// Spawn the persistent `/derp` WS owner for this overlay connection. `ws_url`
/// is the control WS URL (`cfg.ws_url()`); the enrollment's agent token
/// authenticates exactly like the control WS (`role=agent`). Holds a `Weak` to
/// `mux` and owns `outbound_rx`, so it exits when the runtime tears the mux
/// down.
pub fn spawn(
    ws_url: &str,
    token: crate::token_slot::TokenSlot,
    tenant_id: &str,
    mux: &Arc<DerpMux>,
    outbound_rx: mpsc::Receiver<tunnel_core::transport::derp::OutboundFrame>,
) {
    // Do not report alive until the first WS connection completes and registers
    // our pubkey (`run` calls `mark_up` after registration).
    mux.mark_down();
    let reg_frame = mux.registration_frame();
    let weak = Arc::downgrade(mux);
    tokio::spawn(run(
        "central".to_string(),
        true,
        central_url_per_attempt(ws_url, token, tenant_id),
        reg_frame,
        weak,
        outbound_rx,
    ));
}

/// Multi-region DERP: like [`spawn`] but for a REGIONAL relay authenticated by
/// an admission ticket. The URL is rebuilt per connect attempt from the ticket
/// slot, so a refreshed ticket takes effect on the next reconnect; while the
/// slot is empty the owner just backs off (ticket still in flight).
pub fn spawn_regional(
    derp_url: &str,
    ticket_slot: DerpTicketSlot,
    tenant_id: &str,
    mux: &Arc<DerpMux>,
    outbound_rx: mpsc::Receiver<tunnel_core::transport::derp::OutboundFrame>,
) {
    let base = derp_url.to_string();
    // Host part only — the ticket query string must never reach a log line.
    let label = derp_url
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .split(['/', '?'])
        .next()
        .unwrap_or(derp_url)
        .to_string();
    let tid = crate::signaling::urlencode(tenant_id);
    // Do not report alive until the regional WS connects and registers.
    mux.mark_down();
    let reg_frame = mux.registration_frame();
    let weak = Arc::downgrade(mux);
    tokio::spawn(run(
        label,
        false,
        Box::new(move || {
            let ticket = ticket_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|(t, _)| t.clone())?;
            let sep = if base.contains('?') { '&' } else { '?' };
            Some(format!(
                "{base}{sep}ticket={}&tid={tid}",
                crate::signaling::urlencode(&ticket)
            ))
        }),
        reg_frame,
        weak,
        outbound_rx,
    ));
}

/// Apply ±25% jitter clamped to `[250 ms, DERP_BACKOFF_MAX]` so a DERP restart
/// or registration rejection does not synchronize fleet reconnect waves, while
/// preserving the 10 s last-resort carrier recovery ceiling.
fn jitter_backoff(backoff: Duration) -> Duration {
    use rand::Rng;
    let cap_ms = DERP_BACKOFF_MAX.as_millis() as u64;
    let base_ms = (backoff.as_millis().min(u128::from(u64::MAX)) as u64).min(cap_ms);
    let min_ms = (base_ms * 3 / 4).max(250).min(cap_ms);
    let max_ms = (base_ms * 5 / 4).min(cap_ms).max(min_ms);
    Duration::from_millis(rand::rng().random_range(min_ms..=max_ms))
}

async fn run(
    relay: String,
    is_central: bool,
    url_for_attempt: Box<dyn Fn() -> Option<String> + Send>,
    reg_frame: Vec<u8>,
    mux: Weak<DerpMux>,
    mut outbound_rx: mpsc::Receiver<tunnel_core::transport::derp::OutboundFrame>,
) {
    // FR-18 — resolved once: the queue-age bound is a deployment knob, not a
    // per-frame decision, and re-reading the env per frame would be the hot
    // path of the whole carrier.
    let max_queue_age = tunnel_core::transport::derp::queue_max_age();
    // FR-18 — last value reported, so the keepalive log is change-gated
    // rather than a line every 25 s on a carrier that shed nothing.
    let mut last_reported_stale: u64 = 0;
    let mut backoff = Duration::from_secs(1);
    let mut wake_rx = crate::sleep_notice::subscribe_wake();
    let mut registered_fabric_upstream: Option<String> = None;
    let mut _fabric_upstream_guard: Option<crate::relay_server::DerpFabricUpstreamGuard> = None;
    loop {
        // The mux is gone (runtime torn down) ⇒ stop reconnecting.
        if mux.upgrade().is_none() {
            debug!(%relay, "overlay derp: mux dropped; stopping /derp WS owner");
            return;
        }
        // Regional relays: no admission ticket cached yet — back off and
        // retry (the signaling loop fills the slot within seconds). #2512 —
        // the central relay: the server refuses this enrollment's token, as
        // the control socket heard it (`central_url_per_attempt`).
        let Some(url) = url_for_attempt() else {
            debug!(
                %relay,
                "overlay derp: no usable credential (no admission ticket yet, or the server \
                 refuses this enrollment's token); delaying connect"
            );
            if crate::ws_connect::sleep_backoff_or_wake(jitter_backoff(backoff), &mut wake_rx).await
            {
                backoff = Duration::from_secs(1);
            } else {
                backoff = (backoff * 2).min(DERP_BACKOFF_MAX);
            }
            continue;
        };
        // Register our active `/derp` upstream `host:port` so Linux forwarding
        // nodes with local `fabricd` maintain an optional `mh-derp-<hash12>`
        // TCP `splice` route (zero-cost no-op off Linux / without `fabricd`).
        let upstream_key = crate::ws_connect::host_port(&url)
            .map(|(h, p)| tunnel_core::ctl_dns::hostport(&h, p));
        if upstream_key != registered_fabric_upstream {
            _fabric_upstream_guard =
                Some(crate::relay_server::register_derp_fabric_upstream(&url));
            registered_fabric_upstream = upstream_key;
        }
        // FR-134 — central `/derp` follows the management path ladder (entries first when the
        // zone forbids direct, direct last resort); regional PoP DERP relays connect to their
        // own host through `ctl_dns`. When local `fabricd` is active on a Linux forwarding
        // node, the direct leg transparently prefers the `mh-derp-*` TCP `splice` loopback
        // route with instant direct fallback and exact TLS SNI / cert verification.
        let route_gen = meshharbor_node_core::management_path::route_generation();
        let use_fabric = crate::relay_server::has_active_fabric();
        let dial_res = if is_central {
            if use_fabric {
                tokio::time::timeout(
                    DERP_CONNECT_TIMEOUT,
                    crate::ws_connect::connect_centre_with_fabric_lookup(
                        &url,
                        crate::relay_server::lookup_derp_fabric_route,
                        crate::relay_server::invalidate_derp_fabric_route,
                    ),
                )
                .await
            } else {
                tokio::time::timeout(
                    DERP_CONNECT_TIMEOUT,
                    crate::ws_connect::connect_centre(&url),
                )
                .await
            }
        } else if use_fabric {
            tokio::time::timeout(
                DERP_CONNECT_TIMEOUT,
                crate::ws_connect::connect_with_fabric_lookup(
                    &url,
                    crate::relay_server::lookup_derp_fabric_route,
                    crate::relay_server::invalidate_derp_fabric_route,
                ),
            )
            .await
        } else {
            tokio::time::timeout(DERP_CONNECT_TIMEOUT, crate::ws_connect::connect(&url)).await
        };
        match dial_res {
            Ok(Ok((ws, _))) => {
                // FR-18 — bound the KERNEL's send buffer too. Shedding stale
                // frames above is pointless if a frame we did choose to send
                // then sits for seconds in a socket buffer the age check can no
                // longer reach: Windows autotuning happily grows this into the
                // megabytes, which at a 3 Mbps relay is multiple seconds of
                // committed latency. The BDP of these paths is tens of KB
                // (3 Mbps × 200 ms ≈ 75 KB), so this cap costs no throughput.
                cap_send_buffer(&ws, &relay);
                let (mut tx, mut rx) = ws.split();
                // Register our pubkey as the first frame. Backoff is reset ONLY
                // after registration succeeds so a server that upgrades WS and
                // immediately closes/rejects registration cannot trigger a
                // flat 1 s reconnect spin.
                if !matches!(
                    tokio::time::timeout(
                        DERP_WRITE_TIMEOUT,
                        tx.send(Message::Binary(reg_frame.clone().into())),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    warn!(%relay, "overlay derp: registration send failed; reconnecting");
                    if let Some(m) = mux.upgrade() {
                        m.mark_down();
                    }
                    if crate::ws_connect::sleep_backoff_or_wake(
                        jitter_backoff(backoff),
                        &mut wake_rx,
                    )
                    .await
                    {
                        backoff = Duration::from_secs(1);
                    } else {
                        backoff = (backoff * 2).min(DERP_BACKOFF_MAX);
                    }
                    continue;
                }
                backoff = Duration::from_secs(1);
                if let Some(m) = mux.upgrade() {
                    m.mark_up();
                } else {
                    return;
                }
                info!(%relay, "overlay derp: /derp WS connected + registered");

                // Dedicated non-blocking writer task so slow peers/TCP
                // backpressure never stall the select! loop or block Ping/Pong.
                let write_queue = DerpWriteQueue::new(DERP_WRITE_QUEUE_CAP);
                let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<&'static str>();
                let writer_task = tokio::spawn(run_writer_loop(
                    tx,
                    write_queue.clone(),
                    max_queue_age,
                    mux.clone(),
                    DERP_WRITE_TIMEOUT,
                    writer_done_tx,
                ));
                let mut last_reported_backpressure: u64 = 0;

                let mut keepalive = tokio::time::interval(DERP_KEEPALIVE);
                keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                keepalive.tick().await; // swallow the immediate first tick
                let mut last_rx = std::time::Instant::now();
                // A5 — resume detection (see signaling.rs RESUME_SKEW_MIN):
                // monotonic timers exclude suspend, so a nap leaves a dead
                // socket trusted for up to another RX-deadline window.
                let mut skew_wall = std::time::SystemTime::now();
                let mut skew_mono = std::time::Instant::now();

                // Pump until either half dies (or the mux is torn down).
                let mut exit_owner = false;
                loop {
                    tokio::select! {
                        woke = wake_rx.changed() => {
                            if woke.is_ok() {
                                warn!(
                                    %relay,
                                    "overlay derp: OS wake event received — cycling /derp WS immediately"
                                );
                                break;
                            }
                        }
                        reason = &mut writer_done_rx => {
                            let why = reason.unwrap_or("writer exited");
                            warn!(%relay, why, "overlay derp: /derp WS writer ended; reconnecting");
                            break;
                        }
                        _ = keepalive.tick() => {
                            let wall_gap = skew_wall.elapsed().unwrap_or_default();
                            let mono_gap = skew_mono.elapsed();
                            skew_wall = std::time::SystemTime::now();
                            skew_mono = std::time::Instant::now();
                            if wall_gap > mono_gap + std::time::Duration::from_secs(120) {
                                warn!(
                                    %relay,
                                    napped_s = (wall_gap - mono_gap).as_secs(),
                                    "overlay derp: suspend/resume detected — cycling the /derp WS"
                                );
                                break;
                            }
                            if is_central
                                && meshharbor_node_core::management_path::route_generation()
                                    != route_gen
                            {
                                info!(
                                    %relay,
                                    "overlay derp: management path changed — reconnecting along the active path"
                                );
                                break;
                            }
                            if last_rx.elapsed() > DERP_RX_DEADLINE {
                                warn!(
                                    %relay,
                                    silent_s = last_rx.elapsed().as_secs(),
                                    "overlay derp: no inbound frames within the RX deadline — half-open /derp WS; reconnecting"
                                );
                                break;
                            }
                            if let Some(m) = mux.upgrade() {
                                let shed = m.stale_drops();
                                if shed != last_reported_stale {
                                    info!(
                                        %relay,
                                        dropped_stale = shed,
                                        since_last = shed - last_reported_stale,
                                        "overlay derp: shed stale carrier frames (queue age bound)"
                                    );
                                    last_reported_stale = shed;
                                }
                            }
                            let bp_drops = write_queue.dropped_backpressure();
                            if bp_drops != last_reported_backpressure {
                                info!(
                                    %relay,
                                    dropped_backpressure = bp_drops,
                                    since_last = bp_drops - last_reported_backpressure,
                                    "overlay derp: dropped oldest queued data frames under backpressure"
                                );
                                last_reported_backpressure = bp_drops;
                            }
                            if !write_queue.enqueue_ctrl(Message::Ping(Vec::new().into())) {
                                warn!(%relay, "overlay derp: keepalive ping enqueue failed; reconnecting");
                                break;
                            }
                        }
                        out = outbound_rx.recv() => match out {
                            // A carrier frame to relay: [peer_pubkey||payload].
                            Some((queued_at, frame)) => {
                                if let Some(max_age) = max_queue_age
                                    && queued_at.elapsed() > max_age
                                {
                                    if let Some(m) = mux.upgrade() {
                                        m.note_stale_drop();
                                    }
                                    continue;
                                }
                                if !write_queue.enqueue_data(queued_at, frame) {
                                    warn!(%relay, "overlay derp: writer closed while enqueuing frame; reconnecting");
                                    break;
                                }
                            }
                            // All senders gone ⇒ the mux + every DerpConn dropped
                            // (runtime torn down): we're done for good.
                            None => {
                                debug!(%relay, "overlay derp: outbound closed; /derp WS owner exiting");
                                exit_owner = true;
                                break;
                            }
                        },
                        inb = rx.next() => match inb {
                            Some(Ok(Message::Binary(data))) => {
                                last_rx = std::time::Instant::now();
                                match mux.upgrade() {
                                    Some(m) => m.deliver(&data[..]),
                                    None => {
                                        exit_owner = true;
                                        break;
                                    }
                                }
                            }
                            // Keep the corp middlebox happy; ignore text.
                            Some(Ok(Message::Ping(p))) => {
                                last_rx = std::time::Instant::now();
                                if !write_queue.enqueue_ctrl(Message::Pong(p)) {
                                    warn!(%relay, "overlay derp: /derp WS pong enqueue failed; reconnecting");
                                    break;
                                }
                            }
                            // Pong (auto-reply to our keepalive) et al. — any
                            // inbound frame proves the link is alive.
                            Some(Ok(_)) => {
                                last_rx = std::time::Instant::now();
                            }
                            Some(Err(_)) | None => break,
                        },
                    }
                }
                write_queue.close();
                writer_task.abort();
                if exit_owner {
                    return;
                }
                if let Some(m) = mux.upgrade() {
                    m.mark_down();
                }
                warn!(%relay, "overlay derp: /derp WS closed; reconnecting");
            }
            Ok(Err(e)) => warn!(%relay, %e, "overlay derp: /derp connect failed"),
            Err(_) => warn!(%relay, "overlay derp: /derp connect timed out"),
        }
        if crate::ws_connect::sleep_backoff_or_wake(jitter_backoff(backoff), &mut wake_rx).await {
            backoff = Duration::from_secs(1);
        } else {
            backoff = (backoff * 2).min(DERP_BACKOFF_MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derp_url_swaps_ws_for_derp() {
        assert_eq!(
            derp_url_from_ws("wss://meshharbor.itachi.fans/ws"),
            "wss://meshharbor.itachi.fans/derp"
        );
        assert_eq!(
            derp_url_from_ws("ws://localhost:3000/ws"),
            "ws://localhost:3000/derp"
        );
        // Non-/ws override: swap the last path segment.
        assert_eq!(derp_url_from_ws("wss://host/control"), "wss://host/derp");
    }

    #[test]
    fn derp_jitter_backoff_stays_bounded_within_10s() {
        for secs in [1, 2, 4, 8, 10, 30] {
            for _ in 0..32 {
                let d = jitter_backoff(Duration::from_secs(secs));
                assert!(d >= Duration::from_millis(250), "too small: {d:?}");
                assert!(d <= DERP_BACKOFF_MAX, "exceeded 10s ceiling: {d:?}");
            }
        }
    }

    /// FR-103 — a token renewed after the owner was spawned is the one its
    /// next dial carries.
    #[test]
    fn each_dial_carries_the_token_in_use_now() {
        let slot = crate::token_slot::TokenSlot::new("first");
        let url = central_url_per_attempt("wss://host/ws", slot.clone(), "t1");
        assert_eq!(
            url().as_deref(),
            Some("wss://host/derp?token=first&role=agent&tid=t1")
        );
        slot.set("renewed".into());
        assert_eq!(
            url().as_deref(),
            Some("wss://host/derp?token=renewed&role=agent&tid=t1")
        );
    }

    /// #2512 — while the control socket's verdict on the token is "refused",
    /// the central relay is not dialled at all; the socket's next accepted
    /// upgrade, or a renewed token, brings the dial back.
    #[test]
    fn a_refused_token_is_never_dialled() {
        let slot = crate::token_slot::TokenSlot::new("dead");
        let url = central_url_per_attempt("wss://host/ws", slot.clone(), "t1");
        assert!(slot.mark_refused("dead"));
        assert_eq!(url(), None);
        assert!(slot.mark_accepted("dead"));
        assert_eq!(
            url().as_deref(),
            Some("wss://host/derp?token=dead&role=agent&tid=t1")
        );
        assert!(slot.mark_refused("dead"));
        assert_eq!(url(), None);
        assert!(slot.set("renewed".into()));
        assert_eq!(
            url().as_deref(),
            Some("wss://host/derp?token=renewed&role=agent&tid=t1")
        );
    }

    /// A loopback server that answers every upgrade with a plain 401, as
    /// `/derp` does for a gone row and for any lookup error. Returns its
    /// `ws://…/ws` base and a count of the dials it has seen.
    async fn refusing_server() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("ws://{}/ws", listener.local_addr().unwrap());
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = dials.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\
                              Connection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        (base, dials)
    }

    fn dialer(
        base: &str,
        slot: &crate::token_slot::TokenSlot,
        mux: &Arc<DerpMux>,
        outbound_rx: mpsc::Receiver<tunnel_core::transport::derp::OutboundFrame>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(run(
            "central".to_string(),
            true,
            central_url_per_attempt(base, slot.clone(), "t1"),
            mux.registration_frame(),
            Arc::downgrade(mux),
            outbound_rx,
        ))
    }

    /// #2512 ⚠️ — the dialer's OWN 401 never parks it. `/derp` answers 401
    /// for ANY lookup error (a Mongo blip included), so a 401 here keeps the
    /// ordinary backoff and the dialer keeps trying: only the control
    /// socket's verdict holds it.
    #[tokio::test]
    async fn a_derp_401_alone_never_parks_the_dialer() {
        let (base, dials) = refusing_server().await;
        let slot = crate::token_slot::TokenSlot::new("live");
        let (mux, outbound_rx) = DerpMux::new([7u8; 32]);
        let task = dialer(&base, &slot, &mux, outbound_rx);
        tokio::time::sleep(Duration::from_millis(3500)).await;
        task.abort();
        let n = dials.load(std::sync::atomic::Ordering::SeqCst);
        // Dials at ~0 s, ~1 s and ~3 s on the 1 s → 2 s backoff.
        assert!(n >= 2, "a 401 must not stop the dialer: {n} dial(s)");
        assert!(!slot.is_refused(), "and it never marks the slot");
    }

    /// #2512 — a refused enrollment's dialer sends nothing, and a renewed
    /// token brings it back on its next step.
    #[tokio::test]
    async fn a_refused_enrollment_dials_nothing_until_its_token_changes() {
        let (base, dials) = refusing_server().await;
        let slot = crate::token_slot::TokenSlot::new("gone");
        assert!(slot.mark_refused("gone"));
        let (mux, outbound_rx) = DerpMux::new([8u8; 32]);
        let task = dialer(&base, &slot, &mux, outbound_rx);
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a refused token is never dialled"
        );
        assert!(slot.set("renewed".into()));
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        while dials.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "a renewed token is dialled within one backoff step"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        task.abort();
    }

    #[tokio::test]
    async fn derp_write_queue_never_blocks_under_slow_consumer_and_prioritizes_control() {
        let queue = DerpWriteQueue::new(4);
        let now = Instant::now();
        // Enqueue 10 data frames into a 4-slot queue without any consumer:
        // returns immediately with drop-oldest eviction (retains 6..=9).
        for i in 0u8..10 {
            assert!(queue.enqueue_data(now, vec![i]));
        }
        assert_eq!(queue.dropped_backpressure(), 6);

        // Enqueue control Ping/Pong: must dequeue STRICTLY before any data frame!
        assert!(queue.enqueue_ctrl(Message::Ping(vec![0xAA].into())));
        assert!(queue.enqueue_ctrl(Message::Pong(vec![0xBB].into())));

        let weak: Weak<DerpMux> = Weak::new();
        assert_eq!(
            queue.next_msg(None, &weak).await,
            Some(Message::Ping(vec![0xAA].into()))
        );
        assert_eq!(
            queue.next_msg(None, &weak).await,
            Some(Message::Pong(vec![0xBB].into()))
        );
        for expected in 6u8..10 {
            assert_eq!(
                queue.next_msg(None, &weak).await,
                Some(Message::Binary(vec![expected].into()))
            );
        }
        assert_eq!(queue.dropped_stale(), 0);

        // Writer loop against a stalled sink times out cleanly without ever
        // blocking the producer.
        struct StalledSink;
        impl Sink<Message> for StalledSink {
            type Error = ();
            fn poll_ready(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), Self::Error>> {
                std::task::Poll::Pending
            }
            fn start_send(
                self: std::pin::Pin<&mut Self>,
                _item: Message,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), Self::Error>> {
                std::task::Poll::Pending
            }
            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), Self::Error>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let stalled_q = DerpWriteQueue::new(4);
        let (done_tx, done_rx) = oneshot::channel();
        let writer = tokio::spawn(run_writer_loop(
            StalledSink,
            stalled_q.clone(),
            None,
            Weak::new(),
            Duration::from_millis(40),
            done_tx,
        ));
        for i in 0u8..20 {
            let _ = stalled_q.enqueue_data(Instant::now(), vec![i]);
        }
        let reason = tokio::time::timeout(Duration::from_secs(2), done_rx)
            .await
            .expect("stalled writer must time out promptly")
            .expect("done channel");
        assert_eq!(reason, "ws send timed out");
        let _ = writer.await;
    }
}
