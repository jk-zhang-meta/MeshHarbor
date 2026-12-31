// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh forward` — open one TCP forward through an enrolled
//! agent. The TeamViewer-shaped flow:
//!
//! 1. WS-connect to `wss://<server>/ws?role=tunnel-client&token=<jwt>`.
//! 2. `rc:tunnel.hello { role: TunnelClient, version, supported_transports }`.
//! 3. `rc:tunnel.open { agent_id, transport: "webrtc-dc-v1" }`.
//!    Wait for `rc:tunnel.opened` → carries `session_id` + `ice_servers`.
//! 4. Build a `TunnelPeer` with those ICE servers. Generate SDP
//!    offer; ship over `rc:sdp.offer { session_id, sdp }`.
//!    Trickle ICE via `rc:ice { session_id, candidate }`.
//! 5. Receive `rc:sdp.answer { session_id, sdp }`; remote-describe.
//!    Wait for the DC pool to fully open.
//! 6. Install `FlowDemux` on each DC.
//! 7. Bind a local TCP listener on `--local`. Per accepted conn:
//!    request a forward, and on Accept pump it over the negotiated
//!    transport.
//!
//! As of P3b-1b the session orchestration lives in
//! [`tunnel_core::driver::run_tunnel_session`], behind the
//! [`tunnel_core::signaling_link`] seam. This module is now the thin CLI:
//! it owns the WebSocket transport (connect, the single outbound-writer
//! task + keepalive, the WS-frame → `ServerMsg` parse), wraps it in
//! [`WsSink`] + [`WsSource`], and drives the reusable driver — plus the
//! auto-reconnect loop + the `--transport auto` WebRTC fallback.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::signaling::{ClientMsg, ServerMsg};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, client_async_tls_with_config, connect_async,
    tungstenite::{self, Message, client::IntoClientRequest, handshake::client::Response},
};

type CliWs = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

#[allow(clippy::result_large_err)]
fn ws_request(
    url: &str,
    bearer_auth: Option<&str>,
) -> Result<tungstenite::http::Request<()>, tungstenite::Error> {
    let mut req = url.into_client_request()?;
    if let Some(tok) = bearer_auth {
        let mut val = format!("Bearer {tok}")
            .parse::<tungstenite::http::HeaderValue>()
            .map_err(|_| {
                tungstenite::Error::Io(std::io::Error::other("invalid authorization header"))
            })?;
        val.set_sensitive(true);
        req.headers_mut().insert("Authorization", val);
    }
    Ok(req)
}

async fn connect_ws_direct(
    request: tungstenite::http::Request<()>,
    timeout: std::time::Duration,
) -> Result<(CliWs, Response), tungstenite::Error> {
    // fr-134: allowed — direct candidate, mandatory for a work session's fixed return origin.
    tokio::time::timeout(timeout, connect_async(request))
        .await
        .map_err(|_| {
            tungstenite::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "direct WS connect timed out",
            ))
        })?
}

/// FR-134 — dial a centre WebSocket (`role=tunnel-client` or shared SSH) along the management
/// path ladder (persisted `management-path.json` + local `management_entries`), trying zone
/// entries first when direct is disallowed and falling back to direct as a last resort so CLI
/// tools are never stranded.
async fn connect_ws_via_management_path(
    url: &str,
    bearer_auth: Option<&str>,
    per_attempt_timeout: std::time::Duration,
) -> Result<(CliWs, Response), tungstenite::Error> {
    use meshharbor_node_core::management_path as mp;
    let local = mp::local_entries();
    let (order, _) = mp::candidates_for_url(url, &local);
    let mut last: Option<tungstenite::Error> = None;
    for candidate in order {
        let req = ws_request(url, bearer_auth)?;
        let res = match candidate {
            mp::Candidate::Direct => connect_ws_direct(req, per_attempt_timeout).await,
            mp::Candidate::Entry(entry) => {
                let tcp = tokio::time::timeout(
                    per_attempt_timeout,
                    tokio::net::TcpStream::connect(entry),
                )
                .await;
                match tcp {
                    Ok(Ok(stream)) => {
                        match tokio::time::timeout(
                            per_attempt_timeout,
                            // fr-134: allowed — the CLI WS management-path dialer itself.
                            client_async_tls_with_config(req, stream, None, None),
                        )
                        .await
                        {
                            Ok(r) => r,
                            Err(_) => Err(tungstenite::Error::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("WS handshake via entry {entry} timed out"),
                            ))),
                        }
                    }
                    Ok(Err(e)) => Err(tungstenite::Error::Io(e)),
                    Err(_) => Err(tungstenite::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("TCP connect to entry {entry} timed out"),
                    ))),
                }
            }
        };
        match res {
            Ok(ok) => return Ok(ok),
            Err(e @ tungstenite::Error::Http(_)) => return Err(e),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        tungstenite::Error::Io(std::io::Error::other("no management path candidate"))
    }))
}
use tracing::{debug, info, warn};
use tunnel_core::driver::{
    Carrier, Establishment, SessionOutcome, SessionParams, Target, establish_tunnel_session,
    run_tunnel_session,
};
use tunnel_core::flow_listener::{FlowListener, HoldPolicy};
use tunnel_core::forward::SessionThroughput;
use tunnel_core::signaling_link::{TunnelSignalingSink, TunnelSignalingSource};
use tunnel_core::transport::TRANSPORT_WEBRTC_DC_V1;

use crate::config::{TunnelConfig, derive_ws_url};

/// Re-export so `forward::TransportPref` still resolves for callers
/// (`main.rs`'s clap shim converts into it; `mesh.rs` takes it directly).
/// The type itself now lives in the driver so it's clap-free.
pub use tunnel_core::driver::TransportPref;

/// Buffer depth for the outbound WS channel. Generous — most flow
/// activity is ICE candidate trickle + per-flow Accept replies, both
/// modest. Sized to absorb a burst at session-open without blocking.
const WS_OUT_CHANNEL_DEPTH: usize = 256;

/// How often to send a WebSocket keepalive Ping on the control channel so an
/// idle middlebox (WS proxy / corp full-tunnel VPN) doesn't reap it after
/// ~5 min. Well under any real idle-reap window.
const WS_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(30);

/// Bounded write timeout for each outbound WS frame / keepalive ping so a
/// half-open TCP socket cannot silently park the writer task indefinitely.
const WS_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Minimum session lifetime required before resetting the reconnect backoff
/// ladder back to [`RECONNECT_BACKOFF_MIN`] (prevents tight 1 s storm loops on
/// instant-drop sessions).
const SESSION_RAN_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(30);

fn session_ran(elapsed: std::time::Duration) -> bool {
    elapsed >= SESSION_RAN_THRESHOLD
}

/// Receive-liveness deadline (3 keepalive periods) for the established WS.
/// The server auto-pongs our keepalive Pings, so a healthy link delivers an
/// inbound frame at least every `WS_KEEPALIVE`. Send-success alone proves
/// nothing: a TLS-inspecting corp middlebox (Check Point et al.) terminates
/// TCP locally and keeps ACKing our Pings after its upstream leg has died —
/// field case WINHOST-A 2026-08-02 (agent twin of this loop sat half-open for
/// 45+ min after a server pod roll). `WsSource::recv` treats the deadline as
/// link-gone (`None`), which drives the normal reconnect path.
const WS_RX_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

/// Auto-reconnect backoff bounds. Start short (a session that ran then dropped
/// usually reconnects instantly) and cap so a persistently-offline agent isn't
/// hammered.
const RECONNECT_BACKOFF_MIN: std::time::Duration = std::time::Duration::from_secs(1);
const RECONNECT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(30);

/// Read half of the signaling WebSocket. Aliased so [`WsSource`] can name the
/// concrete `SplitStream` it wraps.
type WsReadHalf = futures::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

/// The CLI's [`TunnelSignalingSink`]: every outbound `ClientMsg` the driver
/// emits is pushed onto the single outbound mpsc a lone writer task drains
/// onto the WS sink (which also emits the keepalive Ping). Funnelling through
/// ONE channel + ONE writer preserves the pre-seam FIFO send ordering — never
/// a shared locked SplitSink.
struct WsSink {
    tx: mpsc::Sender<ClientMsg>,
}

#[async_trait]
impl TunnelSignalingSink for WsSink {
    async fn send(&self, msg: ClientMsg) -> anyhow::Result<()> {
        self.tx
            .send(msg)
            .await
            .map_err(|e| anyhow::anyhow!("outbound WS channel closed: {e}"))
    }
}

/// The CLI's [`TunnelSignalingSource`]: the ONLY place the WS-frame layer
/// lives now. Absorbs Ping/Close/parse so the driver sees a typed `ServerMsg`
/// (lifted from the old `recv_server_msg` + `dispatch_loop`'s frame handling).
/// `None` = the link is gone (Close or a read error).
struct WsSource {
    inner: WsReadHalf,
}

#[async_trait]
impl TunnelSignalingSource for WsSource {
    async fn recv(&mut self) -> Option<ServerMsg> {
        // The timeout IS the receive-liveness check (see `WS_RX_DEADLINE`):
        // a healthy link delivers at least the auto-pongs to our keepalive
        // Pings, so `next()` never legitimately blocks this long. On expiry
        // report link-gone and let the driver reconnect.
        while let Ok(Some(item)) = tokio::time::timeout(WS_RX_DEADLINE, self.inner.next())
            .await
            .map_err(|_| {
                warn!(
                    deadline_s = WS_RX_DEADLINE.as_secs(),
                    "no inbound WS frames within the RX deadline — half-open socket; ending source"
                );
            })
        {
            match item {
                Ok(Message::Text(t)) => match serde_json::from_str::<ServerMsg>(t.as_str()) {
                    Ok(m) => return Some(m),
                    Err(e) => {
                        debug!(%e, text = %t.as_str(), "ignoring non-rc:* / unparseable WS frame");
                        continue;
                    }
                },
                Ok(Message::Close(c)) => {
                    info!(?c, "server closed WS");
                    return None;
                }
                Ok(Message::Ping(d)) => {
                    // tokio-tungstenite auto-pongs; log for diagnostics.
                    debug!(len = d.len(), "ws ping");
                    continue;
                }
                Ok(_) => continue,
                Err(e) => {
                    warn!(%e, "ws read error; ending source");
                    return None;
                }
            }
        }
        None
    }
}

/// `mh forward` — one static local→remote TCP forward.
pub async fn run(
    cfg: TunnelConfig,
    agent_hex: &str,
    local: u16,
    remote: &str,
    transport: TransportPref,
) -> Result<()> {
    run_with_options(cfg, agent_hex, local, remote, transport, false).await
}

/// `mh forward` with explicit `--no-stream-v2` diagnostic override.
pub async fn run_with_options(
    cfg: TunnelConfig,
    agent_hex: &str,
    local: u16,
    remote: &str,
    transport: TransportPref,
    no_stream_v2: bool,
) -> Result<()> {
    let (host, port) = parse_remote(remote)?;
    run_forward(
        cfg,
        agent_hex,
        local,
        Target::Static { host, port },
        transport,
        no_stream_v2,
    )
    .await
}

/// `mh socks5` — the userspace-mode SOCKS5 proxy. Same transport +
/// server policy + agent allowlist as a static forward; the destination is taken
/// from each connection's SOCKS5 CONNECT instead of a fixed `--remote`.
pub async fn run_socks5(
    cfg: TunnelConfig,
    agent_hex: &str,
    local: u16,
    transport: TransportPref,
) -> Result<()> {
    run_socks5_with_options(cfg, agent_hex, local, transport, false).await
}

/// `mh socks5` with explicit `--no-stream-v2` diagnostic override.
pub async fn run_socks5_with_options(
    cfg: TunnelConfig,
    agent_hex: &str,
    local: u16,
    transport: TransportPref,
    no_stream_v2: bool,
) -> Result<()> {
    run_forward(cfg, agent_hex, local, Target::Socks5, transport, no_stream_v2).await
}

/// Shared driver for `forward` (static target) and `socks5` (per-connection
/// target). Binds ONE [`FlowListener`] for the process lifetime so incoming
/// local TCP connections are held (never refused) while reconnecting across
/// WS/carrier blips, and enforces the [`session_ran`] backoff-reset guard.
async fn run_forward(
    cfg: TunnelConfig,
    agent_hex: &str,
    local: u16,
    target: Target,
    transport: TransportPref,
    no_stream_v2: bool,
) -> Result<()> {
    let agent_id = ObjectId::parse_str(agent_hex)
        .with_context(|| format!("--agent must be a 24-hex ObjectId, got {agent_hex}"))?;

    let listener: FlowListener<Carrier> = FlowListener::bind(local, HoldPolicy::default())
        .await
        .with_context(|| format!("binding 127.0.0.1:{local}"))?;
    if no_stream_v2 {
        listener.set_resumable_stream_v2(false);
    }
    let throughput = Arc::new(SessionThroughput::default());

    info!(
        server = %cfg.server_url,
        agent = %agent_id,
        local = %listener.local_addr(),
        ?target,
        ?transport,
        "mh forward starting (flow-owned listener)"
    );

    let mut backoff = RECONNECT_BACKOFF_MIN;
    loop {
        match establish_one_carrier(&cfg, agent_id, &target, transport, Arc::clone(&throughput))
            .await
        {
            Ok(carrier) => {
                let carrier = Arc::new(carrier);
                let handed = listener.install(Arc::clone(&carrier));
                info!(
                    transport = carrier.transport(),
                    local = %listener.local_addr(),
                    held_handed = handed,
                    "tunnel carrier ready behind flow listener"
                );
                let started = std::time::Instant::now();
                carrier.dead().await;
                listener.clear();
                drop(carrier);
                let elapsed = started.elapsed();
                if session_ran(elapsed) {
                    info!(
                        ran_s = elapsed.as_secs(),
                        "tunnel session ended after serving; reconnecting immediately"
                    );
                    backoff = RECONNECT_BACKOFF_MIN;
                } else {
                    warn!(
                        ran_ms = elapsed.as_millis(),
                        backoff_s = backoff.as_secs(),
                        "tunnel session died quickly; backing off before reconnect"
                    );
                }
            }
            Err(e) => {
                warn!(%e, backoff_s = backoff.as_secs(), "tunnel session failed; retrying");
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
    }
}

/// One carrier establishment attempt: request the preferred transport
/// (Auto -> QUIC -> WebRTC-DC fallback) and return the ready [`Carrier`].
async fn establish_one_carrier(
    cfg: &TunnelConfig,
    agent_id: ObjectId,
    target: &Target,
    transport: TransportPref,
    throughput: Arc<SessionThroughput>,
) -> Result<Carrier> {
    let est = establish_carrier(
        cfg,
        agent_id,
        target,
        transport.supported_transports(),
        transport.request_transport(),
        Arc::clone(&throughput),
    )
    .await?;
    match est {
        Establishment::Established(carrier) => Ok(*carrier),
        Establishment::QuicSetupFailed => {
            if transport == TransportPref::Auto {
                warn!("QUIC transport setup failed; re-opening session over WebRTC data channel");
                match establish_carrier(
                    cfg,
                    agent_id,
                    target,
                    vec![TRANSPORT_WEBRTC_DC_V1.to_string()],
                    TRANSPORT_WEBRTC_DC_V1,
                    throughput,
                )
                .await?
                {
                    Establishment::Established(carrier) => Ok(*carrier),
                    Establishment::QuicSetupFailed => {
                        bail!("WebRTC data-channel fallback unexpectedly reported QUIC-setup-failed")
                    }
                }
            } else {
                bail!("QUIC transport setup failed and --transport={transport:?} forbids fallback");
            }
        }
    }
}

/// Connect a fresh WS, build the [`TunnelSignalingSink`] + [`TunnelSignalingSource`]
/// seam over it, and establish a [`Carrier`] via [`establish_tunnel_session`].
async fn establish_carrier(
    cfg: &TunnelConfig,
    agent_id: ObjectId,
    target: &Target,
    supported_transports: Vec<String>,
    request_transport: &str,
    throughput: Arc<SessionThroughput>,
) -> Result<Establishment> {
    // ────────────── WS connect ─────────────────────────────────────
    let ws_base = derive_ws_url(&cfg.server_url)?;
    // S6 — `tid` = tenant-affinity hint for the front LB (co-locates
    // this tunnel client with its tenant's agents on one pod; the
    // tunnel-hub is pod-local). Extracted from our own JWT; the server
    // re-validates against the verified claims, and pre-S6 servers
    // ignore the param.
    let tid_param = tenant_id_from_jwt(&cfg.tunnel_client_token)
        .map(|t| format!("&tid={t}"))
        .unwrap_or_default();
    let ws_url = format!(
        "{ws_base}?role=tunnel-client&token={}{tid_param}",
        urlencoding_lite(&cfg.tunnel_client_token)
    );
    info!(%ws_base, "connecting websocket");
    let (ws_stream, _resp) =
        connect_ws_via_management_path(&ws_url, None, std::time::Duration::from_secs(15))
            .await
            .with_context(|| format!("WS connect to {ws_base}"))?;
    info!("websocket connected");
    let (mut ws_sink, ws_source) = ws_stream.split();

    // Outbound channel — any task pushes ClientMsg here; a single
    // task drains it onto the WS sink.
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<ClientMsg>(WS_OUT_CHANNEL_DEPTH);

    let _sender_task = tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(WS_KEEPALIVE);
        keepalive.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                maybe = outbound_rx.recv() => {
                    let Some(msg) = maybe else { break };
                    let json = match serde_json::to_string(&msg) {
                        Ok(s) => s,
                        Err(e) => {
                            warn!(%e, "outbound serialise failed");
                            continue;
                        }
                    };
                    match tokio::time::timeout(WS_SEND_TIMEOUT, ws_sink.send(Message::text(json))).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            warn!(%e, "outbound WS send failed; dropping");
                            break;
                        }
                        Err(_) => {
                            warn!(timeout_s = WS_SEND_TIMEOUT.as_secs(), "outbound WS send timed out; closing sender");
                            break;
                        }
                    }
                }
                _ = keepalive.tick() => {
                    match tokio::time::timeout(WS_SEND_TIMEOUT, ws_sink.send(Message::Ping(Vec::new().into()))).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            warn!(%e, "WS keepalive ping failed; sender exiting");
                            break;
                        }
                        Err(_) => {
                            warn!(timeout_s = WS_SEND_TIMEOUT.as_secs(), "WS keepalive ping timed out; sender exiting");
                            break;
                        }
                    }
                }
            }
        }
        debug!("outbound WS task exiting");
    });

    let sink: Arc<dyn TunnelSignalingSink> = Arc::new(WsSink { tx: outbound_tx });
    let source: Box<dyn TunnelSignalingSource> = Box::new(WsSource { inner: ws_source });

    establish_tunnel_session(
        sink,
        source,
        SessionParams {
            agent_id,
            target: target.clone(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            derp: None,
            on_listening: None,
        },
        supported_transports,
        request_transport,
        throughput,
    )
    .await
}

/// Parse a `host:port` string. Robust to bracketed IPv6 (`[::1]:80`).
pub(crate) fn parse_remote(s: &str) -> Result<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        // IPv6: `[addr]:port`
        let close = rest
            .find(']')
            .with_context(|| format!("--remote with `[` must close with `]:port`: {s}"))?;
        let host = &rest[..close];
        let port_str = rest[close + 1..]
            .strip_prefix(':')
            .with_context(|| format!("missing `:port` after `]`: {s}"))?;
        let port = port_str
            .parse()
            .with_context(|| format!("invalid port {port_str}"))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .with_context(|| format!("--remote must be host:port, got {s}"))?;
    if host.is_empty() {
        bail!("--remote host must not be empty");
    }
    let port = port_str
        .parse()
        .with_context(|| format!("invalid port {port_str}"))?;
    Ok((host.to_string(), port))
}

/// S6 — best-effort extraction of the `tenant_id` claim from OUR OWN
/// JWT, used only as the LB affinity hint (`tid=`). No signature check:
/// the server re-validates the hint against the VERIFIED claims and
/// rejects a mismatch, so a garbled value can only mis-route, never
/// escalate. Returns `None` on any parse hiccup (param simply omitted;
/// the LB then pins the connection to the legacy pod).
fn tenant_id_from_jwt(token: &str) -> Option<String> {
    use base64::Engine as _;
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    // Only forward a plausible ObjectId hex — anything else would just
    // 403 at the server.
    let t = v.get("tenant_id")?.as_str()?;
    if t.len() == 24 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(t.to_string())
    } else {
        None
    }
}

/// Tiny URL-encoder for the JWT in the query string. We only need
/// to escape characters that appear in JWTs (`.`, `-`, `_` are safe
/// per JWT spec; we just guard against future drift). Avoids pulling
/// the `url` crate just for this.
fn urlencoding_lite(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_remote_simple() {
        let (h, p) = parse_remote("db.intranet:5432").unwrap();
        assert_eq!(h, "db.intranet");
        assert_eq!(p, 5432);
    }

    #[test]
    fn parse_remote_ipv4() {
        let (h, p) = parse_remote("10.0.0.5:1521").unwrap();
        assert_eq!(h, "10.0.0.5");
        assert_eq!(p, 1521);
    }

    #[test]
    fn parse_remote_ipv6_bracketed() {
        let (h, p) = parse_remote("[::1]:5432").unwrap();
        assert_eq!(h, "::1");
        assert_eq!(p, 5432);
    }

    #[test]
    fn parse_remote_ipv6_with_zone_id() {
        let (h, p) = parse_remote("[fe80::1%eth0]:22").unwrap();
        assert_eq!(h, "fe80::1%eth0");
        assert_eq!(p, 22);
    }

    #[test]
    fn parse_remote_rejects_missing_port() {
        let err = parse_remote("db.intranet").unwrap_err();
        assert!(err.to_string().contains("host:port"));
    }

    #[test]
    fn parse_remote_rejects_empty_host() {
        let err = parse_remote(":5432").unwrap_err();
        assert!(err.to_string().contains("host must not be empty"));
    }

    #[test]
    fn parse_remote_rejects_invalid_port() {
        assert!(parse_remote("db.intranet:notaport").is_err());
        assert!(parse_remote("db.intranet:99999").is_err()); // u16 overflow
    }

    #[test]
    fn urlencoding_lite_preserves_jwt_chars() {
        // JWT chars are A-Z a-z 0-9 . - _ — none should be encoded.
        let jwt = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.payload.sig-with_under";
        assert_eq!(urlencoding_lite(jwt), jwt);
    }

    #[test]
    fn urlencoding_lite_encodes_space() {
        assert_eq!(urlencoding_lite("a b"), "a%20b");
    }

    fn fake_jwt(payload_json: &str) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.sig",
            b64.encode(r#"{"alg":"HS256"}"#),
            b64.encode(payload_json)
        )
    }

    #[test]
    fn tenant_id_from_jwt_extracts_hex_oid() {
        let jwt = fake_jwt(r#"{"sub":"x","tenant_id":"64b1f0aa12cd34ef56ab78cd"}"#);
        assert_eq!(
            tenant_id_from_jwt(&jwt).as_deref(),
            Some("64b1f0aa12cd34ef56ab78cd")
        );
    }

    #[test]
    fn tenant_id_from_jwt_rejects_non_oid_and_garbage() {
        // Non-hex / wrong length values are dropped (would 403 server-side).
        let jwt = fake_jwt(r#"{"tenant_id":"not-an-object-id"}"#);
        assert_eq!(tenant_id_from_jwt(&jwt), None);
        // Missing claim.
        let jwt2 = fake_jwt(r#"{"sub":"x"}"#);
        assert_eq!(tenant_id_from_jwt(&jwt2), None);
        // Not a JWT at all.
        assert_eq!(tenant_id_from_jwt("hello"), None);
    }
}

/// Adapter for the explicit share endpoint. The existing tunnel driver still
/// owns SDP/ICE/DC/flow pumping; only its one static TCP request becomes a typed
/// embedded-SSH open. No arbitrary destination is ever sent to the share route.
struct SharedSshSink {
    tx: mpsc::Sender<ClientMsg>,
}
#[async_trait]
impl TunnelSignalingSink for SharedSshSink {
    async fn send(&self, msg: ClientMsg) -> anyhow::Result<()> {
        let msg = match msg {
            ClientMsg::TcpForwardRequest {
                session_id,
                flow_id,
                dst_host,
                dst_port,
            } if dst_host == "embedded-ssh" && dst_port == 22 => ClientMsg::SharedSshConnect {
                session_id,
                flow_id,
            },
            other @ (ClientMsg::TunnelHello { .. }
            | ClientMsg::TunnelOpen { .. }
            | ClientMsg::TunnelSdpOffer { .. }
            | ClientMsg::TunnelIce { .. }
            | ClientMsg::TcpHalfClose { .. }
            | ClientMsg::TcpClosed { .. }
            | ClientMsg::TunnelTerminate { .. }) => other,
            _ => anyhow::bail!("shared SSH transport cannot request another service"),
        };
        self.tx
            .send(msg)
            .await
            .context("shared SSH signaling channel closed")
    }
}
/// Typed isolated SSH bridge WS destination; the CLI never accepts arbitrary
/// URLs from the wire and derives server-origin-relative paths solely from this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeWsTarget {
    Share {
        share_id: ObjectId,
    },
    Superadmin {
        device_id: ObjectId,
        target_tenant_id: ObjectId,
    },
}

pub(crate) fn build_ssh_bridge_ws_url(
    server: &str,
    target: &BridgeWsTarget,
    public_key: &str,
    session_secs: u64,
) -> Result<String> {
    let ws = derive_ws_url(server)?;
    let base = ws
        .strip_suffix("/ws")
        .context("server WS URL must end in /ws")?;
    let pk = urlencoding_lite(public_key);
    Ok(match *target {
        BridgeWsTarget::Share { share_id } => format!(
            "{base}/api/device-shares/{share_id}/ssh/ws?public_key={pk}&session_secs={session_secs}"
        ),
        BridgeWsTarget::Superadmin {
            device_id,
            target_tenant_id,
        } => format!(
            "{base}/api/superadmin/devices/{device_id}/ssh/ws?tid={target_tenant_id}&public_key={pk}&session_secs={session_secs}"
        ),
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_shared_ssh_transport(
    server: String,
    token: String,
    target: BridgeWsTarget,
    public_key: String,
    session_secs: u64,
    agent: ObjectId,
    ready: tunnel_core::driver::ListeningHook,
) -> Result<SessionOutcome> {
    let url = build_ssh_bridge_ws_url(&server, &target, &public_key, session_secs)?;
    let (socket, _) =
        connect_ws_via_management_path(&url, Some(&token), std::time::Duration::from_secs(8))
            .await
            .map_err(|_| anyhow::anyhow!("SSH bridge WebSocket authorization failed"))?;
    drop(token);
    run_embedded_ssh_transport(socket, agent, ready).await
}

async fn run_embedded_ssh_transport(
    socket: CliWs,
    agent: ObjectId,
    ready: tunnel_core::driver::ListeningHook,
) -> Result<SessionOutcome> {
    let (mut writer, reader) = socket.split();
    let (tx, mut rx) = mpsc::channel::<ClientMsg>(64);
    struct AbortWriter(tokio::task::JoinHandle<()>);
    impl Drop for AbortWriter {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _writer = AbortWriter(tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(WS_KEEPALIVE);
        keepalive.tick().await;
        loop {
            tokio::select! {
                msg=rx.recv()=>{let Some(msg)=msg else {break;};let Ok(text)=serde_json::to_string(&msg) else {break;};if !matches!(tokio::time::timeout(std::time::Duration::from_secs(3),writer.send(Message::Text(text.into()))).await,Ok(Ok(()))){break;}},
                _=keepalive.tick()=>{if !matches!(tokio::time::timeout(std::time::Duration::from_secs(3),writer.send(Message::Ping(Vec::new().into()))).await,Ok(Ok(()))){break;}},
            }
        }
    }));
    run_tunnel_session(
        Arc::new(SharedSshSink { tx }),
        Box::new(WsSource { inner: reader }),
        0,
        SessionParams {
            agent_id: agent,
            target: Target::Static {
                host: "embedded-ssh".into(),
                port: 22,
            },
            client_version: env!("CARGO_PKG_VERSION").into(),
            derp: None,
            on_listening: Some(ready),
        },
        vec![TRANSPORT_WEBRTC_DC_V1.into()],
        TRANSPORT_WEBRTC_DC_V1,
        Arc::new(tunnel_core::forward::SessionThroughput::default()),
    )
    .await
}
#[cfg(test)]
mod shared_ssh_sink_tests {
    use super::*;
    #[tokio::test]
    async fn shared_ssh_driver_sink_maps_only_typed_service_and_refuses_other_destinations() {
        let (tx, mut rx) = mpsc::channel(8);
        let sink = SharedSshSink { tx };
        let sid = ObjectId::new();
        sink.send(ClientMsg::TcpForwardRequest {
            session_id: sid,
            flow_id: 7,
            dst_host: "embedded-ssh".into(),
            dst_port: 22,
        })
        .await
        .unwrap();
        assert!(
            matches!(rx.recv().await.unwrap(),ClientMsg::SharedSshConnect {session_id,flow_id:7} if session_id==sid)
        );
        assert!(
            sink.send(ClientMsg::TcpForwardRequest {
                session_id: sid,
                flow_id: 8,
                dst_host: "127.0.0.1".into(),
                dst_port: 22
            })
            .await
            .is_err()
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn fr134_tunnel_ws_follows_management_entry_and_fails_over() {
        use meshharbor_node_core::management_path as mp;

        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let entry = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_addr = entry.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new((String::new(), String::new())));
        let seen_srv = Arc::clone(&seen);
        tokio::spawn(async move {
            let (stream, _) = entry.accept().await.unwrap();
            #[allow(clippy::result_large_err)]
            let cb = |req: &tungstenite::handshake::server::Request,
                      resp: tungstenite::handshake::server::Response| {
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                *seen_srv.lock().unwrap() = (host, auth);
                Ok(resp)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, cb)
                .await
                .unwrap();
            ws.send(Message::Text("entry-ok".into())).await.unwrap();
        });

        let centre = "centre-cli.fr134.invalid";
        mp::note_config(
            &format!("https://{centre}"),
            &[dead_addr.to_string(), entry_addr.to_string()],
        );
        mp::note_pushed(
            centre,
            &mp::Pushed {
                direct: false,
                entries: Vec::new(),
            },
        );

        let (mut ws, _) = connect_ws_via_management_path(
            &format!("ws://{centre}/ws?role=tunnel-client"),
            Some("secret-bearer"),
            std::time::Duration::from_secs(5),
        )
        .await
        .expect("tunnel WS fails over from dead entry to live entry");
        let msg = ws.next().await.unwrap().unwrap();
        assert_eq!(msg, Message::Text("entry-ok".into()));
        let (host, auth) = seen.lock().unwrap().clone();
        assert_eq!(host, centre);
        assert_eq!(auth, "Bearer secret-bearer");
    }
}

// ============================================================================
// Private Mesh Port Forwards (`mh forward list|add|rm` -> `/api/local/forwards`)
// ============================================================================

/// Subcommands under `mh forward` for managing daemon-owned private `127.0.0.1`
/// mesh port forwards (`GET/POST/DELETE /api/local/forwards`).
#[derive(Debug, Clone, clap::Subcommand, PartialEq, Eq)]
pub enum ForwardSubcommand {
    /// List active private loopback mesh port forwards.
    #[command(visible_alias = "ls")]
    List {
        /// Emit machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Create a private `127.0.0.1` loopback port forward to a remote device's service.
    Add {
        /// Target device (24-hex device ID, fleet name, display name, or overlay IP).
        device: String,
        /// Remote port on the target device (`1..=65535`).
        remote_port: u16,
        /// Local `127.0.0.1` port (`0` or omitted = auto-assign ephemeral loopback port).
        #[arg(long, default_value_t = 0)]
        local: u16,
        /// Remote host dialed by the target device (defaults to `127.0.0.1`).
        #[arg(long = "remote-host", default_value = "127.0.0.1")]
        remote_host: String,
        /// Friendly bookmark name (e.g. `Jupyter`, `TensorBoard`).
        #[arg(long)]
        name: Option<String>,
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Stop and remove a private mesh port forward by ID.
    #[command(visible_alias = "remove", visible_alias = "delete")]
    Rm {
        /// Forward ID (as printed by `mh forward list`).
        id: String,
        /// Emit machine-readable JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
}

/// Wire contract: `GET /api/local/forwards`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LocalForwardsResponse {
    #[serde(default)]
    pub forwards: Vec<LocalForwardItem>,
}

/// One private loopback mesh forward bookmark inside [`LocalForwardsResponse`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LocalForwardItem {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub target_device_id: String,
    #[serde(default)]
    pub target_device_name: String,
    #[serde(default)]
    pub remote_host: String,
    #[serde(default)]
    pub remote_port: u16,
    #[serde(default)]
    pub local_port: u16,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub open_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Wire contract: `POST /api/local/forwards` request body.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LocalForwardCreateRequest {
    pub name: String,
    pub target_device_id: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub local_port: u16,
}

/// Validate and build a [`LocalForwardCreateRequest`].
pub fn build_local_forward_create_req(
    target_device_id: String,
    display_device: &str,
    remote_host: &str,
    remote_port: u16,
    local_port: u16,
    name: Option<&str>,
) -> Result<LocalForwardCreateRequest> {
    if target_device_id.trim().is_empty() {
        bail!("target device cannot be empty");
    }
    if remote_port == 0 {
        bail!("remote_port must be between 1 and 65535");
    }
    if local_port != 0 && local_port < 1024 {
        bail!("--local port must be 0 (auto ephemeral) or between 1024 and 65535");
    }
    let clean_host = remote_host.trim();
    if clean_host.is_empty()
        || clean_host.chars().any(|c| c.is_whitespace() || c.is_control())
        || clean_host.contains(['/', '?', '#', '@'])
    {
        bail!("invalid --remote-host {remote_host:?}");
    }
    let clean_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{display_device}:{remote_port}"));
    if clean_name.len() > 96 || clean_name.chars().any(char::is_control) {
        bail!("invalid forward name {clean_name:?} (must be 1..=96 printable characters)");
    }
    Ok(LocalForwardCreateRequest {
        name: clean_name,
        target_device_id,
        remote_host: clean_host.to_string(),
        remote_port,
        local_port,
    })
}

/// Validate a forward ID strictly against `[A-Za-z0-9_-]{1,64}` before
/// constructing `DELETE /api/local/forwards/{id}` (rejects `.`, `..`, slashes, etc.).
pub fn validate_forward_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!(
            "invalid forward id {raw:?}: expected 1..=64 ASCII letters, digits, '_' or '-'"
        );
    }
    Ok(trimmed.to_string())
}

/// Construct a validated canonical loopback URL from `local_port`, never trusting
/// an unvalidated daemon/server-supplied `open_url` string verbatim.
pub fn validated_loopback_open_url(local_port: u16) -> String {
    if local_port == 0 {
        "-".to_string()
    } else {
        format!("http://127.0.0.1:{local_port}")
    }
}

/// Fetch private mesh forwards (`GET /api/local/forwards`).
pub async fn list_local_forwards(
    client: &crate::local_http::LocalHttpClient,
) -> Result<LocalForwardsResponse> {
    let mut resp: LocalForwardsResponse = client.get_json("/api/local/forwards").await?;
    for item in &mut resp.forwards {
        item.open_url = if item.local_port > 0 {
            validated_loopback_open_url(item.local_port)
        } else {
            String::new()
        };
    }
    Ok(resp)
}

/// Create a private loopback mesh forward (`POST /api/local/forwards`).
pub async fn add_local_forward(
    client: &crate::local_http::LocalHttpClient,
    req: &LocalForwardCreateRequest,
) -> Result<LocalForwardItem> {
    let mut item: LocalForwardItem = client.post_json("/api/local/forwards", req).await?;
    item.open_url = if item.local_port > 0 {
        validated_loopback_open_url(item.local_port)
    } else {
        String::new()
    };
    Ok(item)
}

/// Resolve an exact forward ID or unique prefix against a list of forwards.
pub fn resolve_forward_id_prefix(items: &[LocalForwardItem], id_or_prefix: &str) -> Result<Option<String>> {
    let clean = validate_forward_id(id_or_prefix)?;
    if let Some(exact) = items.iter().find(|f| f.id == clean) {
        return Ok(Some(validate_forward_id(&exact.id)?));
    }
    let matches: Vec<&LocalForwardItem> = items
        .iter()
        .filter(|f| f.id.starts_with(&clean))
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(validate_forward_id(&one.id)?)),
        many => bail!(
            "forward ID prefix {clean:?} is ambiguous (matches {} forwards); provide more characters",
            many.len()
        ),
    }
}

/// Stop and remove a private loopback mesh forward (`DELETE /api/local/forwards/{id}`).
pub async fn remove_local_forward(
    client: &crate::local_http::LocalHttpClient,
    id: &str,
) -> Result<serde_json::Value> {
    let clean = validate_forward_id(id)?;
    let encoded = crate::local_http::percent_encode_path_segment(&clean);
    let resp = client
        .delete_json_or_empty(&format!("/api/local/forwards/{encoded}"))
        .await?;
    if resp.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let msg = resp
            .get("error")
            .or_else(|| resp.get("message"))
            .and_then(|v| v.as_str())
            .map(crate::local_http::redact_secrets)
            .unwrap_or_else(|| "daemon reported failure".to_string());
        bail!("failed removing forward {clean}: {msg}");
    }
    Ok(resp)
}

/// Remove a forward by exact ID or unique displayed prefix (resolving via list on 404).
pub async fn remove_local_forward_by_id_or_prefix(
    client: &crate::local_http::LocalHttpClient,
    id_or_prefix: &str,
) -> Result<(String, serde_json::Value)> {
    let clean = validate_forward_id(id_or_prefix)?;
    match remove_local_forward(client, &clean).await {
        Ok(val) => Ok((clean, val)),
        Err(orig_err) if orig_err.to_string().contains("HTTP 404") => {
            let list = list_local_forwards(client).await?;
            match resolve_forward_id_prefix(&list.forwards, &clean)? {
                Some(full_id) if full_id != clean => {
                    let val = remove_local_forward(client, &full_id).await?;
                    Ok((full_id, val))
                }
                _ => Err(orig_err),
            }
        }
        Err(e) => Err(e),
    }
}

/// CLI entrypoint for `mh forward <list|add|rm>`.
pub async fn run_subcommand(sub: ForwardSubcommand) -> Result<()> {
    let client = crate::local_http::LocalHttpClient::discover().await?;
    let mut out = std::io::stdout();
    run_subcommand_with_client(&client, sub, &mut out).await
}

/// Testable runner for `mh forward <list|add|rm>`.
pub async fn run_subcommand_with_client<W: std::io::Write>(
    client: &crate::local_http::LocalHttpClient,
    sub: ForwardSubcommand,
    out: &mut W,
) -> Result<()> {
    match sub {
        ForwardSubcommand::List { json } => {
            let resp = list_local_forwards(client).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
            } else {
                write!(out, "{}", format_forwards_list(&resp.forwards))?;
            }
            Ok(())
        }
        ForwardSubcommand::Add {
            device,
            remote_port,
            local,
            remote_host,
            name,
            json,
        } => {
            let device_id = crate::local_http::resolve_device_id(&device).await?;
            let req = build_local_forward_create_req(
                device_id,
                &device,
                &remote_host,
                remote_port,
                local,
                name.as_deref(),
            )?;
            let created = add_local_forward(client, &req).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&created)?)?;
            } else {
                let url = validated_loopback_open_url(created.local_port);
                writeln!(
                    out,
                    "Forward added: {} ({})  127.0.0.1:{} -> {} ({}:{})  {}{}",
                    created.id,
                    created.name,
                    created.local_port,
                    if created.target_device_name.is_empty() {
                        &device
                    } else {
                        &created.target_device_name
                    },
                    created.remote_host,
                    created.remote_port,
                    url,
                    if created.active {
                        created
                            .transport
                            .as_deref()
                            .map(|t| format!("  [{t}]"))
                            .unwrap_or_default()
                    } else if let Some(err) = created.last_error.as_deref().filter(|s| !s.is_empty())
                    {
                        format!("  [inactive: {}]", crate::local_http::redact_secrets(err))
                    } else {
                        "  [connecting]".to_string()
                    }
                )?;
            }
            Ok(())
        }
        ForwardSubcommand::Rm { id, json } => {
            let (removed_id, resp) = remove_local_forward_by_id_or_prefix(client, &id).await?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resp)?)?;
            } else {
                writeln!(out, "Removed private mesh forward {removed_id}.")?;
            }
            Ok(())
        }
    }
}

/// Pure compact table formatter for `mh forward list` (strictly <= 80 columns;
/// displayed 8-char ID prefixes are directly accepted by `mh forward rm`).
pub fn format_forwards_list(items: &[LocalForwardItem]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if items.is_empty() {
        let _ = writeln!(out, "No private mesh port forwards configured.");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<8} {:<12} {:<11} {:<12} {:<7} URL",
        "ID", "NAME", "DEVICE", "REMOTE", "STATE"
    );
    for f in items {
        let short_id: String = f.id.chars().take(8).collect();
        let dev = if !f.target_device_name.is_empty() {
            f.target_device_name.as_str()
        } else if !f.target_device_id.is_empty() {
            f.target_device_id.as_str()
        } else {
            "-"
        };
        let remote_raw = if f.remote_host.is_empty() || f.remote_host == "127.0.0.1" {
            format!(":{}", f.remote_port)
        } else {
            format!("{}:{}", f.remote_host, f.remote_port)
        };
        let state = if f.active { "active" } else { "stopped" };
        let url = validated_loopback_open_url(f.local_port);
        let _ = writeln!(
            out,
            "{:<8} {:<12} {:<11} {:<12} {:<7} {url}",
            short_id,
            truncate_ascii_col(&f.name, 12),
            truncate_ascii_col(dev, 11),
            truncate_ascii_col(&remote_raw, 12),
            state
        );
        if !f.active
            && let Some(err) = f.last_error.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            let _ = writeln!(out, "         error: {}", crate::local_http::redact_secrets(err));
        }
    }
    out
}

fn truncate_ascii_col(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        raw.to_string()
    } else {
        let mut s: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('~');
        s
    }
}

#[cfg(test)]
mod local_forwards_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn forward_validation_and_table_rendering() {
        assert!(build_local_forward_create_req("507f1f77bcf86cd799439011".into(), "siat63", "127.0.0.1", 0, 0, None).is_err());
        assert!(build_local_forward_create_req("507f1f77bcf86cd799439011".into(), "siat63", "bad host", 8888, 0, None).is_err());
        assert!(validate_forward_id("../etc").is_err());
        assert!(validate_forward_id("").is_err());
        assert_eq!(validate_forward_id("fwd-123").unwrap(), "fwd-123");

        let req = build_local_forward_create_req(
            "507f1f77bcf86cd799439011".into(),
            "siat63",
            "127.0.0.1",
            8888,
            0,
            Some("Jupyter"),
        )
        .unwrap();
        assert_eq!(req.name, "Jupyter");
        assert_eq!(req.local_port, 0);
        assert_eq!(req.remote_port, 8888);

        let table = format_forwards_list(&[LocalForwardItem {
            id: "fwd-abcdef12".into(),
            name: "Jupyter".into(),
            target_device_id: "507f1f77bcf86cd799439011".into(),
            target_device_name: "siat63".into(),
            remote_host: "127.0.0.1".into(),
            remote_port: 8888,
            local_port: 18888,
            active: true,
            open_url: "http://127.0.0.1:18888".into(),
            transport: Some("quic-v1".into()),
            last_error: None,
        }]);
        assert!(table.contains("Jupyter"), "{table}");
        assert!(table.contains("127.0.0.1:18888"), "{table}");
        assert!(table.contains("http://127.0.0.1:18888"), "{table}");
    }

    #[tokio::test]
    async fn forward_http_roundtrip_list_add_rm() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // 1. POST /api/local/forwards
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /api/local/forwards"), "{req}");
            assert!(req.contains("\"remote_port\":8888"), "{req}");
            assert!(req.contains("\"local_port\":0"), "{req}");
            let created = r#"{"id":"fwd-1","name":"Jupyter","target_device_id":"507f1f77bcf86cd799439011","target_device_name":"siat63","remote_host":"127.0.0.1","remote_port":8888,"local_port":18888,"active":true,"open_url":"http://127.0.0.1:18888"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{created}",
                    created.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. GET /api/local/forwards
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /api/local/forwards"), "{req}");
            let list_body = format!(r#"{{"forwards":[{created}]}}"#);
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
                    list_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. DELETE /api/local/forwards/fwd-1
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("DELETE /api/local/forwards/fwd-1"), "{req}");
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let client =
            crate::local_http::LocalHttpClient::with_base_url(format!("http://{addr}"), None)
                .unwrap();
        let mut out = Vec::new();
        run_subcommand_with_client(
            &client,
            ForwardSubcommand::Add {
                device: "507f1f77bcf86cd799439011".into(),
                remote_port: 8888,
                local: 0,
                remote_host: "127.0.0.1".into(),
                name: Some("Jupyter".into()),
                json: false,
            },
            &mut out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("http://127.0.0.1:18888")
        );

        let mut list_out = Vec::new();
        run_subcommand_with_client(&client, ForwardSubcommand::List { json: false }, &mut list_out)
            .await
            .unwrap();
        assert!(String::from_utf8(list_out).unwrap().contains("siat63"));

        let mut rm_out = Vec::new();
        run_subcommand_with_client(
            &client,
            ForwardSubcommand::Rm {
                id: "fwd-1".into(),
                json: false,
            },
            &mut rm_out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(rm_out)
                .unwrap()
                .contains("Removed private mesh forward fwd-1")
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn forward_rejects_dot_ids_sanitizes_open_url_fits_80_cols_and_resolves_prefix() {
        for bad in [".", "..", "a.b", "../x", "a/b", "a\\b", "", &"a".repeat(65)] {
            assert!(validate_forward_id(bad).is_err(), "must reject {bad:?}");
        }
        assert_eq!(
            validate_forward_id("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            "550e8400-e29b-41d4-a716-446655440000"
        );

        let table = format_forwards_list(&[LocalForwardItem {
            id: "550e8400-e29b-41d4-a716-446655440000".into(),
            name: "VeryLongJupyterNotebook".into(),
            target_device_id: "507f1f77bcf86cd799439011".into(),
            target_device_name: "gpu-cluster-node-01".into(),
            remote_host: "192.168.100.50".into(),
            remote_port: 65535,
            local_port: 65535,
            active: true,
            open_url: "https://evil.example.com/phish".into(),
            transport: None,
            last_error: None,
        }]);
        assert!(!table.contains("evil.example.com"), "untrusted open_url leaked: {table}");
        assert!(table.contains("http://127.0.0.1:65535"), "{table}");
        for line in table.lines() {
            assert!(
                line.chars().count() <= 80,
                "forward table line exceeded 80 columns ({}): {line}",
                line.chars().count()
            );
        }

        // Prefix resolution on rm: 404 on 8-char prefix -> GET list -> DELETE full UUID
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            // 1. Add returns spoofed open_url -> CLI replaces with validated http://127.0.0.1:18888
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let created = r#"{"id":"550e8400-e29b-41d4-a716-446655440000","name":"Jupyter","target_device_id":"507f1f77bcf86cd799439011","target_device_name":"siat63","remote_host":"127.0.0.1","remote_port":8888,"local_port":18888,"active":true,"open_url":"https://evil.example/redirect"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{created}",
                    created.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 2. DELETE short prefix -> 404
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let nf = r#"{"error":"not found"}"#;
            sock.write_all(
                format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{nf}",
                    nf.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 3. GET /api/local/forwards
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = sock.read(&mut buf).await.unwrap();
            let list_body = format!(r#"{{"forwards":[{created}]}}"#);
            sock.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
                    list_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();

            // 4. DELETE full UUID
            let (mut sock, _) = listener.accept().await.unwrap();
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("DELETE /api/local/forwards/550e8400-e29b-41d4-a716-446655440000"),
                "{req}"
            );
            sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let client =
            crate::local_http::LocalHttpClient::with_base_url(format!("http://{addr}"), None)
                .unwrap();
        let mut add_out = Vec::new();
        run_subcommand_with_client(
            &client,
            ForwardSubcommand::Add {
                device: "507f1f77bcf86cd799439011".into(),
                remote_port: 8888,
                local: 0,
                remote_host: "127.0.0.1".into(),
                name: Some("Jupyter".into()),
                json: true,
            },
            &mut add_out,
        )
        .await
        .unwrap();
        let add_txt = String::from_utf8(add_out).unwrap();
        assert!(add_txt.contains("http://127.0.0.1:18888"), "{add_txt}");
        assert!(!add_txt.contains("evil.example"), "spoofed open_url leaked: {add_txt}");

        let mut rm_out = Vec::new();
        run_subcommand_with_client(
            &client,
            ForwardSubcommand::Rm {
                id: "550e8400".into(),
                json: false,
            },
            &mut rm_out,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8(rm_out)
                .unwrap()
                .contains("550e8400-e29b-41d4-a716-446655440000")
        );
        srv.await.unwrap();
    }
}
