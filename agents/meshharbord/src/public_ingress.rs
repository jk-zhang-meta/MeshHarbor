// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Built-in Edge Public Ingress Reverse Proxy for `meshharbord`.
//!
//! Strictly opt-in via `MESHHARBORD_PUBLIC_INGRESS_BIND` (comma-separated
//! socket addresses, e.g. `"172.20.0.1:18480,127.0.0.1:18480"`). When unset or
//! empty (all desktop, client, OpenWrt, and non-edge hosts), [`PublicIngressSupervisor::start_from_env`]
//! returns `None` immediately — consuming 0 listening sockets, 0 background
//! tasks, and 0 route-table memory.
//!
//! Security & Architecture Invariant:
//! - 100% Overlay-Forwarded: every upstream dial targets `(route.vip_v4, route.listen_port)`
//!   strictly over the encrypted MeshHarbor overlay (`meshharbor0` OS-TUN or
//!   netstack SOCKS5) — never direct to any target public IP or DNS hostname.
//! - 4-Tier Zero-Trust Edge Gate enforced before dialing upstream:
//!   1. `enabled == true` (`503 Service Unavailable`)
//!   2. `expires_at_ms` (`410 Gone`)
//!   3. `ip_allowlist` CIDRs (`403 Forbidden`)
//!   4. `rate_limit_rpm` bounded per-(route, client_ip) bucket (`429 Too Many Requests`)
//!   5. `access_mode` (`Public` / `Password` PBKDF2 + HMAC cookie / `Account` HMAC edge proof)
//! - Full modern Web fidelity: HTTP/1.1 + HTTP/2 downstream (`hyper-util` `server-auto`),
//!   WebSocket `101 Switching Protocols` full-duplex splice, and zero-buffered
//!   chunk-by-chunk streaming (`CountingBody`) for SSE / LLM streams / large downloads.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD};
use bytes::Bytes;
use dashmap::DashMap;
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, COOKIE, HOST, HeaderName,
    HeaderValue, LOCATION, RETRY_AFTER, SET_COOKIE, UPGRADE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::signaling::{
    ClientMsg, IngressAccessModeWire, PublicIngressRouteWire, PublicIngressTelemetryDelta,
    UpstreamSchemeWire,
};
use ring::{hmac, pbkdf2, rand as ring_rand};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use tunnel_core::localapi::OverlayView;

/// Comma-separated socket addresses to bind on an Edge Ingress node.
pub const ENV_PUBLIC_INGRESS_BIND: &str = "MESHHARBORD_PUBLIC_INGRESS_BIND";
/// Explicit opt-in required before `:18480` binds wildcard (`0.0.0.0`/`::`) or
/// globally routable public IPs. Loopback (`127.0.0.1`, `::1`) and private
/// bridge/overlay addresses (e.g. `172.20.0.1:18480`) are always permitted.
pub const ENV_PUBLIC_INGRESS_ALLOW_PUBLIC_BIND: &str = "MESHHARBORD_PUBLIC_INGRESS_ALLOW_PUBLIC_BIND";

const AUTH_POST_SUBPATH: &str = "/_mh_ingress_auth";
const HDR_EDGE_AUTH: &str = "x-meshharbor-edge-auth";
const HDR_PUBLIC_PREFIX: &str = "x-meshharbor-public-prefix";
const HDR_X_REAL_IP: &str = "x-real-ip";
const HDR_X_FORWARDED_FOR: &str = "x-forwarded-for";
const HDR_X_FORWARDED_PROTO: &str = "x-forwarded-proto";
const HDR_X_FORWARDED_HOST: &str = "x-forwarded-host";
const HDR_X_FORWARDED_PREFIX: &str = "x-forwarded-prefix";

const TELEMETRY_FLUSH_INTERVAL: Duration = Duration::from_secs(15);
const MAX_TELEMETRY_BATCH: usize = 256;
const ACTIVE_CONN_UNREPORTED: u32 = u32::MAX;
const SUPERVISOR_TASK_STOP_TIMEOUT: Duration = Duration::from_millis(200);
const UPSTREAM_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);
const CONN_GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(400);
const SHUTDOWN_GRACE_WINDOW: Duration = Duration::from_millis(750);
const SHUTDOWN_ABORT_WAIT: Duration = Duration::from_millis(500);
const WS_CLOSE_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(50);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_MAX_AGE_SECS: i64 = 43_200; // 12 hours
const MAX_AUTH_FORM_BYTES: usize = 8_192;
const MAX_PASSWORD_BYTES: usize = 1_024;
const MAX_RATE_LIMIT_ENTRIES: usize = 16_384;
const RATE_LIMIT_STALE_SECS: u64 = 120;
const WS_SPLICE_BUF_BYTES: usize = 65_536;
const PBKDF2_MIN_ITERS: u32 = 1_000;
const PBKDF2_MAX_ITERS: u32 = 2_000_000;

/// Standard RFC 9110 hop-by-hop headers stripped on proxy boundaries.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

// ────────────────────────────────────────────────────────────────────────────
// Supervisor & Public API
// ────────────────────────────────────────────────────────────────────────────

/// RAII guard returned by [`PublicIngressSupervisor::attach_ws_sink`]; clears
/// the active signaling outbound sender when the WS connection closes.
pub struct PublicIngressWsSinkGuard {
    slot: Arc<RwLock<Option<(u64, mpsc::Sender<ClientMsg>)>>>,
    sink_gen: u64,
}

impl Drop for PublicIngressWsSinkGuard {
    fn drop(&mut self) {
        let mut guard = self.slot.write().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|(g, _)| *g == self.sink_gen) {
            *guard = None;
        }
    }
}

/// Built-in Edge Public Ingress Reverse Proxy supervisor.
pub struct PublicIngressSupervisor {
    table: Arc<RwLock<IngressTable>>,
    stats: Arc<DashMap<ObjectId, Arc<RouteStats>>>,
    rate_limiter: Arc<BoundedRateLimiter>,
    overlay_view: watch::Receiver<OverlayView>,
    ws_sink: Arc<RwLock<Option<(u64, mpsc::Sender<ClientMsg>)>>>,
    ws_sink_gen: AtomicU64,
    fallback_cookie_key: [u8; 32],
    stop_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    active_tasks: Arc<ActiveTaskRegistry>,
}

impl PublicIngressSupervisor {
    /// Start the Edge Public Ingress reverse proxy ONLY when
    /// `MESHHARBORD_PUBLIC_INGRESS_BIND` is set and non-empty.
    ///
    /// Returns `None` immediately (zero listeners, zero tasks, zero table state)
    /// on all desktop/client/router/non-edge hosts.
    pub async fn start_from_env(
        overlay_view: watch::Receiver<OverlayView>,
        daemon_shutdown: watch::Receiver<bool>,
    ) -> Option<Arc<Self>> {
        let raw = std::env::var(ENV_PUBLIC_INGRESS_BIND).ok()?;
        let addrs = parse_bind_addrs(&raw);
        if addrs.is_empty() {
            return None;
        }
        info!(
            bind_addrs = ?addrs,
            "public_ingress: starting built-in edge reverse proxy"
        );
        Some(Self::start_with_addrs(addrs, overlay_view, daemon_shutdown).await)
    }

    /// Start with explicit bind addresses (retrying transient bind failures
    /// like a not-yet-ready Docker bridge interface).
    async fn start_with_addrs(
        addrs: Vec<SocketAddr>,
        overlay_view: watch::Receiver<OverlayView>,
        daemon_shutdown: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let sup = Self::new_unstarted(overlay_view);
        let mut handles = Vec::with_capacity(addrs.len() + 2);

        // Bridge daemon shutdown watch into our internal stop watch.
        {
            let mut ext_shutdown = daemon_shutdown;
            let stop_tx = sup.stop_tx.clone();
            let mut stop_rx = sup.stop_tx.subscribe();
            handles.push(tokio::spawn(async move {
                tokio::select! {
                    _ = async {
                        while !*ext_shutdown.borrow_and_update() {
                            if ext_shutdown.changed().await.is_err() {
                                break;
                            }
                        }
                    } => {
                        let _ = stop_tx.send(true);
                    }
                    _ = wait_for_stop(&mut stop_rx) => {}
                }
            }));
        }

        // Bind each listener (with retry if transient failure on boot).
        for addr in addrs {
            let sup_clone = Arc::clone(&sup);
            let mut stop_rx = sup.stop_tx.subscribe();
            match TcpListener::bind(addr).await {
                Ok(listener) => {
                    info!(%addr, "public_ingress: listening for edge HTTP/WS traffic");
                    handles.push(tokio::spawn(async move {
                        serve_listener(sup_clone, listener, stop_rx).await;
                    }));
                }
                Err(e) => {
                    warn!(
                        %addr,
                        %e,
                        "public_ingress: initial bind failed — will retry until shutdown"
                    );
                    handles.push(tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                                _ = wait_for_stop(&mut stop_rx) => {
                                    return;
                                }
                            }
                            if *stop_rx.borrow_and_update() {
                                return;
                            }
                            match TcpListener::bind(addr).await {
                                Ok(listener) => {
                                    info!(%addr, "public_ingress: bound listener after retry");
                                    serve_listener(sup_clone, listener, stop_rx).await;
                                    return;
                                }
                                Err(err) => {
                                    debug!(%addr, %err, "public_ingress: bind retry failed");
                                }
                            }
                        }
                    }));
                }
            }
        }

        // Spawn 15s telemetry & maintenance task.
        {
            let sup_clone = Arc::clone(&sup);
            let stop_rx = sup.stop_tx.subscribe();
            handles.push(tokio::spawn(async move {
                run_telemetry_and_gc_loop(sup_clone, stop_rx).await;
            }));
        }

        *sup.tasks.lock().unwrap_or_else(|e| e.into_inner()) = handles;
        sup
    }

    /// Start bound synchronously to the given addresses (e.g. `127.0.0.1:0`),
    /// returning the live supervisor and the actual bound socket addresses.
    pub async fn start_bound(
        addrs: Vec<SocketAddr>,
        overlay_view: watch::Receiver<OverlayView>,
    ) -> std::io::Result<(Arc<Self>, Vec<SocketAddr>)> {
        let mut listeners = Vec::with_capacity(addrs.len());
        let mut bound_addrs = Vec::with_capacity(addrs.len());
        for addr in addrs {
            let listener = TcpListener::bind(addr).await?;
            bound_addrs.push(listener.local_addr()?);
            listeners.push(listener);
        }

        let sup = Self::new_unstarted(overlay_view);
        let mut handles = Vec::with_capacity(listeners.len() + 1);

        for listener in listeners {
            let sup_clone = Arc::clone(&sup);
            let stop_rx = sup.stop_tx.subscribe();
            handles.push(tokio::spawn(async move {
                serve_listener(sup_clone, listener, stop_rx).await;
            }));
        }

        {
            let sup_clone = Arc::clone(&sup);
            let stop_rx = sup.stop_tx.subscribe();
            handles.push(tokio::spawn(async move {
                run_telemetry_and_gc_loop(sup_clone, stop_rx).await;
            }));
        }

        *sup.tasks.lock().unwrap_or_else(|e| e.into_inner()) = handles;
        Ok((sup, bound_addrs))
    }

    fn new_unstarted(overlay_view: watch::Receiver<OverlayView>) -> Arc<Self> {
        let (stop_tx, _) = watch::channel(false);
        let mut fallback_cookie_key = [0u8; 32];
        let rng = ring_rand::SystemRandom::new();
        let _ = ring_rand::SecureRandom::fill(&rng, &mut fallback_cookie_key);

        Arc::new(Self {
            table: Arc::new(RwLock::new(IngressTable::default())),
            stats: Arc::new(DashMap::new()),
            rate_limiter: Arc::new(BoundedRateLimiter::new()),
            overlay_view,
            ws_sink: Arc::new(RwLock::new(None)),
            ws_sink_gen: AtomicU64::new(0),
            fallback_cookie_key,
            stop_tx,
            tasks: Mutex::new(Vec::new()),
            active_tasks: Arc::new(ActiveTaskRegistry::new()),
        })
    }

    /// Atomically replace the live route table on receipt of `ServerMsg::PublicIngressMap`.
    pub fn apply_map(
        &self,
        revision: u64,
        hmac_key_b64: String,
        routes: Vec<PublicIngressRouteWire>,
    ) {
        if revision != 0 {
            let current_rev = self.table_revision();
            if current_rev > 0 && revision < current_rev {
                debug!(
                    incoming_revision = revision,
                    current_revision = current_rev,
                    "public_ingress: ignoring obsolete PublicIngressMap generation"
                );
                return;
            }
        }

        let hmac_key = decode_hmac_key(&hmac_key_b64);
        if !hmac_key_b64.trim().is_empty() && hmac_key.is_none() {
            warn!("public_ingress: ignoring malformed hmac_key_b64 in PublicIngressMap");
        }

        let mut by_slug = HashMap::with_capacity(routes.len());
        let mut by_domain = HashMap::new();
        let mut active_route_ids = HashSet::with_capacity(routes.len());

        for wire in routes {
            let route_id = wire.route_id;
            active_route_ids.insert(route_id);
            let stats = self
                .stats
                .entry(route_id)
                .or_insert_with(|| Arc::new(RouteStats::default()))
                .clone();

            let compiled = Arc::new(CompiledRoute::from_wire(wire, stats));
            if !compiled.slug_lower.is_empty() {
                by_slug.insert(compiled.slug_lower.clone(), Arc::clone(&compiled));
            }
            if let Some(ref domain) = compiled.custom_domain_lower {
                by_domain.insert(domain.clone(), Arc::clone(&compiled));
            }
        }

        let slug_count = by_slug.len();
        let domain_count = by_domain.len();

        {
            let mut guard = self.table.write().unwrap_or_else(|e| e.into_inner());
            if guard.revision > 0 && revision != 0 && revision < guard.revision {
                debug!(
                    incoming_revision = revision,
                    current_revision = guard.revision,
                    "public_ingress: ignoring obsolete PublicIngressMap generation"
                );
                return;
            }
            *guard = IngressTable {
                revision,
                hmac_key,
                by_slug,
                by_domain,
                active_route_ids,
            };
        }

        info!(
            revision,
            routes = slug_count,
            custom_domains = domain_count,
            "public_ingress: applied route map snapshot"
        );
    }

    /// Bind the active primary control WS outbound channel for periodic
    /// `ClientMsg::PublicIngressTelemetry` reporting.
    pub fn attach_ws_sink(&self, tx: mpsc::Sender<ClientMsg>) -> PublicIngressWsSinkGuard {
        let sink_gen = self
            .ws_sink_gen
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let mut guard = self.ws_sink.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some((sink_gen, tx));
        PublicIngressWsSinkGuard {
            slot: Arc::clone(&self.ws_sink),
            sink_gen,
        }
    }

    /// Re-enqueue telemetry deltas if the control WS write failed after channel send.
    pub fn requeue_telemetry(&self, reports: Vec<PublicIngressTelemetryDelta>) {
        for report in reports {
            let stats = self
                .stats
                .entry(report.route_id)
                .or_insert_with(|| Arc::new(RouteStats::default()))
                .clone();
            stats
                .requests_delta
                .fetch_add(report.requests_delta, Ordering::Relaxed);
            stats
                .bytes_in_delta
                .fetch_add(report.bytes_in_delta, Ordering::Relaxed);
            stats
                .bytes_out_delta
                .fetch_add(report.bytes_out_delta, Ordering::Relaxed);
            stats
                .last_reported_active
                .store(ACTIVE_CONN_UNREPORTED, Ordering::Relaxed);
            if let Some(ts) = report.last_access_at_ms {
                stats.last_access_at_ms.fetch_max(ts, Ordering::Relaxed);
            }
        }
    }

    /// Drain all routes with non-zero traffic deltas or changed `active_connections`
    /// since the last drain.
    pub fn drain_telemetry_deltas(&self) -> Vec<PublicIngressTelemetryDelta> {
        let mut out = Vec::new();
        for entry in self.stats.iter() {
            let route_id = *entry.key();
            let stats = entry.value();
            let requests_delta = stats.requests_delta.swap(0, Ordering::Relaxed);
            let bytes_in_delta = stats.bytes_in_delta.swap(0, Ordering::Relaxed);
            let bytes_out_delta = stats.bytes_out_delta.swap(0, Ordering::Relaxed);
            let active_connections = stats.active_connections.load(Ordering::Relaxed);
            let prev_active = stats
                .last_reported_active
                .swap(active_connections, Ordering::Relaxed);
            if requests_delta == 0
                && bytes_in_delta == 0
                && bytes_out_delta == 0
                && active_connections == prev_active
            {
                continue;
            }
            let ts = stats.last_access_at_ms.load(Ordering::Relaxed);
            out.push(PublicIngressTelemetryDelta {
                route_id,
                requests_delta,
                bytes_in_delta,
                bytes_out_delta,
                active_connections,
                last_access_at_ms: (ts > 0).then_some(ts),
            });
        }
        out
    }

    /// Flush non-zero telemetry deltas (and `active_connections` changes) to the
    /// currently attached signaling WS sink in batches of at most `MAX_TELEMETRY_BATCH`.
    /// Returns `true` if at least one non-empty batch was enqueued onto the WS channel.
    pub fn flush_telemetry_once(&self) -> bool {
        let sink = {
            let guard = self.ws_sink.read().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(|(_, tx)| tx.clone())
        };
        let Some(tx) = sink else {
            return false;
        };
        let reports = self.drain_telemetry_deltas();
        if reports.is_empty() {
            return false;
        }
        let mut iter = reports.into_iter();
        let mut sent_any = false;
        loop {
            let batch: Vec<PublicIngressTelemetryDelta> =
                iter.by_ref().take(MAX_TELEMETRY_BATCH).collect();
            if batch.is_empty() {
                break;
            }
            if let Err(err) = tx.try_send(ClientMsg::PublicIngressTelemetry { reports: batch }) {
                if let ClientMsg::PublicIngressTelemetry { reports: failed } = err.into_inner() {
                    self.requeue_telemetry(failed);
                }
                let remaining: Vec<PublicIngressTelemetryDelta> = iter.collect();
                if !remaining.is_empty() {
                    self.requeue_telemetry(remaining);
                }
                return sent_any;
            }
            sent_any = true;
        }
        sent_any
    }

    /// Stop all listener, telemetry, and active proxy/WebSocket tasks cleanly
    /// within a bounded shutdown window.
    pub async fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        let handles = {
            let mut guard = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let sup_deadline = tokio::time::Instant::now() + SUPERVISOR_TASK_STOP_TIMEOUT;
        for mut handle in handles {
            if tokio::time::timeout_at(sup_deadline, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }

        let grace_deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE_WINDOW;
        let _ = self.active_tasks.wait_empty_until(grace_deadline).await;
        self.active_tasks.abort_all();
        if !self.active_tasks.is_empty() {
            let abort_deadline = tokio::time::Instant::now() + SHUTDOWN_ABORT_WAIT;
            let _ = self.active_tasks.wait_empty_until(abort_deadline).await;
        }
    }

    /// Current number of tracked active connection, upstream driver, and WebSocket splice tasks.
    pub fn active_task_count(&self) -> usize {
        self.active_tasks.len()
    }

    /// Current loaded map revision.
    pub fn table_revision(&self) -> u64 {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .revision
    }

    fn gc_stale_state(&self) {
        self.rate_limiter.evict_stale(Instant::now());

        let active_ids = {
            let guard = self.table.read().unwrap_or_else(|e| e.into_inner());
            guard.active_route_ids.clone()
        };
        self.stats.retain(|id, st| {
            let active = st.active_connections.load(Ordering::Relaxed);
            active_ids.contains(id)
                || active > 0
                || st.last_reported_active.load(Ordering::Relaxed) != active
                || st.requests_delta.load(Ordering::Relaxed) > 0
                || st.bytes_in_delta.load(Ordering::Relaxed) > 0
                || st.bytes_out_delta.load(Ordering::Relaxed) > 0
        });
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Tracked Active Task Registry (Leak-Free Bounded Shutdown)
// ────────────────────────────────────────────────────────────────────────────

enum TaskSlot {
    Pending,
    Handle(tokio::task::AbortHandle),
    Aborted,
}

struct ActiveTaskRegistry {
    next_id: AtomicU64,
    active_count: AtomicUsize,
    aborted: AtomicBool,
    tasks: DashMap<u64, TaskSlot>,
    empty_notify: Notify,
}

impl ActiveTaskRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
            aborted: AtomicBool::new(false),
            tasks: DashMap::new(),
            empty_notify: Notify::new(),
        }
    }

    fn len(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn spawn_tracked<F>(self: &Arc<Self>, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.aborted.load(Ordering::Acquire) {
            return;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.active_count.fetch_add(1, Ordering::Relaxed);
        self.tasks.insert(id, TaskSlot::Pending);
        if self.aborted.load(Ordering::Acquire) {
            if self.tasks.remove(&id).is_some()
                && self.active_count.fetch_sub(1, Ordering::AcqRel) == 1
            {
                self.empty_notify.notify_waiters();
            }
            return;
        }

        let guard = ActiveTaskGuard {
            id,
            registry: Arc::clone(self),
        };
        let handle = tokio::spawn(async move {
            let _guard = guard;
            fut.await;
        });
        let abort_handle = handle.abort_handle();

        let mut must_abort = false;
        if let Some(mut slot) = self.tasks.get_mut(&id) {
            match *slot {
                TaskSlot::Pending => *slot = TaskSlot::Handle(abort_handle.clone()),
                TaskSlot::Aborted => must_abort = true,
                TaskSlot::Handle(_) => {}
            }
        }
        if must_abort {
            abort_handle.abort();
        }
    }

    async fn wait_empty_until(&self, deadline: tokio::time::Instant) -> bool {
        loop {
            let notified = self.empty_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_empty() {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.is_empty();
            }
        }
    }

    fn abort_all(&self) {
        self.aborted.store(true, Ordering::Release);
        let mut to_abort = Vec::new();
        for mut entry in self.tasks.iter_mut() {
            if let TaskSlot::Handle(h) = std::mem::replace(entry.value_mut(), TaskSlot::Aborted) {
                to_abort.push(h);
            }
        }
        for handle in to_abort {
            handle.abort();
        }
    }
}

struct ActiveTaskGuard {
    id: u64,
    registry: Arc<ActiveTaskRegistry>,
}

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        if self.registry.tasks.remove(&self.id).is_some()
            && self.registry.active_count.fetch_sub(1, Ordering::AcqRel) == 1
        {
            self.registry.empty_notify.notify_waiters();
        }
    }
}

async fn wait_for_stop(stop_rx: &mut watch::Receiver<bool>) {
    while !*stop_rx.borrow_and_update() {
        if stop_rx.changed().await.is_err() {
            break;
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Route Table, Telemetry Counters, Rate Limiter
// ────────────────────────────────────────────────────────────────────────────

#[derive(Default)]
struct IngressTable {
    revision: u64,
    hmac_key: Option<Arc<[u8]>>,
    by_slug: HashMap<String, Arc<CompiledRoute>>,
    by_domain: HashMap<String, Arc<CompiledRoute>>,
    active_route_ids: HashSet<ObjectId>,
}

struct CompiledRoute {
    wire: PublicIngressRouteWire,
    slug_lower: String,
    custom_domain_lower: Option<String>,
    allowlist_enforced: bool,
    parsed_allowlist: Vec<IpNet>,
    parsed_password: Option<Arc<ParsedPbkdf2Hash>>,
    stats: Arc<RouteStats>,
}

impl CompiledRoute {
    fn from_wire(wire: PublicIngressRouteWire, stats: Arc<RouteStats>) -> Self {
        let slug_lower = wire.slug.trim().to_ascii_lowercase();
        let custom_domain_lower = wire
            .custom_domain
            .as_deref()
            .and_then(normalize_host_for_lookup);
        let allowlist_enforced = !wire.ip_allowlist.is_empty();
        let mut parsed_allowlist = Vec::with_capacity(wire.ip_allowlist.len());
        for raw in &wire.ip_allowlist {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if let Ok(net) = entry.parse::<IpNet>() {
                parsed_allowlist.push(net);
            } else if let Ok(ip) = entry.parse::<IpAddr>() {
                parsed_allowlist.push(IpNet::from(ip.to_canonical()));
            } else {
                warn!(
                    slug = %slug_lower,
                    cidr = %entry,
                    "public_ingress: ignoring invalid CIDR in route ip_allowlist"
                );
            }
        }
        let parsed_password = wire.password_hash.as_deref().and_then(|raw| {
            let parsed = parse_pbkdf2_hash(raw);
            if parsed.is_none() {
                warn!(
                    slug = %slug_lower,
                    "public_ingress: route has malformed pbkdf2 password_hash (failing closed)"
                );
            }
            parsed.map(Arc::new)
        });

        Self {
            wire,
            slug_lower,
            custom_domain_lower,
            allowlist_enforced,
            parsed_allowlist,
            parsed_password,
            stats,
        }
    }
}

struct RouteStats {
    requests_delta: AtomicU64,
    bytes_in_delta: Arc<AtomicU64>,
    bytes_out_delta: Arc<AtomicU64>,
    active_connections: AtomicU32,
    last_reported_active: AtomicU32,
    last_access_at_ms: AtomicI64,
}

impl Default for RouteStats {
    fn default() -> Self {
        Self {
            requests_delta: AtomicU64::new(0),
            bytes_in_delta: Arc::new(AtomicU64::new(0)),
            bytes_out_delta: Arc::new(AtomicU64::new(0)),
            active_connections: AtomicU32::new(0),
            last_reported_active: AtomicU32::new(0),
            last_access_at_ms: AtomicI64::new(0),
        }
    }
}

impl RouteStats {
    fn touch_last_access(&self) {
        self.last_access_at_ms
            .fetch_max(now_unix_ms(), Ordering::Relaxed);
    }

    fn acquire_connection(self: &Arc<Self>) -> ActiveConnGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard {
            stats: Arc::clone(self),
        }
    }
}

struct ActiveConnGuard {
    stats: Arc<RouteStats>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        let _ = self.stats.active_connections.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |cur| Some(cur.saturating_sub(1)),
        );
    }
}

struct RateBucket {
    tokens: f64,
    last_refill: Instant,
    last_rpm: u32,
}

struct BoundedRateLimiter {
    buckets: Mutex<HashMap<(ObjectId, IpAddr), RateBucket>>,
}

impl BoundedRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Check & consume 1 token for `(route_id, client_ip)` under `rpm`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    fn check(&self, route_id: ObjectId, client_ip: IpAddr, rpm: u32) -> Result<(), u64> {
        if rpm == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cap = rpm as f64;
        let refill_per_sec = cap / 60.0;
        let key = (route_id, client_ip);

        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&key) && map.len() >= MAX_RATE_LIMIT_ENTRIES {
            // Evict stale entries first.
            let stale_cutoff = Duration::from_secs(RATE_LIMIT_STALE_SECS);
            map.retain(|_, b| now.saturating_duration_since(b.last_refill) < stale_cutoff);
            // If still at capacity under a spoof flood, shed oldest half.
            if map.len() >= MAX_RATE_LIMIT_ENTRIES {
                let mut entries: Vec<((ObjectId, IpAddr), Instant)> =
                    map.iter().map(|(k, v)| (*k, v.last_refill)).collect();
                entries.sort_unstable_by_key(|(_, ts)| *ts);
                let remove_count = map.len() / 2;
                for (old_k, _) in entries.into_iter().take(remove_count) {
                    map.remove(&old_k);
                }
            }
        }

        let bucket = map.entry(key).or_insert_with(|| RateBucket {
            tokens: cap,
            last_refill: now,
            last_rpm: rpm,
        });

        if bucket.last_rpm != rpm {
            bucket.tokens = bucket.tokens.min(cap);
            bucket.last_rpm = rpm;
        }

        let elapsed = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(cap);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = (1.0 - bucket.tokens).max(0.0);
            let wait_secs = (deficit / refill_per_sec).ceil().max(1.0) as u64;
            Err(wait_secs)
        }
    }

    fn evict_stale(&self, now: Instant) {
        let stale_cutoff = Duration::from_secs(RATE_LIMIT_STALE_SECS);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, b| now.saturating_duration_since(b.last_refill) < stale_cutoff);
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Server Accept Loop & Telemetry Background Loop
// ────────────────────────────────────────────────────────────────────────────

async fn serve_listener(
    sup: Arc<PublicIngressSupervisor>,
    listener: TcpListener,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        if *stop_rx.borrow_and_update() {
            break;
        }
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = wait_for_stop(&mut stop_rx) => break,
        };

        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                debug!(%e, "public_ingress: accept error");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    _ = wait_for_stop(&mut stop_rx) => break,
                }
                continue;
            }
        };

        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        let sup_conn = Arc::clone(&sup);
        let peer_ip = peer_addr.ip().to_canonical();
        let mut conn_stop_rx = sup.stop_tx.subscribe();

        sup.active_tasks.spawn_tracked(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let sup_req = Arc::clone(&sup_conn);
                async move {
                    Ok::<Response<ProxyBody>, Infallible>(handle_request(sup_req, peer_ip, req).await)
                }
            });

            let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(io, svc);
            tokio::pin!(conn);

            let res = tokio::select! {
                res = conn.as_mut() => Some(res),
                _ = wait_for_stop(&mut conn_stop_rx) => {
                    conn.as_mut().graceful_shutdown();
                    tokio::time::timeout(CONN_GRACEFUL_SHUTDOWN_TIMEOUT, conn.as_mut())
                        .await
                        .ok()
                }
            };
            if let Some(Err(e)) = res {
                debug!(%peer_ip, %e, "public_ingress: downstream connection ended");
            }
        });
    }
}

async fn run_telemetry_and_gc_loop(
    sup: Arc<PublicIngressSupervisor>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(TELEMETRY_FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip immediate tick at t=0.
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                sup.flush_telemetry_once();
                sup.gc_stale_state();
            }
            _ = wait_for_stop(&mut stop_rx) => {
                // Best-effort final flush before exit.
                sup.flush_telemetry_once();
                break;
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Core Request Pipeline
// ────────────────────────────────────────────────────────────────────────────

enum RouteMatch {
    CustomDomain,
    PathPrefix {
        /// Whether the request targeted bare `/s/<slug>` without a trailing slash.
        bare_slug: bool,
        /// Sub-path after `/s/<slug>`, always starting with `/` (or `/` for bare slug).
        sub_path: String,
    },
}

async fn handle_request(
    sup: Arc<PublicIngressSupervisor>,
    peer_ip: IpAddr,
    mut req: Request<Incoming>,
) -> Response<ProxyBody> {
    let trusted_proxy = is_trusted_proxy(peer_ip);
    let client_ip = extract_client_ip(req.headers(), peer_ip, trusted_proxy);
    let wants_json = client_prefers_json(req.headers());
    let is_https = trusted_proxy
        && req
            .headers()
            .get(HDR_X_FORWARDED_PROTO)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));

    let raw_host = extract_request_host(&req);

    // 1. Resolve route from atomic IngressTable snapshot.
    let (route, match_mode, hmac_key) = {
        let guard = sup.table.read().unwrap_or_else(|e| e.into_inner());
        let Some((route, mode)) = resolve_route(&guard, raw_host.as_deref(), req.uri().path())
        else {
            return error_response(
                StatusCode::NOT_FOUND,
                "route_not_found",
                "Service Not Found",
                "No MeshHarbor Public Ingress route matches this address.",
                wants_json,
            );
        };
        (route, mode, guard.hmac_key.clone())
    };

    let (public_prefix, cookie_path, is_path_mode, bare_slug, sub_path) = match match_mode {
        RouteMatch::CustomDomain => (
            String::new(),
            "/".to_string(),
            false,
            false,
            req.uri().path().to_string(),
        ),
        RouteMatch::PathPrefix {
            bare_slug,
            sub_path,
        } => {
            let prefix = trusted_proxy
                .then(|| {
                    req.headers()
                        .get(HDR_PUBLIC_PREFIX)
                        .and_then(|v| v.to_str().ok())
                        .and_then(sanitize_public_prefix)
                })
                .flatten()
                .unwrap_or_else(|| format!("/s/{}", route.wire.slug));
            let cpath = format!("{prefix}/");
            (prefix, cpath, true, bare_slug, sub_path)
        }
    };

    // 2. Enforce 4-Tier Zero-Trust Edge Gate BEFORE dialing upstream!
    // Tier 1: enabled == true -> 503 Service Unavailable
    if !route.wire.enabled {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "route_disabled",
            "Service Paused",
            "This Public Ingress endpoint is currently disabled by its owner.",
            wants_json,
        );
    }

    // Tier 2: expires_at_ms -> 410 Gone
    if let Some(exp_ms) = route.wire.expires_at_ms {
        if now_unix_ms() >= exp_ms {
            return error_response(
                StatusCode::GONE,
                "route_expired",
                "Link Expired",
                "This Public Ingress link has expired and is no longer available.",
                wants_json,
            );
        }
    }

    // Tier 3: ip_allowlist -> 403 Forbidden
    if route.allowlist_enforced
        && !route
            .parsed_allowlist
            .iter()
            .any(|net| net.contains(&client_ip))
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "ip_not_allowed",
            "Access Restricted",
            "Your network address is not permitted by this service's IP allowlist.",
            wants_json,
        );
    }

    // Tier 4: rate_limit_rpm -> 429 Too Many Requests + Retry-After
    if let Err(retry_after) =
        sup.rate_limiter
            .check(route.wire.route_id, client_ip, route.wire.rate_limit_rpm)
    {
        let mut resp = error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too Many Requests",
            "Rate limit exceeded for this endpoint. Please retry shortly.",
            wants_json,
        );
        if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, hv);
        }
        return resp;
    }

    // Tier 5: access_mode gate (+ bare `/s/<slug>` canonical redirect + Password Auth POST)
    let mut strip_authorization_header = false;
    match route.wire.access_mode {
        IngressAccessModeWire::Public => {
            if bare_slug {
                return redirect_bare_slug(&public_prefix, req.uri().query());
            }
        }
        IngressAccessModeWire::Account => {
            let auth_hdr = req
                .headers()
                .get(HDR_EDGE_AUTH)
                .and_then(|v| v.to_str().ok());
            let verified = match (hmac_key.as_deref(), auth_hdr) {
                (Some(key), Some(hdr)) => verify_edge_auth(
                    key,
                    &route.wire.route_id,
                    client_ip,
                    hdr,
                    now_unix_secs(),
                ),
                _ => false,
            };
            if !verified {
                return error_response(
                    StatusCode::UNAUTHORIZED,
                    "account_auth_required",
                    "MeshHarbor Sign-In Required",
                    "This service requires an authorized MeshHarbor account session. Sign in to MeshHarbor to continue.",
                    wants_json,
                );
            }
            if bare_slug {
                return redirect_bare_slug(&public_prefix, req.uri().query());
            }
        }
        IngressAccessModeWire::Password => {
            if bare_slug {
                return redirect_bare_slug(&public_prefix, req.uri().query());
            }

            let cookie_key: &[u8] = hmac_key.as_deref().unwrap_or(&sup.fallback_cookie_key);

            // Handle password submission POST <prefix>/_mh_ingress_auth
            if req.method() == Method::POST && sub_path == AUTH_POST_SUBPATH {
                return handle_password_auth_post(
                    req,
                    &route,
                    cookie_key,
                    &public_prefix,
                    &cookie_path,
                    is_https,
                    wants_json,
                )
                .await;
            }

            // (a) Check signed unlock cookie `mh_ing_<slug>`
            let cookie_name = password_cookie_name(&route.slug_lower);
            let cookie_ok = extract_cookie(req.headers(), &cookie_name).is_some_and(|val| {
                verify_password_cookie(
                    cookie_key,
                    &route.wire.route_id,
                    &route.slug_lower,
                    route.wire.revision,
                    &val,
                    now_unix_secs(),
                )
            });

            if !cookie_ok {
                // (b) Check `Authorization: Basic`
                let basic_ok = if let Some(password) = parse_basic_auth_password(req.headers()) {
                    verify_route_password(&route, password).await
                } else {
                    false
                };

                if basic_ok {
                    strip_authorization_header = true;
                } else {
                    if wants_json {
                        return error_response(
                            StatusCode::UNAUTHORIZED,
                            "password_required",
                            "Passphrase Required",
                            "Provide a valid passphrase via Basic Auth or the web gate.",
                            true,
                        );
                    }
                    let current_public_url = build_current_public_path(
                        &public_prefix,
                        &sub_path,
                        req.uri().query(),
                    );
                    let html = render_password_gate_html(
                        &route.wire.display_name,
                        &public_prefix,
                        &current_public_url,
                        None,
                    );
                    return html_response(StatusCode::UNAUTHORIZED, html);
                }
            }
        }
    }

    // 3. Dial target service strictly over the encrypted MeshHarbor overlay!
    let vip_v4: Ipv4Addr = match route.wire.vip_v4.trim().parse() {
        Ok(ip) => ip,
        Err(_) => {
            warn!(
                slug = %route.slug_lower,
                vip_v4 = %route.wire.vip_v4,
                "public_ingress: refusing non-IPv4 upstream target"
            );
            return error_response(
                StatusCode::BAD_GATEWAY,
                "invalid_upstream_vip",
                "Bad Gateway",
                "Route target overlay address is invalid.",
                wants_json,
            );
        }
    };

    let overlay_socks_port = sup.overlay_view.borrow().overlay_socks5_port;
    let upstream_io = match tokio::time::timeout(
        UPSTREAM_DIAL_TIMEOUT,
        dial_upstream_overlay(
            vip_v4,
            route.wire.listen_port,
            route.wire.upstream_scheme,
            route.custom_domain_lower.as_deref(),
            overlay_socks_port,
        ),
    )
    .await
    {
        Ok(Ok(io)) => io,
        Ok(Err(e)) => {
            debug!(
                slug = %route.slug_lower,
                %vip_v4,
                port = route.wire.listen_port,
                %e,
                "public_ingress: upstream overlay dial failed"
            );
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
                "Service Unreachable",
                "The target device service could not be reached over the MeshHarbor overlay.",
                wants_json,
            );
        }
        Err(_) => {
            debug!(
                slug = %route.slug_lower,
                %vip_v4,
                port = route.wire.listen_port,
                "public_ingress: upstream overlay dial timed out"
            );
            return error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
                "Gateway Timeout",
                "Timed out connecting to the target service over the MeshHarbor overlay.",
                wants_json,
            );
        }
    };

    // 4. Prepare upstream HTTP/1.1 request, capturing upgrade handle if needed.
    let is_upgrade_req = is_upgrade_request(req.headers());
    let client_upgrade = is_upgrade_req.then(|| hyper::upgrade::on(&mut req));

    let upstream_path = build_upstream_uri_str(
        is_path_mode,
        route.wire.strip_prefix,
        &public_prefix,
        &sub_path,
        req.uri().query(),
    );
    let upstream_uri: Uri = match upstream_path.parse() {
        Ok(u) => u,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_uri",
                "Bad Request",
                "Invalid request URI.",
                wants_json,
            );
        }
    };

    let (mut req_parts, req_body) = req.into_parts();
    sanitize_request_headers(
        &mut req_parts.headers,
        is_upgrade_req,
        &route.slug_lower,
        strip_authorization_header,
        client_ip,
        trusted_proxy,
        raw_host.as_deref(),
        is_https,
        is_path_mode && route.wire.strip_prefix,
        &public_prefix,
        vip_v4,
        route.wire.listen_port,
    );

    req_parts.uri = upstream_uri;
    req_parts.version = Version::HTTP_11;

    route.stats.requests_delta.fetch_add(1, Ordering::Relaxed);
    route.stats.touch_last_access();
    let conn_guard = route.stats.acquire_connection();

    let counted_req_body = CountingBody {
        inner: req_body,
        counter: Arc::clone(&route.stats.bytes_in_delta),
        _conn_guard: None,
    };
    let upstream_req = Request::from_parts(req_parts, counted_req_body);

    // 5. Perform HTTP/1.1 handshake with upstream (preserving upgrades).
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .handshake(TokioIo::new(upstream_io))
        .await
    {
        Ok(pair) => pair,
        Err(e) => {
            debug!(slug = %route.slug_lower, %e, "public_ingress: upstream HTTP handshake failed");
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream_handshake_failed",
                "Bad Gateway",
                "Failed to establish HTTP connection with upstream service.",
                wants_json,
            );
        }
    };

    let mut upstream_stop_rx = sup.stop_tx.subscribe();
    sup.active_tasks.spawn_tracked(async move {
        let upstream_conn = conn.with_upgrades();
        tokio::pin!(upstream_conn);
        tokio::select! {
            res = upstream_conn.as_mut() => {
                if let Err(e) = res {
                    debug!(%e, "public_ingress: upstream HTTP connection closed");
                }
            }
            _ = wait_for_stop(&mut upstream_stop_rx) => {
                let _ = tokio::time::timeout(UPSTREAM_SHUTDOWN_GRACE, upstream_conn.as_mut()).await;
            }
        }
    });

    let mut upstream_resp = match sender.send_request(upstream_req).await {
        Ok(resp) => resp,
        Err(e) => {
            debug!(slug = %route.slug_lower, %e, "public_ingress: upstream request failed");
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                "Bad Gateway",
                "Upstream service closed or rejected the request.",
                wants_json,
            );
        }
    };

    // 6. WebSocket / Protocol Upgrade (`101 Switching Protocols`) full-duplex splice!
    if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_upgrade) = client_upgrade {
            let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
            let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
            if let Some(headers) = resp_builder.headers_mut() {
                copy_response_headers(
                    upstream_resp.headers(),
                    headers,
                    true,
                    is_path_mode,
                    &public_prefix,
                );
            }

            let stats = Arc::clone(&route.stats);
            let mut ws_stop_rx = sup.stop_tx.subscribe();
            sup.active_tasks.spawn_tracked(async move {
                let _guard = conn_guard;
                let (client_res, upstream_res) = tokio::select! {
                    res = async { tokio::join!(client_upgrade, upstream_upgrade) } => res,
                    _ = wait_for_stop(&mut ws_stop_rx) => {
                        debug!("public_ingress: aborting pending websocket upgrade on shutdown");
                        return;
                    }
                };
                match (client_res, upstream_res) {
                    (Ok(client_upgraded), Ok(upstream_upgraded)) => {
                        let mut client_io = CountingAsyncIo {
                            inner: TokioIo::new(client_upgraded),
                            read_counter: Arc::clone(&stats.bytes_in_delta),
                            write_counter: Arc::clone(&stats.bytes_out_delta),
                        };
                        let mut upstream_io = TokioIo::new(upstream_upgraded);
                        tokio::select! {
                            res = tokio::io::copy_bidirectional_with_sizes(
                                &mut client_io,
                                &mut upstream_io,
                                WS_SPLICE_BUF_BYTES,
                                WS_SPLICE_BUF_BYTES,
                            ) => {
                                stats.touch_last_access();
                                if let Err(e) = res {
                                    debug!(%e, "public_ingress: websocket splice ended");
                                }
                            }
                            _ = wait_for_stop(&mut ws_stop_rx) => {
                                stats.touch_last_access();
                                let _ = tokio::time::timeout(
                                    WS_CLOSE_SHUTDOWN_TIMEOUT,
                                    async {
                                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_io).await;
                                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut upstream_io).await;
                                    },
                                )
                                .await;
                                debug!("public_ingress: closed active websocket splice on shutdown");
                            }
                        }
                    }
                    (Err(e), _) => {
                        debug!(%e, "public_ingress: client upgrade future failed");
                    }
                    (_, Err(e)) => {
                        debug!(%e, "public_ingress: upstream upgrade future failed");
                    }
                }
            });

            return resp_builder
                .body(ProxyBody::empty())
                .unwrap_or_else(|_| Response::new(ProxyBody::empty()));
        }
    }

    // 7. Zero-buffered streaming response back to downstream client!
    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let mut out_headers = HeaderMap::with_capacity(resp_parts.headers.len());
    copy_response_headers(
        &resp_parts.headers,
        &mut out_headers,
        false,
        is_path_mode,
        &public_prefix,
    );

    let mut out = Response::new(ProxyBody::Stream(CountingBody {
        inner: resp_body,
        counter: Arc::clone(&route.stats.bytes_out_delta),
        _conn_guard: Some(conn_guard),
    }));
    *out.status_mut() = resp_parts.status;
    *out.headers_mut() = out_headers;
    out
}

// ────────────────────────────────────────────────────────────────────────────
// Password Auth POST Handler
// ────────────────────────────────────────────────────────────────────────────

async fn handle_password_auth_post(
    req: Request<Incoming>,
    route: &CompiledRoute,
    cookie_key: &[u8],
    public_prefix: &str,
    cookie_path: &str,
    is_https: bool,
    wants_json: bool,
) -> Response<ProxyBody> {
    let body_bytes = match read_capped_body(req.into_body(), MAX_AUTH_FORM_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request Too Large",
                "Authentication form payload exceeds maximum size.",
                wants_json,
            );
        }
    };

    let body_str = String::from_utf8_lossy(&body_bytes);
    let form = parse_form_urlencoded(&body_str);
    let password = form.get("password").cloned().unwrap_or_default();
    let next = validate_next_path(form.get("next").map(String::as_str), public_prefix);

    let ok = verify_route_password(route, password).await;
    if !ok {
        if wants_json {
            return error_response(
                StatusCode::UNAUTHORIZED,
                "invalid_password",
                "Incorrect Passphrase",
                "The provided passphrase is incorrect.",
                true,
            );
        }
        let html = render_password_gate_html(
            &route.wire.display_name,
            public_prefix,
            &next,
            Some("Incorrect passphrase. Please try again."),
        );
        return html_response(StatusCode::UNAUTHORIZED, html);
    }

    let exp_unix = now_unix_secs().saturating_add(COOKIE_MAX_AGE_SECS);
    let cookie_val = sign_password_cookie(
        cookie_key,
        &route.wire.route_id,
        &route.slug_lower,
        route.wire.revision,
        exp_unix,
    );
    let cookie_name = password_cookie_name(&route.slug_lower);
    let secure_attr = if is_https { "; Secure" } else { "" };
    let set_cookie = format!(
        "{cookie_name}={cookie_val}; Path={cookie_path}; HttpOnly; SameSite=Lax; Max-Age={COOKIE_MAX_AGE_SECS}{secure_attr}"
    );

    let mut resp = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, next)
        .header(CACHE_CONTROL, "no-store")
        .body(ProxyBody::empty())
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()));
    if let Ok(hv) = HeaderValue::from_str(&set_cookie) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    resp
}

async fn read_capped_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    while let Some(next) = body.frame().await {
        let frame = next.map_err(|_| ())?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(());
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

async fn verify_route_password(route: &CompiledRoute, password: String) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    let Some(parsed) = route.parsed_password.clone() else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            parsed.iterations,
            &parsed.salt,
            password.as_bytes(),
            &parsed.dk,
        )
        .is_ok()
    })
    .await
    .unwrap_or(false)
}

// ────────────────────────────────────────────────────────────────────────────
// Upstream Overlay Dialer + TLS
// ────────────────────────────────────────────────────────────────────────────

enum UpstreamIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamIo::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamIo::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamIo::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamIo::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

async fn dial_upstream_overlay(
    vip_v4: Ipv4Addr,
    listen_port: u16,
    scheme: UpstreamSchemeWire,
    custom_domain: Option<&str>,
    overlay_socks_port: Option<u16>,
) -> anyhow::Result<UpstreamIo> {
    let tcp = if let Some(socks_port) = overlay_socks_port {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).await?;
        tunnel_core::tcp_perf::tune_tcp_stream(&s, true);
        tunnel_core::socks5::client_connect(&mut s, &vip_v4.to_string(), listen_port).await?;
        s
    } else {
        let s = TcpStream::connect((vip_v4, listen_port)).await?;
        tunnel_core::tcp_perf::tune_tcp_stream(&s, true);
        s
    };

    // Ensure TCP_NODELAY / tuning is active before handing off.
    let _ = tcp.set_nodelay(true);

    match scheme {
        UpstreamSchemeWire::Http => Ok(UpstreamIo::Plain(tcp)),
        UpstreamSchemeWire::Https => {
            let connector = TlsConnector::from(tls_config_strict());
            let server_name = upstream_server_name(custom_domain, vip_v4);
            let tls = connector.connect(server_name, tcp).await?;
            Ok(UpstreamIo::Tls(Box::new(tls)))
        }
        UpstreamSchemeWire::HttpsInsecure => {
            let connector = TlsConnector::from(tls_config_insecure());
            let server_name = upstream_server_name(custom_domain, vip_v4);
            let tls = connector.connect(server_name, tcp).await?;
            Ok(UpstreamIo::Tls(Box::new(tls)))
        }
    }
}

fn upstream_server_name(custom_domain: Option<&str>, vip_v4: Ipv4Addr) -> ServerName<'static> {
    if let Some(domain) = custom_domain {
        if let Ok(sn) = ServerName::try_from(domain.to_string()) {
            return sn;
        }
    }
    ServerName::IpAddress(IpAddr::V4(vip_v4).into())
}

fn tls_config_strict() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        if !native.certs.is_empty() {
            let (added, _) = roots.add_parsable_certificates(native.certs);
            debug!(added, "public_ingress: loaded native root certificates");
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
}

#[derive(Debug)]
struct InsecureUpstreamCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for InsecureUpstreamCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_config_insecure() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(InsecureUpstreamCertVerifier {
            provider: Arc::clone(&provider),
        });
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid default TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }))
}

// ────────────────────────────────────────────────────────────────────────────
// Zero-Buffered Streaming Body & Live Counting Async IO
// ────────────────────────────────────────────────────────────────────────────

struct CountingBody<B> {
    inner: B,
    counter: Arc<AtomicU64>,
    _conn_guard: Option<ActiveConnGuard>,
}

impl Body for CountingBody<Incoming> {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.counter.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

enum ProxyBody {
    Full(Full<Bytes>),
    Stream(CountingBody<Incoming>),
}

impl ProxyBody {
    fn empty() -> Self {
        Self::Full(Full::new(Bytes::new()))
    }

    fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        Self::Full(Full::new(bytes.into()))
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            ProxyBody::Full(full) => match Pin::new(full).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            ProxyBody::Stream(stream) => Pin::new(stream).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ProxyBody::Full(f) => f.is_end_stream(),
            ProxyBody::Stream(s) => s.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            ProxyBody::Full(f) => f.size_hint(),
            ProxyBody::Stream(s) => s.size_hint(),
        }
    }
}

struct CountingAsyncIo<T> {
    inner: T,
    read_counter: Arc<AtomicU64>,
    write_counter: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for CountingAsyncIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let delta = buf.filled().len().saturating_sub(before);
                if delta > 0 {
                    this.read_counter
                        .fetch_add(delta as u64, Ordering::Relaxed);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingAsyncIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.write_counter.fetch_add(n as u64, Ordering::Relaxed);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Routing, Path, Header & Cookie Helpers
// ────────────────────────────────────────────────────────────────────────────

fn allow_public_bind_from_env() -> bool {
    std::env::var(ENV_PUBLIC_INGRESS_ALLOW_PUBLIC_BIND)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

/// Returns `true` when `ip` is a loopback, private RFC1918/ULA bridge,
/// link-local, or CGNAT/overlay interface address — never unspecified
/// (`0.0.0.0` / `::`) or a publicly routable Internet address.
fn is_safe_internal_bind_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match canonical {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                return false;
            }
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_ll = (seg[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_ula || is_ll
        }
    }
}

fn parse_bind_addrs_with_policy(raw: &str, allow_public_bind: bool) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<SocketAddr>() {
            Ok(addr) => {
                if !allow_public_bind && !is_safe_internal_bind_ip(addr.ip()) {
                    warn!(
                        entry = %addr,
                        env = ENV_PUBLIC_INGRESS_ALLOW_PUBLIC_BIND,
                        "public_ingress: refusing wildcard/public bind address without explicit opt-in; bind loopback or private bridge (e.g. 127.0.0.1:18480,172.20.0.1:18480)"
                    );
                    continue;
                }
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            Err(e) => {
                warn!(
                    entry = %trimmed,
                    %e,
                    "public_ingress: ignoring invalid bind address in MESHHARBORD_PUBLIC_INGRESS_BIND"
                );
            }
        }
    }
    addrs
}

fn parse_bind_addrs(raw: &str) -> Vec<SocketAddr> {
    parse_bind_addrs_with_policy(raw, allow_public_bind_from_env())
}

fn normalize_host_for_lookup(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Handle bracketed IPv6 `[::1]:8080` or `host:port`.
    let host_only = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    let clean = host_only.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn extract_request_host<B>(req: &Request<B>) -> Option<String> {
    if let Some(hv) = req.headers().get(HOST) {
        if let Ok(s) = hv.to_str() {
            if !s.trim().is_empty() {
                return Some(s.trim().to_string());
            }
        }
    }
    req.uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_route(
    table: &IngressTable,
    raw_host: Option<&str>,
    path: &str,
) -> Option<(Arc<CompiledRoute>, RouteMatch)> {
    // 1. Custom domain Host lookup takes priority when matched.
    if let Some(host_norm) = raw_host.and_then(normalize_host_for_lookup) {
        if let Some(route) = table.by_domain.get(&host_norm) {
            return Some((Arc::clone(route), RouteMatch::CustomDomain));
        }
    }

    // 2. Path-prefix `/s/<slug>` and `/s/<slug>/*`.
    let rest = path.strip_prefix("/s/")?;
    if rest.is_empty() {
        return None;
    }
    match rest.find('/') {
        None => {
            let slug = rest.to_ascii_lowercase();
            let route = table.by_slug.get(&slug)?;
            Some((
                Arc::clone(route),
                RouteMatch::PathPrefix {
                    bare_slug: true,
                    sub_path: "/".to_string(),
                },
            ))
        }
        Some(idx) => {
            let slug = rest[..idx].to_ascii_lowercase();
            if slug.is_empty() {
                return None;
            }
            let route = table.by_slug.get(&slug)?;
            let tail = &rest[idx..]; // always starts with '/'
            Some((
                Arc::clone(route),
                RouteMatch::PathPrefix {
                    bare_slug: false,
                    sub_path: tail.to_string(),
                },
            ))
        }
    }
}

fn is_trusted_proxy(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // Overlay CGNAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn extract_client_ip(headers: &HeaderMap, peer_ip: IpAddr, trusted_proxy: bool) -> IpAddr {
    let peer = peer_ip.to_canonical();
    if !trusted_proxy {
        return peer;
    }
    if let Some(real_ip) = headers
        .get(HDR_X_REAL_IP)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return real_ip.to_canonical();
    }
    if let Some(xff) = headers.get(HDR_X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        for part in xff.split(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                return ip.to_canonical();
            }
        }
    }
    peer
}

fn sanitize_public_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn validate_next_path(raw: Option<&str>, public_prefix: &str) -> String {
    let fallback = if public_prefix.is_empty() {
        "/".to_string()
    } else {
        format!("{public_prefix}/")
    };
    let Some(candidate) = raw else {
        return fallback;
    };
    let trimmed = candidate.trim();
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return fallback;
    }
    if !public_prefix.is_empty() {
        let prefix_slash = format!("{public_prefix}/");
        if trimmed != public_prefix && !trimmed.starts_with(&prefix_slash) {
            return fallback;
        }
    }
    trimmed.to_string()
}

fn build_current_public_path(public_prefix: &str, sub_path: &str, query: Option<&str>) -> String {
    let mut path = if public_prefix.is_empty() {
        sub_path.to_string()
    } else {
        format!("{public_prefix}{sub_path}")
    };
    if let Some(q) = query {
        path.push('?');
        path.push_str(q);
    }
    path
}

fn build_upstream_uri_str(
    is_path_mode: bool,
    strip_prefix: bool,
    public_prefix: &str,
    sub_path: &str,
    query: Option<&str>,
) -> String {
    let base = if !is_path_mode || strip_prefix {
        if sub_path.is_empty() { "/" } else { sub_path }.to_string()
    } else {
        format!("{public_prefix}{sub_path}")
    };
    match query {
        Some(q) if !q.is_empty() => format!("{base}?{q}"),
        _ => base,
    }
}

fn redirect_bare_slug(public_prefix: &str, query: Option<&str>) -> Response<ProxyBody> {
    let mut loc = format!("{public_prefix}/");
    if let Some(q) = query {
        if !q.is_empty() {
            loc.push('?');
            loc.push_str(q);
        }
    }
    Response::builder()
        .status(StatusCode::PERMANENT_REDIRECT)
        .header(LOCATION, loc)
        .header(CACHE_CONTROL, "no-store")
        .body(ProxyBody::empty())
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    if !headers.contains_key(UPGRADE) {
        return false;
    }
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
}

fn collect_connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn sanitize_request_headers(
    headers: &mut HeaderMap,
    is_upgrade: bool,
    slug_lower: &str,
    strip_authorization: bool,
    client_ip: IpAddr,
    trusted_proxy: bool,
    raw_host: Option<&str>,
    is_https: bool,
    send_forwarded_prefix: bool,
    public_prefix: &str,
    vip_v4: Ipv4Addr,
    listen_port: u16,
) {
    let preserved_upgrade = if is_upgrade {
        headers.get(UPGRADE).cloned()
    } else {
        None
    };

    // Preserve trusted forwarded headers before mutating.
    let existing_xff = if trusted_proxy {
        headers
            .get(HDR_X_FORWARDED_FOR)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };
    let existing_xfh = if trusted_proxy {
        headers
            .get(HDR_X_FORWARDED_HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };

    // Strip RFC 9110 hop-by-hop headers (plus any names nominated by `Connection`).
    let conn_tokens = collect_connection_tokens(headers);
    for token in &conn_tokens {
        if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
            headers.remove(&name);
        }
    }
    for &hop in HOP_BY_HOP_HEADERS {
        headers.remove(hop);
    }

    // Re-attach upgrade headers for protocol upgrades (WebSockets).
    if let Some(upg) = preserved_upgrade {
        headers.insert(UPGRADE, upg);
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }

    // Always strip internal edge auth + prefix headers before forwarding upstream!
    headers.remove(HDR_EDGE_AUTH);
    headers.remove(HDR_PUBLIC_PREFIX);

    if strip_authorization {
        headers.remove(AUTHORIZATION);
    }

    // Strip our password-gate unlock cookie while keeping all upstream cookies intact.
    strip_cookie_from_headers(headers, &password_cookie_name(slug_lower));

    // Set explicit HTTP/1.1 Host header (required when downstream spoke HTTP/2 `:authority`).
    let effective_host = existing_xfh
        .clone()
        .or_else(|| raw_host.map(ToString::to_string))
        .unwrap_or_else(|| format!("{vip_v4}:{listen_port}"));
    if let Ok(hv) = HeaderValue::from_str(&effective_host) {
        headers.insert(HOST, hv.clone());
        headers.insert(HeaderName::from_static(HDR_X_FORWARDED_HOST), hv);
    }

    if let Ok(hv) = HeaderValue::from_str(&client_ip.to_string()) {
        headers.insert(HeaderName::from_static(HDR_X_REAL_IP), hv);
    }

    let xff_val = existing_xff.unwrap_or_else(|| client_ip.to_string());
    if let Ok(hv) = HeaderValue::from_str(&xff_val) {
        headers.insert(HeaderName::from_static(HDR_X_FORWARDED_FOR), hv);
    }

    headers.insert(
        HeaderName::from_static(HDR_X_FORWARDED_PROTO),
        HeaderValue::from_static(if is_https { "https" } else { "http" }),
    );

    if send_forwarded_prefix && !public_prefix.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(public_prefix) {
            headers.insert(HeaderName::from_static(HDR_X_FORWARDED_PREFIX), hv);
        }
    }
}

fn copy_response_headers(
    src: &HeaderMap,
    dst: &mut HeaderMap,
    is_upgrade_101: bool,
    is_path_mode: bool,
    public_prefix: &str,
) {
    let conn_tokens: HashSet<String> = collect_connection_tokens(src).into_iter().collect();

    for (name, value) in src.iter() {
        let lower = name.as_str();
        let is_hop = HOP_BY_HOP_HEADERS.contains(&lower) || conn_tokens.contains(lower);
        if is_hop {
            if is_upgrade_101 && lower == "upgrade" {
                dst.append(name.clone(), value.clone());
            }
            continue;
        }

        if name == LOCATION && is_path_mode && !public_prefix.is_empty() {
            if let Ok(loc_str) = value.to_str() {
                if let Some(rewritten) = rewrite_location_header(loc_str, public_prefix) {
                    if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                        dst.append(LOCATION, hv);
                        continue;
                    }
                }
            }
        }

        dst.append(name.clone(), value.clone());
    }

    if is_upgrade_101 {
        dst.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }
}

/// Rewrite root-relative upstream `Location: /foo` redirects to `<public_prefix>/foo`
/// in path-mode, avoiding double-prefixing and leaving external/protocol-relative URLs untouched.
pub fn rewrite_location_header(location: &str, public_prefix: &str) -> Option<String> {
    if public_prefix.is_empty() {
        return None;
    }
    if !location.starts_with('/') || location.starts_with("//") {
        return None;
    }
    let prefix_slash = format!("{public_prefix}/");
    if location == public_prefix || location.starts_with(&prefix_slash) {
        return None;
    }
    Some(format!("{public_prefix}{location}"))
}

fn password_cookie_name(slug_lower: &str) -> String {
    format!("mh_ing_{slug_lower}")
}

fn extract_cookie(headers: &HeaderMap, target_name: &str) -> Option<String> {
    for hdr in headers.get_all(COOKIE) {
        let Ok(s) = hdr.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.trim() == target_name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn strip_cookie_from_headers(headers: &mut HeaderMap, target_name: &str) {
    let mut kept = Vec::new();
    let mut saw_any = false;
    for hdr in headers.get_all(COOKIE) {
        saw_any = true;
        let Ok(s) = hdr.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim() == target_name {
                    continue;
                }
            }
            kept.push(trimmed.to_string());
        }
    }
    if !saw_any {
        return;
    }
    headers.remove(COOKIE);
    if !kept.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&kept.join("; ")) {
            headers.insert(COOKIE, hv);
        }
    }
}

fn parse_basic_auth_password(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let b64 = val
        .strip_prefix("Basic ")
        .or_else(|| val.strip_prefix("basic "))?
        .trim();
    if b64.len() > 2_048 {
        return None;
    }
    let decoded = B64_STD
        .decode(b64)
        .or_else(|_| B64_STD_NO_PAD.decode(b64))
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (_, password) = text.split_once(':')?;
    Some(password.to_string())
}

fn parse_form_urlencoded(body: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.insert(percent_decode_form(k), percent_decode_form(v));
    }
    out
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn client_prefers_json(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    lower.contains("application/json") && !lower.contains("text/html")
}

// ────────────────────────────────────────────────────────────────────────────
// Cryptographic Verification & Signing (PBKDF2-SHA256 & HMAC-SHA256)
// ────────────────────────────────────────────────────────────────────────────

struct ParsedPbkdf2Hash {
    iterations: NonZeroU32,
    salt: Vec<u8>,
    dk: Vec<u8>,
}

fn decode_b64_flex(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    B64_STD
        .decode(trimmed)
        .or_else(|_| B64_STD_NO_PAD.decode(trimmed))
        .ok()
}

fn decode_hmac_key(b64: &str) -> Option<Arc<[u8]>> {
    let trimmed = b64.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = decode_b64_flex(trimmed)?;
    if bytes.len() < 16 {
        return None;
    }
    Some(Arc::from(bytes.into_boxed_slice()))
}

fn parse_pbkdf2_hash(raw: &str) -> Option<ParsedPbkdf2Hash> {
    let mut parts = raw.trim().split('$');
    let scheme = parts.next()?;
    let iters_str = parts.next()?;
    let salt_b64 = parts.next()?;
    let dk_b64 = parts.next()?;
    if parts.next().is_some() || scheme != "pbkdf2_sha256" {
        return None;
    }
    let iters: u32 = iters_str.parse().ok()?;
    if !(PBKDF2_MIN_ITERS..=PBKDF2_MAX_ITERS).contains(&iters) {
        return None;
    }
    let iterations = NonZeroU32::new(iters)?;
    let salt = decode_b64_flex(salt_b64)?;
    let dk = decode_b64_flex(dk_b64)?;
    if salt.len() < 8 || dk.len() != 32 {
        return None;
    }
    Some(ParsedPbkdf2Hash {
        iterations,
        salt,
        dk,
    })
}

/// Produce a canonical `X-MeshHarbor-Edge-Auth` header value matching the
/// cross-lane contract:
/// `<route_id_hex>.<exp_unix>.<hmac_sha256_hex>`
/// where HMAC input is `"mh-edge-auth:v1:{route_id}:{exp_unix}:{client_ip}"`.
pub fn sign_edge_auth(
    hmac_key: &[u8],
    route_id: &ObjectId,
    exp_unix: i64,
    client_ip: IpAddr,
) -> String {
    let rid = route_id.to_hex();
    let canonical_ip = client_ip.to_canonical();
    let msg = format!("mh-edge-auth:v1:{rid}:{exp_unix}:{canonical_ip}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&key, msg.as_bytes());
    format!("{rid}.{exp_unix}.{}", hex::encode(tag.as_ref()))
}

/// Constant-time verification of `X-MeshHarbor-Edge-Auth`.
pub fn verify_edge_auth(
    hmac_key: &[u8],
    expected_route_id: &ObjectId,
    client_ip: IpAddr,
    header_value: &str,
    now_unix: i64,
) -> bool {
    let mut parts = header_value.trim().split('.');
    let (Some(rid), Some(exp_str), Some(sig_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if rid != expected_route_id.to_hex() {
        return false;
    }
    let Ok(exp_unix) = exp_str.parse::<i64>() else {
        return false;
    };
    if exp_unix <= 0 || now_unix > exp_unix {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let canonical_ip = client_ip.to_canonical();
    let msg = format!("mh-edge-auth:v1:{rid}:{exp_unix}:{canonical_ip}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    hmac::verify(&key, msg.as_bytes(), &sig_bytes).is_ok()
}

fn sign_password_cookie(
    hmac_key: &[u8],
    route_id: &ObjectId,
    slug_lower: &str,
    route_revision: u64,
    exp_unix: i64,
) -> String {
    let msg = format!(
        "mh-ing-cookie:v1:{}:{}:{}:{}",
        route_id.to_hex(),
        slug_lower,
        route_revision,
        exp_unix
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    let tag = hmac::sign(&key, msg.as_bytes());
    format!("{exp_unix}.{}", hex::encode(tag.as_ref()))
}

fn verify_password_cookie(
    hmac_key: &[u8],
    route_id: &ObjectId,
    slug_lower: &str,
    route_revision: u64,
    cookie_val: &str,
    now_unix: i64,
) -> bool {
    let Some((exp_str, sig_hex)) = cookie_val.trim().split_once('.') else {
        return false;
    };
    let Ok(exp_unix) = exp_str.parse::<i64>() else {
        return false;
    };
    if exp_unix <= 0 || now_unix > exp_unix {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let msg = format!(
        "mh-ing-cookie:v1:{}:{}:{}:{}",
        route_id.to_hex(),
        slug_lower,
        route_revision,
        exp_unix
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
    hmac::verify(&key, msg.as_bytes(), &sig_bytes).is_ok()
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ────────────────────────────────────────────────────────────────────────────
// Apple-Native Glassmorphic Password Gate & Error Pages
// ────────────────────────────────────────────────────────────────────────────

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

fn html_response(status: StatusCode, body: String) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(ProxyBody::from_bytes(body))
        .unwrap_or_else(|_| Response::new(ProxyBody::empty()))
}

fn error_response(
    status: StatusCode,
    code: &str,
    title: &str,
    message: &str,
    wants_json: bool,
) -> Response<ProxyBody> {
    if wants_json {
        let payload = serde_json::json!({
            "error": code,
            "status": status.as_u16(),
            "title": title,
            "message": message,
        })
        .to_string();
        return Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .header(CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .body(ProxyBody::from_bytes(payload))
            .unwrap_or_else(|_| Response::new(ProxyBody::empty()));
    }

    let status_num = status.as_u16();
    let safe_title = html_escape(title);
    let safe_msg = html_escape(message);
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{safe_title} · MeshHarbor</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: radial-gradient(circle at 20% 0%, #eef2ff 0%, #f5f5f7 55%, #eceef2 100%);
  --card: rgba(255, 255, 255, 0.78);
  --border: rgba(0, 0, 0, 0.08);
  --text: #1d1d1f;
  --muted: #6e6e73;
  --badge-bg: rgba(0, 113, 227, 0.1);
  --badge-fg: #0071e3;
  --shadow: 0 24px 60px rgba(0, 0, 0, 0.08), 0 1px 3px rgba(0, 0, 0, 0.04);
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: radial-gradient(circle at 20% 0%, #151b2b 0%, #0b0d12 58%, #07080c 100%);
    --card: rgba(28, 30, 38, 0.74);
    --border: rgba(255, 255, 255, 0.11);
    --text: #f5f5f7;
    --muted: #a1a1a6;
    --badge-bg: rgba(10, 132, 255, 0.18);
    --badge-fg: #409cff;
    --shadow: 0 28px 68px rgba(0, 0, 0, 0.45), 0 1px 0 rgba(255, 255, 255, 0.06) inset;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "Segoe UI", Roboto, sans-serif;
  -webkit-font-smoothing: antialiased;
}}
.card {{
  width: 100%; max-width: 410px; padding: 34px 30px; border-radius: 22px;
  background: var(--card); border: 1px solid var(--border); box-shadow: var(--shadow);
  backdrop-filter: blur(26px) saturate(180%); -webkit-backdrop-filter: blur(26px) saturate(180%);
  text-align: center;
}}
.pill {{
  display: inline-flex; align-items: center; gap: 6px; padding: 5px 12px;
  border-radius: 999px; font-size: 12px; font-weight: 600; letter-spacing: 0.02em;
  background: var(--badge-bg); color: var(--badge-fg); margin-bottom: 18px;
}}
h1 {{ margin: 0 0 10px; font-size: 22px; font-weight: 650; letter-spacing: -0.02em; }}
p {{ margin: 0; font-size: 14px; line-height: 1.55; color: var(--muted); }}
.foot {{ margin-top: 24px; font-size: 12px; color: var(--muted); opacity: 0.8; }}
</style>
</head>
<body>
<main class="card">
  <div class="pill">HTTP {status_num} · MeshHarbor Edge</div>
  <h1>{safe_title}</h1>
  <p>{safe_msg}</p>
  <div class="foot">Zero-Trust Overlay Ingress</div>
</main>
</body>
</html>"#
    );
    html_response(status, html)
}

fn render_password_gate_html(
    display_name: &str,
    public_prefix: &str,
    next_path: &str,
    error_banner: Option<&str>,
) -> String {
    let safe_name = html_escape(if display_name.trim().is_empty() {
        "Protected Service"
    } else {
        display_name.trim()
    });
    let safe_action = html_escape(&format!("{public_prefix}{AUTH_POST_SUBPATH}"));
    let safe_next = html_escape(next_path);
    let error_html = match error_banner {
        Some(msg) => format!(r#"<div class="error" role="alert">{}</div>"#, html_escape(msg)),
        None => String::new(),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{safe_name} · MeshHarbor Access</title>
<style>
:root {{
  color-scheme: light dark;
  --bg: radial-gradient(circle at 20% 0%, #e8f0ff 0%, #f5f5f7 52%, #eaedf2 100%);
  --card: rgba(255, 255, 255, 0.80);
  --border: rgba(0, 0, 0, 0.08);
  --text: #1d1d1f;
  --muted: #6e6e73;
  --input-bg: rgba(255, 255, 255, 0.9);
  --input-border: rgba(0, 0, 0, 0.14);
  --accent: #0071e3;
  --accent-hover: #0077ed;
  --ring: rgba(0, 113, 227, 0.28);
  --err-bg: rgba(255, 59, 48, 0.10);
  --err-fg: #d70015;
  --shadow: 0 26px 64px rgba(0, 0, 0, 0.09), 0 1px 3px rgba(0, 0, 0, 0.04);
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: radial-gradient(circle at 20% 0%, #141c2f 0%, #0b0d12 56%, #06070a 100%);
    --card: rgba(28, 30, 38, 0.76);
    --border: rgba(255, 255, 255, 0.12);
    --text: #f5f5f7;
    --muted: #a1a1a6;
    --input-bg: rgba(14, 16, 22, 0.72);
    --input-border: rgba(255, 255, 255, 0.16);
    --accent: #0a84ff;
    --accent-hover: #3399ff;
    --ring: rgba(10, 132, 255, 0.35);
    --err-bg: rgba(255, 69, 58, 0.16);
    --err-fg: #ff6961;
    --shadow: 0 32px 72px rgba(0, 0, 0, 0.50), 0 1px 0 rgba(255, 255, 255, 0.07) inset;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "Segoe UI", Roboto, sans-serif;
  -webkit-font-smoothing: antialiased;
}}
.card {{
  width: 100%; max-width: 396px; padding: 36px 30px 30px; border-radius: 24px;
  background: var(--card); border: 1px solid var(--border); box-shadow: var(--shadow);
  backdrop-filter: blur(28px) saturate(185%); -webkit-backdrop-filter: blur(28px) saturate(185%);
}}
.emblem {{
  width: 48px; height: 48px; margin: 0 auto 18px; border-radius: 14px;
  background: linear-gradient(145deg, var(--accent), #5856d6);
  display: grid; place-items: center; color: #fff;
  box-shadow: 0 10px 24px rgba(0, 113, 227, 0.28);
}}
h1 {{
  margin: 0 0 6px; text-align: center; font-size: 21px; font-weight: 650;
  letter-spacing: -0.02em; word-break: break-word;
}}
.sub {{
  margin: 0 0 24px; text-align: center; font-size: 13.5px; line-height: 1.45; color: var(--muted);
}}
.error {{
  margin: 0 0 16px; padding: 10px 13px; border-radius: 12px;
  background: var(--err-bg); color: var(--err-fg);
  font-size: 13px; font-weight: 500; text-align: center;
}}
label {{
  display: block; margin-bottom: 7px; font-size: 12.5px; font-weight: 600; color: var(--muted);
}}
input[type="password"] {{
  width: 100%; padding: 12px 14px; border-radius: 12px; font-size: 15px;
  color: var(--text); background: var(--input-bg); border: 1px solid var(--input-border);
  outline: none; transition: border-color 0.16s ease, box-shadow 0.16s ease;
}}
input[type="password"]:focus {{
  border-color: var(--accent); box-shadow: 0 0 0 4px var(--ring);
}}
button {{
  width: 100%; margin-top: 16px; padding: 12px 16px; border: 0; border-radius: 12px;
  background: var(--accent); color: #fff; font-size: 15px; font-weight: 600;
  cursor: pointer; transition: background 0.15s ease, transform 0.08s ease;
}}
button:hover {{ background: var(--accent-hover); }}
button:active {{ transform: scale(0.99); }}
.foot {{
  margin-top: 22px; text-align: center; font-size: 11.5px; color: var(--muted); opacity: 0.85;
}}
</style>
</head>
<body>
<main class="card">
  <div class="emblem" aria-hidden="true">
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <rect x="4" y="11" width="16" height="10" rx="3"></rect>
      <path d="M8 11V7a4 4 0 0 1 8 0v4"></path>
    </svg>
  </div>
  <h1>{safe_name}</h1>
  <p class="sub">Enter the access passphrase to continue through MeshHarbor Edge.</p>
  {error_html}
  <form method="POST" action="{safe_action}">
    <input type="hidden" name="next" value="{safe_next}">
    <label for="mh-pass">Passphrase</label>
    <input id="mh-pass" name="password" type="password" autocomplete="current-password" placeholder="Enter passphrase" required autofocus>
    <button type="submit">Unlock Service</button>
  </form>
  <div class="foot">Protected by MeshHarbor Zero-Trust Overlay</div>
</main>
</body>
</html>"#
    )
}

// ────────────────────────────────────────────────────────────────────────────
// Unit & Live Loopback Integration Tests
// ────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{SinkExt as _, StreamExt as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    fn test_hmac_key() -> ([u8; 32], String) {
        let key = [0x42u8; 32];
        (key, B64_STD.encode(key))
    }

    fn make_pbkdf2_hash(password: &str, iters: u32) -> String {
        let salt = [0x11u8; 16];
        let mut dk = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(iters).unwrap(),
            &salt,
            password.as_bytes(),
            &mut dk,
        );
        format!(
            "pbkdf2_sha256${}${}${}",
            iters,
            B64_STD.encode(salt),
            B64_STD.encode(dk)
        )
    }

    fn base_route(port: u16, slug: &str) -> PublicIngressRouteWire {
        PublicIngressRouteWire {
            route_id: ObjectId::new(),
            tenant_id: ObjectId::new(),
            service_id: ObjectId::new(),
            display_name: "Test Service".to_string(),
            slug: slug.to_string(),
            custom_domain: None,
            vip_v4: "127.0.0.1".to_string(),
            listen_port: port,
            upstream_scheme: UpstreamSchemeWire::Http,
            strip_prefix: true,
            access_mode: IngressAccessModeWire::Public,
            password_hash: None,
            ip_allowlist: Vec::new(),
            rate_limit_rpm: 0,
            enabled: true,
            expires_at_ms: None,
            revision: 1,
        }
    }

    async fn start_test_proxy() -> (Arc<PublicIngressSupervisor>, SocketAddr) {
        let (_tx, rx) = watch::channel(OverlayView::default());
        let (sup, addrs) = PublicIngressSupervisor::start_bound(
            vec!["127.0.0.1:0".parse().unwrap()],
            rx,
        )
        .await
        .expect("bind loopback edge proxy");
        (sup, addrs[0])
    }

    fn http_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    /// Spawn a lightweight hyper HTTP/1.1 mock upstream that echoes URI, headers, and supports `/redirect`.
    async fn spawn_echo_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let uri = req.uri().to_string();
                        if req.uri().path() == "/redirect" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header(LOCATION, "/login?next=%2Fhome")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if req.uri().path() == "/redirect-ext" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header(LOCATION, "https://external.example/auth")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        let mut hdrs = serde_json::Map::new();
                        for (k, v) in req.headers() {
                            hdrs.insert(
                                k.as_str().to_string(),
                                serde_json::Value::String(v.to_str().unwrap_or("").to_string()),
                            );
                        }
                        let payload = serde_json::json!({
                            "uri": uri,
                            "headers": hdrs,
                        })
                        .to_string();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, handle)
    }

    // 1. Path routing `/s/<slug>/hello` with strip_prefix=true + Location redirect rewriting + custom domain Host routing.
    #[tokio::test]
    async fn path_routing_redirect_rewrite_and_custom_domain() {
        let (upstream_addr, _up) = spawn_echo_upstream().await;
        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();

        let mut route = base_route(upstream_addr.port(), "my-app");
        route.custom_domain = Some("app.example.test".to_string());
        sup.apply_map(1, key_b64, vec![route.clone()]);

        let client = http_client();

        // Bare `/s/my-app` -> 308 Permanent Redirect to `/meshharbor/s/my-app/` when X-MeshHarbor-Public-Prefix set
        let bare_resp = client
            .get(format!("http://{proxy_addr}/s/my-app?x=1"))
            .header(HDR_PUBLIC_PREFIX, "/meshharbor/s/my-app")
            .send()
            .await
            .unwrap();
        assert_eq!(bare_resp.status(), reqwest::StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            bare_resp.headers().get(LOCATION).unwrap().to_str().unwrap(),
            "/meshharbor/s/my-app/?x=1"
        );

        // Path mode `/s/my-app/hello?a=2` with strip_prefix=true -> upstream receives `/hello?a=2`
        let resp = client
            .get(format!("http://{proxy_addr}/s/my-app/hello?a=2"))
            .header(HDR_PUBLIC_PREFIX, "/meshharbor/s/my-app")
            .header(HDR_X_REAL_IP, "203.0.113.7")
            .header(HDR_X_FORWARDED_PROTO, "https")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(json["uri"], "/hello?a=2");
        assert_eq!(json["headers"]["x-real-ip"], "203.0.113.7");
        assert_eq!(json["headers"]["x-forwarded-proto"], "https");
        assert_eq!(json["headers"]["x-forwarded-prefix"], "/meshharbor/s/my-app");
        assert!(json["headers"].get("x-meshharbor-public-prefix").is_none());

        // Root-relative Location rewrite in path-mode (`/login?next=%2Fhome` -> `/meshharbor/s/my-app/login?next=%2Fhome`)
        let redir_resp = client
            .get(format!("http://{proxy_addr}/s/my-app/redirect"))
            .header(HDR_PUBLIC_PREFIX, "/meshharbor/s/my-app")
            .send()
            .await
            .unwrap();
        assert_eq!(redir_resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            redir_resp
                .headers()
                .get(LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/meshharbor/s/my-app/login?next=%2Fhome"
        );

        // External Location stays untouched
        let ext_resp = client
            .get(format!("http://{proxy_addr}/s/my-app/redirect-ext"))
            .header(HDR_PUBLIC_PREFIX, "/meshharbor/s/my-app")
            .send()
            .await
            .unwrap();
        assert_eq!(
            ext_resp.headers().get(LOCATION).unwrap().to_str().unwrap(),
            "https://external.example/auth"
        );

        // Custom domain Host routing (`Host: app.example.test:443`) -> upstream receives `/custom/path` untouched, Location NOT prefixed
        let dom_resp = client
            .get(format!("http://{proxy_addr}/custom/path?z=9"))
            .header(HOST, "app.example.test:443")
            .send()
            .await
            .unwrap();
        assert_eq!(dom_resp.status(), reqwest::StatusCode::OK);
        let dom_json: serde_json::Value = dom_resp.json().await.unwrap();
        assert_eq!(dom_json["uri"], "/custom/path?z=9");

        let dom_redir = client
            .get(format!("http://{proxy_addr}/redirect"))
            .header(HOST, "app.example.test")
            .send()
            .await
            .unwrap();
        assert_eq!(
            dom_redir.headers().get(LOCATION).unwrap().to_str().unwrap(),
            "/login?next=%2Fhome"
        );

        // Verify batched telemetry recorded requests & bytes
        let deltas = sup.drain_telemetry_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].route_id, route.route_id);
        assert_eq!(deltas[0].requests_delta, 5);
        assert!(deltas[0].bytes_out_delta > 0);
        assert!(deltas[0].last_access_at_ms.is_some());
        // Second drain is empty when no new traffic
        assert!(sup.drain_telemetry_deltas().is_empty());

        sup.shutdown().await;
    }

    // 2. Full end-to-end WebSocket `101 Switching Protocols` echo through the hyper 1.9 proxy!
    #[tokio::test]
    async fn websocket_101_full_duplex_echo() {
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_upstream_addr = ws_listener.local_addr().unwrap();
        let _up = tokio::spawn(async move {
            let (stream, _) = ws_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_text() || msg.is_binary() {
                    ws.send(msg).await.unwrap();
                } else if msg.is_close() {
                    let _ = ws.close(None).await;
                    break;
                }
            }
        });

        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();
        let route = base_route(ws_upstream_addr.port(), "jupyter");
        sup.apply_map(1, key_b64, vec![route.clone()]);

        let url = format!("ws://{proxy_addr}/s/jupyter/api/kernels/ws");
        let (mut ws, resp) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("WS handshake through hyper proxy");
        assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

        ws.send(WsMessage::Text("hello-kernel".into()))
            .await
            .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert_eq!(reply, WsMessage::Text("hello-kernel".into()));

        ws.send(WsMessage::Binary(vec![1, 2, 3, 4, 5].into()))
            .await
            .unwrap();
        let bin_reply = ws.next().await.unwrap().unwrap();
        assert_eq!(bin_reply, WsMessage::Binary(vec![1, 2, 3, 4, 5].into()));

        let _ = ws.close(None).await;
        // Drain close frame / allow splice task to record bytes
        tokio::time::sleep(Duration::from_millis(40)).await;

        let deltas = sup.drain_telemetry_deltas();
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].requests_delta, 1);
        assert!(deltas[0].bytes_in_delta > 0, "expected WS bytes_in > 0");
        assert!(deltas[0].bytes_out_delta > 0, "expected WS bytes_out > 0");

        sup.shutdown().await;
    }

    // 3. Zero-buffered SSE streaming: chunk 1 arrives at client BEFORE upstream sends chunk 2!
    #[tokio::test]
    async fn zero_buffered_sse_streaming() {
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();

        let _up = tokio::spawn(async move {
            let (mut sock, _) = sse_listener.accept().await.unwrap();
            // Read request headers
            let mut req_buf = vec![0u8; 2048];
            let _ = sock.read(&mut req_buf).await.unwrap();

            // Write chunked SSE headers + chunk 1 immediately, then WAIT on gate_rx before sending chunk 2!
            let chunk1 = b"data: token-1\n\n";
            let head_and_chunk1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                chunk1.len()
            );
            sock.write_all(head_and_chunk1.as_bytes()).await.unwrap();
            sock.write_all(chunk1).await.unwrap();
            sock.write_all(b"\r\n").await.unwrap();
            sock.flush().await.unwrap();

            // Block until client proves it ALREADY received chunk 1!
            let _ = gate_rx.await;

            let chunk2 = b"data: token-2\n\n";
            let frame2 = format!("{:x}\r\n", chunk2.len());
            sock.write_all(frame2.as_bytes()).await.unwrap();
            sock.write_all(chunk2).await.unwrap();
            sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
        });

        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();
        let route = base_route(sse_addr.port(), "llm");
        sup.apply_map(1, key_b64, vec![route]);

        let client = http_client();
        let mut resp = client
            .get(format!("http://{proxy_addr}/s/llm/v1/chat"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // Read chunk 1 with a tight timeout BEFORE unlocking gate_tx!
        let first = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
            .await
            .expect("chunk 1 must arrive without waiting for chunk 2 (zero buffering!)")
            .unwrap()
            .expect("expected first SSE chunk");
        assert_eq!(first.as_ref(), b"data: token-1\n\n");

        // Now unlock upstream to emit chunk 2!
        gate_tx.send(()).unwrap();

        let second = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
            .await
            .expect("chunk 2 should arrive after gate opens")
            .unwrap()
            .expect("expected second SSE chunk");
        assert_eq!(second.as_ref(), b"data: token-2\n\n");

        let eof = resp.chunk().await.unwrap();
        assert!(eof.is_none());

        sup.shutdown().await;
    }

    // 4. Password Gate: unauthorized GET -> Apple HTML -> wrong password rejected -> right password POST
    //    sets signed HttpOnly cookie -> subsequent GET succeeds (cookie stripped upstream, sibling kept) ->
    //    bumping revision invalidates cookie -> Authorization: Basic succeeds!
    #[tokio::test]
    async fn password_gate_cookie_revision_invalidation_and_basic_auth() {
        let (upstream_addr, _up) = spawn_echo_upstream().await;
        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();

        let mut route = base_route(upstream_addr.port(), "vault");
        route.display_name = "SIAT63 Lab".to_string();
        route.access_mode = IngressAccessModeWire::Password;
        route.password_hash = Some(make_pbkdf2_hash("s3cr3t+pass&1", 10_000));
        route.revision = 1;
        sup.apply_map(1, key_b64.clone(), vec![route.clone()]);

        let client = http_client();

        // (a) Unauthorized GET returns 401 with Apple Password Gate HTML
        let unauth = client
            .get(format!("http://{proxy_addr}/s/vault/dashboard"))
            .header(ACCEPT, "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
        let html = unauth.text().await.unwrap();
        assert!(html.contains("SIAT63 Lab"));
        assert!(html.contains("/s/vault/_mh_ingress_auth"));
        assert!(html.contains("Unlock Service"));

        // (b) Wrong password POST rejected with 401 & no Set-Cookie
        let wrong = client
            .post(format!("http://{proxy_addr}/s/vault/_mh_ingress_auth"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("password=wrong&next=%2Fs%2Fvault%2Fdashboard")
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert!(wrong.headers().get(SET_COOKIE).is_none());

        // (c) Open-redirect attempt in `next` is sanitized back to `/s/vault/`
        let ok_post = client
            .post(format!("http://{proxy_addr}/s/vault/_mh_ingress_auth"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(HDR_X_FORWARDED_PROTO, "https")
            .body("password=s3cr3t%2Bpass%261&next=//evil.example/steal")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_post.status(), reqwest::StatusCode::SEE_OTHER);
        assert_eq!(
            ok_post.headers().get(LOCATION).unwrap().to_str().unwrap(),
            "/s/vault/"
        );
        let set_cookie = ok_post
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.starts_with("mh_ing_vault="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Max-Age=43200"));
        assert!(set_cookie.contains("Secure"));
        let cookie_kv = set_cookie.split(';').next().unwrap().to_string();

        // (d) Subsequent GET with signed cookie succeeds, strips `mh_ing_vault`, preserves sibling cookie!
        let authed = client
            .get(format!("http://{proxy_addr}/s/vault/dashboard"))
            .header(COOKIE, format!("app_sid=xyz; {cookie_kv}; theme=dark"))
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status(), reqwest::StatusCode::OK);
        let json: serde_json::Value = authed.json().await.unwrap();
        assert_eq!(json["uri"], "/dashboard");
        let upstream_cookie = json["headers"]["cookie"].as_str().unwrap();
        assert!(!upstream_cookie.contains("mh_ing_vault"));
        assert!(upstream_cookie.contains("app_sid=xyz"));
        assert!(upstream_cookie.contains("theme=dark"));

        // (e) Bumping route `revision` IMMEDIATELY invalidates prior cookie!
        route.revision = 2;
        sup.apply_map(2, key_b64, vec![route]);
        let after_bump = client
            .get(format!("http://{proxy_addr}/s/vault/dashboard"))
            .header(COOKIE, &cookie_kv)
            .send()
            .await
            .unwrap();
        assert_eq!(after_bump.status(), reqwest::StatusCode::UNAUTHORIZED);

        // (f) `Authorization: Basic` succeeds and strips the gate Authorization header upstream!
        let basic_val = format!("Basic {}", B64_STD.encode("user:s3cr3t+pass&1"));
        let basic_resp = client
            .get(format!("http://{proxy_addr}/s/vault/api"))
            .header(AUTHORIZATION, basic_val)
            .send()
            .await
            .unwrap();
        assert_eq!(basic_resp.status(), reqwest::StatusCode::OK);
        let basic_json: serde_json::Value = basic_resp.json().await.unwrap();
        assert_eq!(basic_json["uri"], "/api");
        assert!(basic_json["headers"].get("authorization").is_none());

        sup.shutdown().await;
    }

    // 5. Account Gate: missing/tampered X-MeshHarbor-Edge-Auth rejected -> valid HMAC proof succeeds
    //    AND header is stripped before reaching upstream!
    #[tokio::test]
    async fn account_gate_hmac_verification_and_strip() {
        let (upstream_addr, _up) = spawn_echo_upstream().await;
        let (sup, proxy_addr) = start_test_proxy().await;
        let (key, key_b64) = test_hmac_key();

        let mut route = base_route(upstream_addr.port(), "private-app");
        route.access_mode = IngressAccessModeWire::Account;
        sup.apply_map(1, key_b64, vec![route.clone()]);

        let client = http_client();
        let visitor_ip: IpAddr = "198.51.100.42".parse().unwrap();

        // Missing header -> 401
        let missing = client
            .get(format!("http://{proxy_addr}/s/private-app/"))
            .header(HDR_X_REAL_IP, visitor_ip.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Tampered HMAC -> 401
        let valid_proof = sign_edge_auth(&key, &route.route_id, now_unix_secs() + 60, visitor_ip);
        let tampered = format!("{}00", &valid_proof[..valid_proof.len() - 2]);
        let bad_sig = client
            .get(format!("http://{proxy_addr}/s/private-app/"))
            .header(HDR_X_REAL_IP, visitor_ip.to_string())
            .header(HDR_EDGE_AUTH, tampered)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_sig.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Expired proof -> 401
        let expired_proof =
            sign_edge_auth(&key, &route.route_id, now_unix_secs() - 5, visitor_ip);
        let expired_resp = client
            .get(format!("http://{proxy_addr}/s/private-app/"))
            .header(HDR_X_REAL_IP, visitor_ip.to_string())
            .header(HDR_EDGE_AUTH, expired_proof)
            .send()
            .await
            .unwrap();
        assert_eq!(expired_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Valid proof -> 200 OK AND `x-meshharbor-edge-auth` is stripped before reaching upstream!
        let ok = client
            .get(format!("http://{proxy_addr}/s/private-app/secret"))
            .header(HDR_X_REAL_IP, visitor_ip.to_string())
            .header(HDR_EDGE_AUTH, valid_proof)
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);
        let json: serde_json::Value = ok.json().await.unwrap();
        assert_eq!(json["uri"], "/secret");
        assert!(
            json["headers"].get(HDR_EDGE_AUTH).is_none(),
            "X-MeshHarbor-Edge-Auth MUST be stripped before reaching upstream"
        );

        sup.shutdown().await;
    }

    // 6. IP Allowlist CIDR, Expiry (410), Disabled (503), and Rate Limit (429 + Retry-After).
    #[tokio::test]
    async fn gate_allowlist_expiry_disabled_and_rate_limit() {
        let (upstream_addr, _up) = spawn_echo_upstream().await;
        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();

        let mut disabled_route = base_route(upstream_addr.port(), "disabled");
        disabled_route.enabled = false;

        let mut expired_route = base_route(upstream_addr.port(), "expired");
        expired_route.expires_at_ms = Some(now_unix_ms() - 1_000);

        let mut cidr_route = base_route(upstream_addr.port(), "cidr");
        cidr_route.ip_allowlist = vec!["198.51.100.0/24".to_string()];

        let mut rl_route = base_route(upstream_addr.port(), "ratelimit");
        rl_route.rate_limit_rpm = 2;

        sup.apply_map(
            1,
            key_b64,
            vec![disabled_route, expired_route, cidr_route, rl_route],
        );

        let client = http_client();

        // Disabled -> 503
        let r_dis = client
            .get(format!("http://{proxy_addr}/s/disabled/"))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(r_dis.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // Expired -> 410
        let r_exp = client
            .get(format!("http://{proxy_addr}/s/expired/"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_exp.status(), reqwest::StatusCode::GONE);

        // IP Allowlist: outside CIDR -> 403, inside CIDR -> 200
        let r_deny = client
            .get(format!("http://{proxy_addr}/s/cidr/"))
            .header(HDR_X_REAL_IP, "203.0.113.9")
            .send()
            .await
            .unwrap();
        assert_eq!(r_deny.status(), reqwest::StatusCode::FORBIDDEN);

        let r_allow = client
            .get(format!("http://{proxy_addr}/s/cidr/ok"))
            .header(HDR_X_REAL_IP, "198.51.100.77")
            .send()
            .await
            .unwrap();
        assert_eq!(r_allow.status(), reqwest::StatusCode::OK);

        // Rate limit (rpm = 2): 2 allowed, 3rd returns 429 + Retry-After
        for _ in 0..2 {
            let ok = client
                .get(format!("http://{proxy_addr}/s/ratelimit/"))
                .header(HDR_X_REAL_IP, "192.0.2.10")
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status(), reqwest::StatusCode::OK);
        }
        let limited = client
            .get(format!("http://{proxy_addr}/s/ratelimit/"))
            .header(HDR_X_REAL_IP, "192.0.2.10")
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().get(RETRY_AFTER).is_some());

        sup.shutdown().await;
    }

    // 7. Extra: Upstream `HttpsInsecure` self-signed TLS + WS telemetry sink flush/requeue.
    #[tokio::test]
    async fn upstream_https_insecure_and_telemetry_sink_flush() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = listener.local_addr().unwrap();
        let _up = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"self-signed-ok")))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();
        let mut route = base_route(tls_addr.port(), "proxmox");
        route.upstream_scheme = UpstreamSchemeWire::HttpsInsecure;
        sup.apply_map(1, key_b64, vec![route.clone()]);

        let (ws_tx, mut ws_rx) = mpsc::channel::<ClientMsg>(4);
        let _sink_guard = sup.attach_ws_sink(ws_tx);

        let client = http_client();
        let resp = client
            .get(format!("http://{proxy_addr}/s/proxmox/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "self-signed-ok");

        assert!(sup.flush_telemetry_once());
        match ws_rx.try_recv().expect("expected telemetry frame") {
            ClientMsg::PublicIngressTelemetry { reports } => {
                assert_eq!(reports.len(), 1);
                assert_eq!(reports[0].route_id, route.route_id);
                assert_eq!(reports[0].requests_delta, 1);
                assert_eq!(reports[0].bytes_out_delta, b"self-signed-ok".len() as u64);
                // Requeue restores deltas cleanly
                sup.requeue_telemetry(reports);
                let redrained = sup.drain_telemetry_deltas();
                assert_eq!(redrained.len(), 1);
                assert_eq!(redrained[0].requests_delta, 1);
            }
            other => panic!("unexpected ClientMsg: {other:?}"),
        }

        sup.shutdown().await;
    }

    // 8. Netstack SOCKS5 overlay dial + strip_prefix=false + bind-addr parser sanity.
    #[tokio::test]
    async fn overlay_socks5_dial_and_strip_prefix_false() {
        assert!(parse_bind_addrs("").is_empty());
        assert!(parse_bind_addrs("  ,  , not-an-addr ").is_empty());
        assert_eq!(
            parse_bind_addrs_with_policy("127.0.0.1:18480, 172.20.0.1:18480, 127.0.0.1:18480", false),
            vec![
                "127.0.0.1:18480".parse::<SocketAddr>().unwrap(),
                "172.20.0.1:18480".parse::<SocketAddr>().unwrap(),
            ]
        );
        // Wildcard (`0.0.0.0` / `::`) and public IPs are blocked by default,
        // while loopback + Docker bridge (`172.20.0.1`) + ULA stay allowed.
        assert_eq!(
            parse_bind_addrs_with_policy(
                "0.0.0.0:18480, [::]:18480, 38.76.210.186:18480, 172.20.0.1:18480, [::1]:18480",
                false
            ),
            vec![
                "172.20.0.1:18480".parse::<SocketAddr>().unwrap(),
                "[::1]:18480".parse::<SocketAddr>().unwrap(),
            ]
        );
        // Explicit opt-in permits wildcard / public binds intentionally.
        assert_eq!(
            parse_bind_addrs_with_policy("0.0.0.0:18480, 38.76.210.186:18480", true).len(),
            2
        );

        let (upstream_addr, _up) = spawn_echo_upstream().await;

        // Minimal loopback SOCKS5 server verifying `client_connect` dials the VIP and splices to upstream.
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let requested_target = Arc::new(Mutex::new(None::<(String, u16)>));
        let requested_target_srv = Arc::clone(&requested_target);
        let _socks = tokio::spawn(async move {
            let (mut client, _) = socks_listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            client.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 4];
            client.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0x05);
            assert_eq!(head[1], 0x01); // CONNECT
            assert_eq!(head[3], 0x03); // DOMAIN
            let mut dlen = [0u8; 1];
            client.read_exact(&mut dlen).await.unwrap();
            let mut host_bytes = vec![0u8; dlen[0] as usize];
            client.read_exact(&mut host_bytes).await.unwrap();
            let mut port_bytes = [0u8; 2];
            client.read_exact(&mut port_bytes).await.unwrap();
            let dst_host = String::from_utf8(host_bytes).unwrap();
            let dst_port = u16::from_be_bytes(port_bytes);
            *requested_target_srv.lock().unwrap() = Some((dst_host, dst_port));

            let mut upstream = TcpStream::connect(upstream_addr).await.unwrap();
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let mut view = OverlayView::default();
        view.overlay_socks5_port = Some(socks_port);
        let (_tx, rx) = watch::channel(view);
        let (sup, addrs) = PublicIngressSupervisor::start_bound(
            vec!["127.0.0.1:0".parse().unwrap()],
            rx,
        )
        .await
        .unwrap();
        let proxy_addr = addrs[0];

        let (_key, key_b64) = test_hmac_key();
        let mut route = base_route(8888, "nb");
        route.vip_v4 = "100.65.72.41".to_string();
        route.strip_prefix = false;
        sup.apply_map(1, key_b64, vec![route]);

        let client = http_client();
        let resp = client
            .get(format!("http://{proxy_addr}/s/nb/lab/tree?token=1"))
            .header(HDR_PUBLIC_PREFIX, "/meshharbor/s/nb")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(json["uri"], "/meshharbor/s/nb/lab/tree?token=1");
        assert_eq!(
            requested_target.lock().unwrap().as_ref(),
            Some(&("100.65.72.41".to_string(), 8888))
        );

        sup.shutdown().await;
    }

    // 9. P1-8: Reject obsolete `PublicIngressMap` revisions without overwriting newer tables.
    #[tokio::test]
    async fn apply_map_ignores_obsolete_revisions() {
        let (upstream_addr, _up) = spawn_echo_upstream().await;
        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();

        let alpha = base_route(upstream_addr.port(), "alpha");
        let stale = base_route(upstream_addr.port(), "stale");
        let beta = base_route(upstream_addr.port(), "beta");
        let gamma = base_route(upstream_addr.port(), "gamma");
        let reset = base_route(upstream_addr.port(), "reset");

        sup.apply_map(10, key_b64.clone(), vec![alpha]);
        assert_eq!(sup.table_revision(), 10);

        let client = http_client();
        let ok_alpha = client
            .get(format!("http://{proxy_addr}/s/alpha/"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_alpha.status(), reqwest::StatusCode::OK);

        // Obsolete revision 9 must be ignored completely — table stays at revision 10 with `alpha`.
        sup.apply_map(9, key_b64.clone(), vec![stale]);
        assert_eq!(sup.table_revision(), 10);

        let still_alpha = client
            .get(format!("http://{proxy_addr}/s/alpha/"))
            .send()
            .await
            .unwrap();
        assert_eq!(still_alpha.status(), reqwest::StatusCode::OK);

        let no_stale = client
            .get(format!("http://{proxy_addr}/s/stale/"))
            .send()
            .await
            .unwrap();
        assert_eq!(no_stale.status(), reqwest::StatusCode::NOT_FOUND);

        // Same revision (10) replaces cleanly.
        sup.apply_map(10, key_b64.clone(), vec![beta]);
        assert_eq!(sup.table_revision(), 10);
        let ok_beta = client
            .get(format!("http://{proxy_addr}/s/beta/"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_beta.status(), reqwest::StatusCode::OK);

        // Strictly newer revision (11) replaces cleanly.
        sup.apply_map(11, key_b64.clone(), vec![gamma]);
        assert_eq!(sup.table_revision(), 11);
        let ok_gamma = client
            .get(format!("http://{proxy_addr}/s/gamma/"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_gamma.status(), reqwest::StatusCode::OK);

        // Revision 0 is permitted as an explicit reset/unversioned map.
        sup.apply_map(0, key_b64, vec![reset]);
        assert_eq!(sup.table_revision(), 0);
        let ok_reset = client
            .get(format!("http://{proxy_addr}/s/reset/"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_reset.status(), reqwest::StatusCode::OK);

        sup.shutdown().await;
    }

    // 10. P1-12: `shutdown()` gracefully terminates live WebSocket splices and SSE streams
    //     within a bounded window and drains `active_tasks` to 0.
    #[tokio::test]
    async fn shutdown_terminates_live_websocket_and_sse_streams_and_drains_tasks() {
        // Live WebSocket upstream holding connection open until closed.
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let _ws_up = tokio::spawn(async move {
            let (stream, _) = ws_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_text() || msg.is_binary() {
                    if ws.send(msg).await.is_err() {
                        break;
                    }
                } else if msg.is_close() {
                    break;
                }
            }
        });

        // Live SSE upstream emitting chunk 1 then stalling open indefinitely.
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let _sse_up = tokio::spawn(async move {
            let (mut sock, _) = sse_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let _ = sock.read(&mut req_buf).await.unwrap();
            let chunk1 = b"data: live\n\n";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                chunk1.len()
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(chunk1).await.unwrap();
            sock.write_all(b"\r\n").await.unwrap();
            sock.flush().await.unwrap();
            std::future::pending::<()>().await;
        });

        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();
        let ws_route = base_route(ws_addr.port(), "live-ws");
        let sse_route = base_route(sse_addr.port(), "live-sse");
        sup.apply_map(1, key_b64, vec![ws_route.clone(), sse_route.clone()]);

        // Establish live WebSocket tunnel and verify active traffic.
        let ws_url = format!("ws://{proxy_addr}/s/live-ws/socket");
        let (mut ws, resp) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);
        ws.send(WsMessage::Text("ping".into())).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            WsMessage::Text("ping".into())
        );

        // Establish live SSE stream and read chunk 1 while keeping the stream open.
        let client = http_client();
        let mut sse_resp = client
            .get(format!("http://{proxy_addr}/s/live-sse/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
        let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_resp.chunk())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first_chunk.as_ref(), b"data: live\n\n");

        // Both active streams must be tracked in `active_tasks`.
        assert!(
            sup.active_task_count() >= 2,
            "expected live WS + SSE tasks tracked, got {}",
            sup.active_task_count()
        );

        // Bounded shutdown must tear down both streams promptly and drain active_tasks to 0.
        tokio::time::timeout(Duration::from_secs(2), sup.shutdown())
            .await
            .expect("shutdown must complete within bounded window");
        assert_eq!(
            sup.active_task_count(),
            0,
            "all active proxy/WS/SSE tasks must be drained to 0 after shutdown"
        );

        // Both client streams must terminate promptly rather than hanging.
        let ws_end = tokio::time::timeout(Duration::from_secs(1), ws.next())
            .await
            .expect("live WebSocket client must observe termination on shutdown");
        assert!(
            matches!(ws_end, None | Some(Err(_)) | Some(Ok(WsMessage::Close(_)))),
            "unexpected live WS message after shutdown: {ws_end:?}"
        );

        let sse_end = tokio::time::timeout(Duration::from_secs(1), sse_resp.chunk())
            .await
            .expect("live SSE client must observe termination on shutdown");
        assert!(
            matches!(sse_end, Ok(None) | Err(_)),
            "unexpected SSE chunk after shutdown: {sse_end:?}"
        );

        // Active connection counters for both routes must have returned to 0.
        for route_id in [ws_route.route_id, sse_route.route_id] {
            let active = sup
                .stats
                .get(&route_id)
                .map(|st| st.active_connections.load(Ordering::Relaxed))
                .unwrap_or(0);
            assert_eq!(active, 0, "active_connections must return to 0 on shutdown");
        }
    }

    // 11. P2-1: Idle stream closing without extra bytes emits a telemetry delta with
    //     `active_connections == 0`, and requeue preserves that pending transition.
    #[tokio::test]
    async fn telemetry_emits_active_connections_drop_to_zero_without_extra_bytes() {
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

        let _up = tokio::spawn(async move {
            let (mut sock, _) = sse_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let _ = sock.read(&mut req_buf).await.unwrap();
            let chunk1 = b"data: hello\n\n";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                chunk1.len()
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(chunk1).await.unwrap();
            sock.write_all(b"\r\n").await.unwrap();
            sock.flush().await.unwrap();

            // Wait until test drains initial telemetry, then close cleanly with 0 additional body bytes.
            let _ = close_rx.await;
            sock.write_all(b"0\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
        });

        let (sup, proxy_addr) = start_test_proxy().await;
        let (_key, key_b64) = test_hmac_key();
        let route = base_route(sse_addr.port(), "idle-sse");
        sup.apply_map(1, key_b64, vec![route.clone()]);

        let client = http_client();
        let mut resp = client
            .get(format!("http://{proxy_addr}/s/idle-sse/stream"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let first = resp.chunk().await.unwrap().unwrap();
        assert_eq!(first.as_ref(), b"data: hello\n\n");

        // Initial drain reports active_connections = 1 alongside request + chunk1 bytes.
        let initial = sup.drain_telemetry_deltas();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].route_id, route.route_id);
        assert_eq!(initial[0].requests_delta, 1);
        assert_eq!(initial[0].bytes_out_delta, b"data: hello\n\n".len() as u64);
        assert_eq!(initial[0].active_connections, 1);

        // Unchanged idle stream does not emit redundant telemetry.
        assert!(sup.drain_telemetry_deltas().is_empty());

        // Close stream without sending any extra payload bytes.
        close_tx.send(()).unwrap();
        assert!(resp.chunk().await.unwrap().is_none());
        drop(resp);

        // Wait deterministically for proxy stream body guard to drop.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let active = sup
                .stats
                .get(&route.route_id)
                .map(|st| st.active_connections.load(Ordering::Relaxed))
                .unwrap_or(0);
            if active == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "active_connections failed to drop to 0 after stream EOF"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Next drain MUST emit the `active_connections: 0` transition even with zero byte/request deltas.
        let closed = sup.drain_telemetry_deltas();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].route_id, route.route_id);
        assert_eq!(closed[0].requests_delta, 0);
        assert_eq!(closed[0].bytes_in_delta, 0);
        assert_eq!(closed[0].bytes_out_delta, 0);
        assert_eq!(closed[0].active_connections, 0);

        // Requeue on simulated send failure must preserve re-emission of `active_connections == 0`.
        sup.requeue_telemetry(closed);
        let redrained = sup.drain_telemetry_deltas();
        assert_eq!(redrained.len(), 1);
        assert_eq!(redrained[0].route_id, route.route_id);
        assert_eq!(redrained[0].active_connections, 0);

        // Once delivered, no further empty deltas are emitted.
        assert!(sup.drain_telemetry_deltas().is_empty());

        sup.shutdown().await;
    }

    // 12. P2-2: Telemetry flush splits 300 active routes into batches of 256 + 44 and
    //     requeues all unsent batches loss-free on partial or total channel failure.
    #[tokio::test]
    async fn telemetry_flush_splits_300_routes_into_256_and_44_and_requeues_unsent() {
        let (_tx, rx) = watch::channel(OverlayView::default());
        let sup = PublicIngressSupervisor::new_unstarted(rx);
        let (_key, key_b64) = test_hmac_key();

        let routes: Vec<PublicIngressRouteWire> = (0..300)
            .map(|i| base_route(9000, &format!("svc-{i}")))
            .collect();
        let expected_ids: HashSet<ObjectId> = routes.iter().map(|r| r.route_id).collect();
        sup.apply_map(1, key_b64, routes);

        let seed_all_routes = || {
            for id in &expected_ids {
                let st = sup.stats.get(id).expect("route stats initialized");
                st.requests_delta.fetch_add(1, Ordering::Relaxed);
                st.bytes_out_delta.fetch_add(64, Ordering::Relaxed);
            }
        };

        // (a) Normal flush emits exactly 2 messages: 256 + 44 covering all 300 routes.
        seed_all_routes();
        let (ws_tx, mut ws_rx) = mpsc::channel::<ClientMsg>(4);
        let guard = sup.attach_ws_sink(ws_tx);
        assert!(sup.flush_telemetry_once());

        let batch1 = match ws_rx.try_recv().expect("expected batch 1") {
            ClientMsg::PublicIngressTelemetry { reports } => reports,
            other => panic!("unexpected ClientMsg: {other:?}"),
        };
        let batch2 = match ws_rx.try_recv().expect("expected batch 2") {
            ClientMsg::PublicIngressTelemetry { reports } => reports,
            other => panic!("unexpected ClientMsg: {other:?}"),
        };
        assert!(ws_rx.try_recv().is_err(), "expected exactly 2 batches");
        assert_eq!(batch1.len(), 256);
        assert_eq!(batch2.len(), 44);
        let seen: HashSet<ObjectId> = batch1
            .into_iter()
            .chain(batch2)
            .map(|r| {
                assert_eq!(r.requests_delta, 1);
                assert_eq!(r.bytes_out_delta, 64);
                r.route_id
            })
            .collect();
        assert_eq!(seen, expected_ids);
        assert!(sup.drain_telemetry_deltas().is_empty());
        drop(guard);

        // (b) Partial channel failure (capacity 1): batch 1 (256) sent, batch 2 (44) requeued loss-free.
        seed_all_routes();
        let (cap1_tx, mut cap1_rx) = mpsc::channel::<ClientMsg>(1);
        let cap1_guard = sup.attach_ws_sink(cap1_tx);
        assert!(sup.flush_telemetry_once());

        let first_sent = match cap1_rx.try_recv().expect("expected first batch in cap-1 channel") {
            ClientMsg::PublicIngressTelemetry { reports } => reports,
            other => panic!("unexpected ClientMsg: {other:?}"),
        };
        assert_eq!(first_sent.len(), 256);
        assert!(cap1_rx.try_recv().is_err());

        // Second flush delivers the 44 requeued routes cleanly.
        assert!(sup.flush_telemetry_once());
        let second_sent = match cap1_rx.try_recv().expect("expected requeued 44-route batch") {
            ClientMsg::PublicIngressTelemetry { reports } => reports,
            other => panic!("unexpected ClientMsg: {other:?}"),
        };
        assert_eq!(second_sent.len(), 44);
        let partial_seen: HashSet<ObjectId> = first_sent
            .into_iter()
            .chain(second_sent)
            .map(|r| r.route_id)
            .collect();
        assert_eq!(partial_seen, expected_ids);
        assert!(sup.drain_telemetry_deltas().is_empty());
        drop(cap1_guard);

        // (c) Total channel failure (closed sink): failed batch (256) AND remaining unsent batch (44)
        //     are all requeued loss-free for the next sink!
        seed_all_routes();
        let (closed_tx, closed_rx) = mpsc::channel::<ClientMsg>(1);
        drop(closed_rx);
        let closed_guard = sup.attach_ws_sink(closed_tx);
        assert!(!sup.flush_telemetry_once());
        drop(closed_guard);

        let (fresh_tx, mut fresh_rx) = mpsc::channel::<ClientMsg>(4);
        let _fresh_guard = sup.attach_ws_sink(fresh_tx);
        assert!(sup.flush_telemetry_once());
        let recovered1 = match fresh_rx.try_recv().expect("expected recovered batch 1") {
            ClientMsg::PublicIngressTelemetry { reports } => reports,
            other => panic!("unexpected ClientMsg: {other:?}"),
        };
        let recovered2 = match fresh_rx.try_recv().expect("expected recovered batch 2") {
            ClientMsg::PublicIngressTelemetry { reports } => reports,
            other => panic!("unexpected ClientMsg: {other:?}"),
        };
        assert!(fresh_rx.try_recv().is_err());
        assert_eq!(recovered1.len(), 256);
        assert_eq!(recovered2.len(), 44);
        let recovered_seen: HashSet<ObjectId> = recovered1
            .into_iter()
            .chain(recovered2)
            .map(|r| {
                assert_eq!(r.requests_delta, 1);
                assert_eq!(r.bytes_out_delta, 64);
                r.route_id
            })
            .collect();
        assert_eq!(recovered_seen, expected_ids);
        assert!(sup.drain_telemetry_deltas().is_empty());
    }
}
