// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Cross-tenant single-service reverse-tunnel broker for MeshHarbor v7.21
//! Multi-Tenant Global Nearest-Edge Public Ingress.
//!
//! Security & Isolation Invariants:
//! - Strictly single-service: the target device receives ONLY the DB-authoritative
//!   `ServiceTargetWire` for `route.service_id` (NEVER trusting edge input, NEVER
//!   joining the edge's overlay network, NEVER exposing arbitrary LAN/loopback ports).
//! - Fail-closed authorization: validates `stream_id`, edge eligibility (platform
//!   forwarding pool or route owner), route enabled/unexpired state, active tenant,
//!   permanent/non-guest/uncontained target device, and LAN-target admin policy.
//! - Direct edge TLS path uses a 30s HMAC-SHA256 `stream_token` bound to
//!   `(stream_id, route_id, exp_ms)` under the edge's effective HKDF key.
//! - Control-plane WebSocket relay fallback uses bounded pending slots (TTL 15s,
//!   max 4096 total, 32/route, 64/tenant), independent single-use 256-bit target/edge
//!   tokens verified in constant time alongside authenticated `AuthAgent` identity,
//!   and pure binary frame splicing.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::{
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::HeaderMap,
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use meshharbor_config::PublicIngressSettings;
use meshharbor_core::{ApiError, guards};
use meshharbor_db::models::{
    overlay_service::{ServiceProto, ServiceTargetModel, validate_service_target_for_proto},
    role::permissions,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::signaling::ServerMsg;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::NetworkState;
use crate::public_ingress::{
    edge_hmac_key, effective_hmac_edge_id_pure, is_permanent_trusted_agent,
    is_platform_forwarding_edge_pure, resolve_default_edge_agent,
};
use crate::service_registry::db_target_to_wire;

/// TTL for newly registered pending relay fallback slots before the target claims.
pub const RELAY_SLOT_TTL: Duration = Duration::from_secs(15);
/// Extension granted once the target claims so the edge has a full attach window.
const EDGE_ATTACH_TIMEOUT: Duration = Duration::from_secs(15);
const EDGE_CLAIM_SLOT_TTL: Duration = Duration::from_secs(20);
/// Hard cap on concurrent pending relay slots to prevent memory exhaustion.
pub const MAX_PENDING_RELAY_SLOTS: usize = 4096;
/// Per-route fairness cap so one hot route cannot starve others.
pub const MAX_PENDING_SLOTS_PER_ROUTE: usize = 32;
/// Per-tenant fairness cap so one noisy tenant cannot DoS other tenants.
pub const MAX_PENDING_SLOTS_PER_TENANT: usize = 64;
/// Lifetime of direct edge TLS `stream_token` proofs (30 seconds).
pub const STREAM_TOKEN_TTL_MS: i64 = 30_000;
/// Bounded WebSocket message size for binary relay splicing.
const MAX_RELAY_WS_MESSAGE_BYTES: usize = 1024 * 1024;
/// Stream-id prefix marking a persistent multiplexed reverse tunnel session
/// (still a valid `8..=64` ASCII `[A-Za-z0-9_-]` stream id for full backward
/// compatibility with legacy single-request peers).
pub const MUX_STREAM_ID_PREFIX: &str = "mux_";
/// Periodic WebSocket Ping interval keeping persistent multiplexed relay
/// tunnels alive across middleboxes and NATs.
pub const RELAY_WS_PING_INTERVAL: Duration = Duration::from_secs(20);
/// Maximum receive silence tolerated on either relay WebSocket leg before
/// declaring the tunnel half-open and tearing down cleanly.
pub const RELAY_WS_RX_DEADLINE: Duration = Duration::from_secs(60);

/// Returns `true` when `stream_id` denotes a persistent multiplexed reverse
/// tunnel rather than a legacy single-request stream.
pub fn is_mux_stream_id(stream_id: &str) -> bool {
    stream_id.starts_with(MUX_STREAM_ID_PREFIX) && is_valid_stream_id(stream_id)
}

/// Snapshot of pod-local bridge relay activity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PublicIngressBridgeStats {
    pub pending_slots: usize,
    pub active_relays: usize,
    pub mux_relays_total: u64,
    pub legacy_relays_total: u64,
}

struct PendingRelaySlot {
    route_id: ObjectId,
    tenant_id: ObjectId,
    edge_agent_id: ObjectId,
    target_agent_id: ObjectId,
    relay_target_token: String,
    relay_edge_token: String,
    expires_at: Instant,
    target_claimed: bool,
    edge_claimed: bool,
    edge_handoff_tx: Option<oneshot::Sender<WebSocket>>,
}

/// Reason registering a pending relay slot failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeRegisterError {
    CapacityExceeded,
    DuplicateStreamId,
    RngFailure,
}

/// Reason claiming a relay slot half failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeClaimError {
    NotFoundOrExpired,
    AlreadyUsed,
    WrongAgent,
    InvalidToken,
    TargetNotReady,
}

/// Output of a successful single-use target claim on a pending relay slot.
pub struct ClaimedTargetSlot {
    pub edge_agent_id: ObjectId,
    pub relay_edge_token: String,
    pub edge_ws_rx: oneshot::Receiver<WebSocket>,
}

/// Pod-local broker coordinating cross-tenant Public Ingress fallback WS relays.
pub struct PublicIngressBridgeHub {
    slots: DashMap<String, PendingRelaySlot>,
    max_slots: usize,
    max_slots_per_route: usize,
    max_slots_per_tenant: usize,
    slot_ttl: Duration,
    active_relays: AtomicUsize,
    mux_relays_total: AtomicU64,
    legacy_relays_total: AtomicU64,
}

impl Default for PublicIngressBridgeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl PublicIngressBridgeHub {
    pub fn new() -> Self {
        Self::with_fairness_limits(
            MAX_PENDING_RELAY_SLOTS,
            MAX_PENDING_SLOTS_PER_ROUTE,
            MAX_PENDING_SLOTS_PER_TENANT,
            RELAY_SLOT_TTL,
        )
    }

    pub fn with_limits(max_slots: usize, slot_ttl: Duration) -> Self {
        Self::with_fairness_limits(
            max_slots,
            MAX_PENDING_SLOTS_PER_ROUTE,
            MAX_PENDING_SLOTS_PER_TENANT,
            slot_ttl,
        )
    }

    pub fn with_fairness_limits(
        max_slots: usize,
        max_slots_per_route: usize,
        max_slots_per_tenant: usize,
        slot_ttl: Duration,
    ) -> Self {
        Self {
            slots: DashMap::new(),
            max_slots: max_slots.max(1),
            max_slots_per_route: max_slots_per_route.max(1),
            max_slots_per_tenant: max_slots_per_tenant.max(1),
            slot_ttl,
            active_relays: AtomicUsize::new(0),
            mux_relays_total: AtomicU64::new(0),
            legacy_relays_total: AtomicU64::new(0),
        }
    }

    /// Snapshot active and cumulative relay metrics.
    pub fn stats(&self) -> PublicIngressBridgeStats {
        PublicIngressBridgeStats {
            pending_slots: self.slots.len(),
            active_relays: self.active_relays.load(Ordering::Relaxed),
            mux_relays_total: self.mux_relays_total.load(Ordering::Relaxed),
            legacy_relays_total: self.legacy_relays_total.load(Ordering::Relaxed),
        }
    }

    fn begin_relay(&self, is_mux: bool) -> ActiveRelayGuard<'_> {
        self.active_relays.fetch_add(1, Ordering::Relaxed);
        if is_mux {
            self.mux_relays_total.fetch_add(1, Ordering::Relaxed);
        } else {
            self.legacy_relays_total.fetch_add(1, Ordering::Relaxed);
        }
        ActiveRelayGuard { hub: self }
    }

    /// Remove expired pending slots.
    pub fn prune_expired(&self, now: Instant) {
        self.slots.retain(|_, slot| slot.expires_at > now);
    }

    /// Number of currently tracked pending relay slots.
    pub fn pending_count(&self) -> usize {
        self.slots.len()
    }

    /// Register a new pending relay slot for `stream_id`, enforcing global,
    /// per-route, and per-tenant pending slot caps before returning
    /// `(relay_target_token, relay_edge_token)`.
    pub fn register_slot(
        &self,
        stream_id: &str,
        route_id: ObjectId,
        tenant_id: ObjectId,
        edge_agent_id: ObjectId,
        target_agent_id: ObjectId,
    ) -> Result<(String, String), BridgeRegisterError> {
        let now = Instant::now();
        self.prune_expired(now);

        if self.slots.contains_key(stream_id) {
            return Err(BridgeRegisterError::DuplicateStreamId);
        }

        let mut total = 0usize;
        let mut route_count = 0usize;
        let mut tenant_count = 0usize;
        for entry in self.slots.iter() {
            let slot = entry.value();
            if slot.expires_at > now {
                total += 1;
                if slot.route_id == route_id {
                    route_count += 1;
                }
                if slot.tenant_id == tenant_id {
                    tenant_count += 1;
                }
            }
        }
        if total >= self.max_slots
            || route_count >= self.max_slots_per_route
            || tenant_count >= self.max_slots_per_tenant
        {
            return Err(BridgeRegisterError::CapacityExceeded);
        }

        let relay_target_token = generate_random_token().ok_or(BridgeRegisterError::RngFailure)?;
        let relay_edge_token = generate_random_token().ok_or(BridgeRegisterError::RngFailure)?;

        use dashmap::mapref::entry::Entry;
        match self.slots.entry(stream_id.to_string()) {
            Entry::Occupied(_) => Err(BridgeRegisterError::DuplicateStreamId),
            Entry::Vacant(v) => {
                v.insert(PendingRelaySlot {
                    route_id,
                    tenant_id,
                    edge_agent_id,
                    target_agent_id,
                    relay_target_token: relay_target_token.clone(),
                    relay_edge_token: relay_edge_token.clone(),
                    expires_at: now + self.slot_ttl,
                    target_claimed: false,
                    edge_claimed: false,
                    edge_handoff_tx: None,
                });
                Ok((relay_target_token, relay_edge_token))
            }
        }
    }

    /// Atomically validate and consume the single-use target relay token.
    pub fn claim_target(
        &self,
        stream_id: &str,
        caller_agent_id: ObjectId,
        presented_token: &str,
    ) -> Result<ClaimedTargetSlot, BridgeClaimError> {
        let now = Instant::now();
        let mut expired = false;
        let res = {
            let Some(mut entry) = self.slots.get_mut(stream_id) else {
                return Err(BridgeClaimError::NotFoundOrExpired);
            };
            let slot = entry.value_mut();
            if slot.expires_at <= now {
                expired = true;
                Err(BridgeClaimError::NotFoundOrExpired)
            } else if slot.target_agent_id != caller_agent_id {
                Err(BridgeClaimError::WrongAgent)
            } else if slot.target_claimed {
                Err(BridgeClaimError::AlreadyUsed)
            } else if !constant_time_eq(
                presented_token.as_bytes(),
                slot.relay_target_token.as_bytes(),
            ) {
                Err(BridgeClaimError::InvalidToken)
            } else {
                let (edge_tx, edge_rx) = oneshot::channel::<WebSocket>();
                slot.target_claimed = true;
                slot.edge_handoff_tx = Some(edge_tx);
                slot.expires_at = now + EDGE_CLAIM_SLOT_TTL;
                Ok(ClaimedTargetSlot {
                    edge_agent_id: slot.edge_agent_id,
                    relay_edge_token: slot.relay_edge_token.clone(),
                    edge_ws_rx: edge_rx,
                })
            }
        };
        if expired {
            self.slots.remove(stream_id);
        }
        res
    }

    /// Atomically validate and consume the single-use edge relay token,
    /// returning the waiting target's handoff channel and removing the slot.
    pub fn claim_edge(
        &self,
        stream_id: &str,
        caller_agent_id: ObjectId,
        presented_token: &str,
    ) -> Result<oneshot::Sender<WebSocket>, BridgeClaimError> {
        let now = Instant::now();
        let mut remove_after = false;
        let res = {
            let Some(mut entry) = self.slots.get_mut(stream_id) else {
                return Err(BridgeClaimError::NotFoundOrExpired);
            };
            let slot = entry.value_mut();
            if slot.expires_at <= now {
                remove_after = true;
                Err(BridgeClaimError::NotFoundOrExpired)
            } else if slot.edge_agent_id != caller_agent_id {
                Err(BridgeClaimError::WrongAgent)
            } else if !slot.target_claimed {
                Err(BridgeClaimError::TargetNotReady)
            } else if slot.edge_claimed {
                Err(BridgeClaimError::AlreadyUsed)
            } else if !constant_time_eq(
                presented_token.as_bytes(),
                slot.relay_edge_token.as_bytes(),
            ) {
                Err(BridgeClaimError::InvalidToken)
            } else {
                slot.edge_claimed = true;
                remove_after = true;
                slot.edge_handoff_tx
                    .take()
                    .ok_or(BridgeClaimError::AlreadyUsed)
            }
        };
        if remove_after {
            self.slots.remove(stream_id);
        }
        res
    }

    pub fn remove_slot(&self, stream_id: &str) {
        self.slots.remove(stream_id);
    }
}

struct ActiveRelayGuard<'a> {
    hub: &'a PublicIngressBridgeHub,
}

impl Drop for ActiveRelayGuard<'_> {
    fn drop(&mut self) {
        self.hub.active_relays.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Validate a reverse-tunnel `stream_id`: length `8..=64`, ASCII `[A-Za-z0-9_-]`.
pub fn is_valid_stream_id(stream_id: &str) -> bool {
    (8..=64).contains(&stream_id.len())
        && stream_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Constant-time byte slice equality.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn generate_random_token() -> Option<String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf).ok()?;
    Some(URL_SAFE_NO_PAD.encode(buf))
}

/// Sanitize an edge device name into a valid lowercase DNS label
/// (`lowercase`, non-ASCII-alnum -> `'-'`, trimmed `'-'`, max 63 chars).
pub fn sanitize_edge_dns_label(name: &str) -> Option<String> {
    let mut label: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = label.trim_matches('-').to_string();
    label = if trimmed.len() > 63 {
        trimmed[..63].trim_end_matches('-').to_string()
    } else {
        trimmed
    };
    (!label.is_empty()).then_some(label)
}

/// Compute the direct TLS host/port target for a reverse-tunnel edge node.
/// Only platform forwarding edges with a configured `base_domain` advertise a
/// direct `<label>.edge.<base_domain>:<public_port>` endpoint.
pub fn compute_edge_tls_target(
    settings: &PublicIngressSettings,
    edge_name: &str,
    caller_is_platform_edge: bool,
) -> (Option<String>, u16) {
    if !caller_is_platform_edge {
        return (None, 0);
    }
    let Some(base_domain) = settings.normalized_base_domain() else {
        return (None, 0);
    };
    let Some(label) = sanitize_edge_dns_label(edge_name) else {
        return (None, 0);
    };
    (
        Some(format!("{label}.edge.{base_domain}")),
        settings.public_port,
    )
}

fn stream_token_mac_input(stream_id: &str, route_id: ObjectId, exp_ms: i64) -> String {
    format!(
        "mh-ingress-tunnel-v1:{stream_id}:{}:{exp_ms}",
        route_id.to_hex()
    )
}

/// Sign a short-lived single-use reverse-tunnel `stream_token`:
/// `<exp_ms>.<base64url_nopad(HMAC_SHA256(key, "mh-ingress-tunnel-v1:{stream_id}:{route_id_hex}:{exp_ms}"))>`.
pub fn sign_stream_token(
    key: &[u8; 32],
    stream_id: &str,
    route_id: ObjectId,
    exp_ms: i64,
) -> String {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let input = stream_token_mac_input(stream_id, route_id, exp_ms);
    let tag = hmac::sign(&signing_key, input.as_bytes());
    format!("{exp_ms}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
}

/// Constant-time verification of a reverse-tunnel `stream_token`.
pub fn verify_stream_token(
    key: &[u8; 32],
    token: &str,
    stream_id: &str,
    route_id: ObjectId,
    now_ms: i64,
) -> bool {
    let Some((exp_str, sig_b64)) = token.trim().split_once('.') else {
        return false;
    };
    if sig_b64.contains('.') {
        return false;
    }
    let Ok(exp_ms) = exp_str.parse::<i64>() else {
        return false;
    };
    if exp_ms < now_ms || exp_ms > now_ms.saturating_add(300_000) {
        return false;
    }
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let verify_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let input = stream_token_mac_input(stream_id, route_id, exp_ms);
    hmac::verify(&verify_key, input.as_bytes(), &sig_bytes).is_ok()
}

/// Convert `base_public_url` (`https://` -> `wss://`, `http://` -> `ws://`) and
/// append `path_and_query`.
pub fn build_ws_url(base_public_url: &str, path_and_query: &str) -> String {
    let trimmed = base_public_url.trim().trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    };
    if path_and_query.starts_with('/') {
        format!("{ws_base}{path_and_query}")
    } else {
        format!("{ws_base}/{path_and_query}")
    }
}

/// Authorize whether `caller_edge_agent_id` (in `caller_edge_tenant_id`) may
/// dial `route` (owned by `route_tenant_id`, bound to `route_edge_agent_id`).
/// Pool routes require a verified platform forwarding edge; non-pool BYO routes
/// strictly require BOTH `route_edge_agent_id == caller_edge_agent_id` AND
/// `route_tenant_id == caller_edge_tenant_id`.
pub fn authorize_dial_edge_pure(
    is_pool_route: bool,
    caller_is_platform_edge: bool,
    route_edge_agent_id: ObjectId,
    route_tenant_id: ObjectId,
    caller_edge_agent_id: ObjectId,
    caller_edge_tenant_id: ObjectId,
) -> bool {
    if is_pool_route {
        caller_is_platform_edge
    } else {
        route_edge_agent_id == caller_edge_agent_id && route_tenant_id == caller_edge_tenant_id
    }
}

fn send_dial_error(
    edge_tx: &mpsc::Sender<ServerMsg>,
    stream_id: String,
    code: &str,
    reason: impl Into<String>,
) {
    let _ = edge_tx.try_send(ServerMsg::PublicIngressDialError {
        stream_id,
        code: code.to_string(),
        reason: reason.into(),
    });
}

/// Handle `ClientMsg::PublicIngressDial { stream_id, route_id }` arriving on an
/// authenticated forwarding edge's control WebSocket.
pub async fn handle_public_ingress_dial(
    state: &NetworkState,
    edge_agent_id: ObjectId,
    edge_tx: &mpsc::Sender<ServerMsg>,
    stream_id: String,
    route_id: ObjectId,
) {
    // 1. Validate stream_id strictly.
    if !is_valid_stream_id(&stream_id) {
        send_dial_error(
            edge_tx,
            stream_id,
            "invalid_stream_id",
            "stream_id must be 8..=64 ASCII [A-Za-z0-9_-] characters",
        );
        return;
    }

    let now = now_ms_truncated();

    // 2. Verify requesting edge is live, permanent, non-guest, non-retired, and uncontained.
    let edge_agent = match state.fleet.agents.find_by_id(edge_agent_id).await {
        Ok(a) => a,
        Err(_) => {
            send_dial_error(
                edge_tx,
                stream_id,
                "unauthorized_edge",
                "requesting edge device was not found",
            );
            return;
        }
    };
    if !is_permanent_trusted_agent(&edge_agent)
        || !matches!(
            meshharbor_core::containment::is_agent_contained(&state.core, edge_agent_id, now).await,
            Ok(false)
        )
        || !matches!(
            meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, edge_agent_id).await,
            Ok(None)
        )
    {
        send_dial_error(
            edge_tx,
            stream_id,
            "unauthorized_edge",
            "requesting edge is not an eligible permanent uncontained device",
        );
        return;
    }

    // 3. Load and verify the route (exists, enabled, unexpired, caller authorized).
    let route = match state.public_ingress.find_by_id(route_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            send_dial_error(
                edge_tx,
                stream_id,
                "route_not_found",
                "public ingress route does not exist",
            );
            return;
        }
        Err(e) => {
            warn!(%route_id, %e, "public ingress dial: route lookup failed");
            send_dial_error(
                edge_tx,
                stream_id,
                "route_lookup_failed",
                "temporary database error loading route",
            );
            return;
        }
    };
    if !route.enabled {
        send_dial_error(
            edge_tx,
            stream_id,
            "route_disabled",
            "public ingress route is disabled",
        );
        return;
    }
    if route.is_expired_at(now) {
        send_dial_error(
            edge_tx,
            stream_id,
            "route_expired",
            "public ingress route has expired",
        );
        return;
    }

    let default_edge = match resolve_default_edge_agent(state).await {
        Ok(d) => d,
        Err(e) => {
            warn!(%e, "public ingress dial: failed to resolve default edge");
            send_dial_error(
                edge_tx,
                stream_id,
                "edge_lookup_failed",
                "temporary error resolving platform forwarding pool",
            );
            return;
        }
    };
    let default_edge_id = default_edge.as_ref().and_then(|a| a.id);
    let caller_is_platform_edge = default_edge.as_ref().is_some_and(|def| {
        is_platform_forwarding_edge_pure(
            &edge_agent,
            def.tenant_id,
            &state.settings.public_ingress.default_edge_name,
            &state.core.platform_admins,
        )
    });
    let is_pool_route = default_edge_id.is_some_and(|def_id| route.edge_agent_id == def_id);

    let authorized_edge = authorize_dial_edge_pure(
        is_pool_route,
        caller_is_platform_edge,
        route.edge_agent_id,
        route.tenant_id,
        edge_agent_id,
        edge_agent.tenant_id,
    );
    if !authorized_edge {
        warn!(
            edge = %edge_agent_id,
            route_id = %route_id,
            route_edge = %route.edge_agent_id,
            "public ingress dial rejected: unauthorized edge"
        );
        send_dial_error(
            edge_tx,
            stream_id,
            "unauthorized_edge",
            "this edge is not authorized to dial the requested route",
        );
        return;
    }

    // Verify owning tenant is still active (not deleted or archived).
    match state.core.tenants.find_by_id(route.tenant_id).await {
        Ok(tenant) if tenant.deleted_at.is_none() && !tenant.is_archived => {}
        _ => {
            send_dial_error(
                edge_tx,
                stream_id,
                "tenant_unavailable",
                "route organization is inactive or unavailable",
            );
            return;
        }
    }

    // 4. Load backing OverlayService strictly from DB and select an online,
    //    permanent, non-guest, uncontained gateway backend.
    let service = match state
        .overlay_services
        .find_by_id(route.tenant_id, route.service_id)
        .await
    {
        Ok(Some(svc)) if svc.tenant_id == route.tenant_id => svc,
        Ok(_) => {
            send_dial_error(
                edge_tx,
                stream_id,
                "service_not_found",
                "backing overlay service does not exist",
            );
            return;
        }
        Err(e) => {
            warn!(service_id = %route.service_id, %e, "public ingress dial: service lookup failed");
            send_dial_error(
                edge_tx,
                stream_id,
                "service_lookup_failed",
                "temporary database error loading backing service",
            );
            return;
        }
    };

    let mut enabled_backends: Vec<_> = service.backends.iter().filter(|b| b.enabled).collect();
    if enabled_backends.is_empty() {
        send_dial_error(
            edge_tx,
            stream_id,
            "target_unavailable",
            "backing service has no enabled gateway endpoints",
        );
        return;
    }
    // Prefer endpoints currently connected to this pod's Hub.
    enabled_backends.sort_by_key(|b| !state.fleet.rc_hub.is_agent_online(b.gateway_agent_id));

    let mut chosen: Option<(ObjectId, ServiceTargetModel)> = None;
    let mut last_failure: (&str, String) = (
        "target_offline",
        "no online eligible target gateway device is available".to_string(),
    );

    for backend in enabled_backends {
        let target_agent_id = backend.gateway_agent_id;
        if !state.fleet.rc_hub.is_agent_online(target_agent_id) {
            last_failure = ("target_offline", "target gateway device is offline".to_string());
            continue;
        }
        let Ok(target_agent) = state.fleet.agents.find_by_id(target_agent_id).await else {
            last_failure = (
                "target_unavailable",
                "target gateway device record not found".to_string(),
            );
            continue;
        };
        if target_agent.tenant_id != route.tenant_id || !is_permanent_trusted_agent(&target_agent) {
            last_failure = (
                "target_untrusted",
                "target gateway device is contained, guest, ephemeral, or retired".to_string(),
            );
            continue;
        }
        if !matches!(
            meshharbor_core::containment::is_agent_contained(&state.core, target_agent_id, now)
                .await,
            Ok(false)
        ) || !matches!(
            meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, target_agent_id)
                .await,
            Ok(None)
        ) {
            last_failure = (
                "target_untrusted",
                "target gateway device is contained or temporary".to_string(),
            );
            continue;
        }
        let node_ok = match state
            .overlay_nodes
            .find_live_by_agent(route.tenant_id, target_agent_id)
            .await
        {
            Ok(Some(node)) => node.deleted_at.is_none() && node.temporary.is_none(),
            _ => false,
        };
        if !node_ok {
            last_failure = (
                "target_untrusted",
                "target gateway device has no permanent overlay node".to_string(),
            );
            continue;
        }

        // 5. Enforce target safety strictly from DB before dispatching to target.
        let validated_target =
            match validate_service_target_for_proto(ServiceProto::Tcp, &backend.target) {
                Ok(t) => t,
                Err(reason) => {
                    last_failure = ("target_invalid", reason);
                    continue;
                }
            };
        if matches!(validated_target, ServiceTargetModel::Lan { .. }) {
            let lan_allowed =
                authorize_lan_target_for_route(state, route.tenant_id, route.created_by).await;
            if !lan_allowed {
                last_failure = (
                    "target_forbidden",
                    "LAN target exposure requires administrator authorization".to_string(),
                );
                continue;
            }
        }

        chosen = Some((target_agent_id, validated_target));
        break;
    }

    let Some((target_agent_id, target_model)) = chosen else {
        send_dial_error(edge_tx, stream_id, last_failure.0, last_failure.1);
        return;
    };

    // 6. Convert DB ServiceTargetModel -> ServiceTargetWire (never from edge!).
    let target_wire = db_target_to_wire(&target_model);

    // 7. Compute 30s single-use HMAC stream_token using the already-resolved
    //    default edge ID directly (avoiding a redundant DB lookup).
    let key_edge_id = effective_hmac_edge_id_pure(
        edge_agent_id,
        caller_is_platform_edge,
        default_edge_id,
    );
    let key = edge_hmac_key(&state.core, key_edge_id);
    let exp_ms = now.timestamp_millis().saturating_add(STREAM_TOKEN_TTL_MS);
    let stream_token = sign_stream_token(&key, &stream_id, route_id, exp_ms);

    // 8. Compute direct edge TLS host/port.
    let (edge_tls_host, edge_tls_port) = compute_edge_tls_target(
        &state.settings.public_ingress,
        &edge_agent.name,
        caller_is_platform_edge,
    );

    // 9. Register bounded pending relay slot (TTL 15s, max 4096 total, 32/route, 64/tenant).
    let (relay_target_token, _relay_edge_token) = match state.public_ingress_bridge.register_slot(
        &stream_id,
        route_id,
        route.tenant_id,
        edge_agent_id,
        target_agent_id,
    ) {
        Ok(tokens) => tokens,
        Err(BridgeRegisterError::CapacityExceeded) => {
            send_dial_error(
                edge_tx,
                stream_id,
                "bridge_capacity_exceeded",
                "too many pending public ingress reverse-tunnel handshakes",
            );
            return;
        }
        Err(BridgeRegisterError::DuplicateStreamId) => {
            send_dial_error(
                edge_tx,
                stream_id,
                "duplicate_stream_id",
                "stream_id is already active",
            );
            return;
        }
        Err(BridgeRegisterError::RngFailure) => {
            send_dial_error(
                edge_tx,
                stream_id,
                "internal_error",
                "failed to mint relay tokens",
            );
            return;
        }
    };

    // 10. Build fallback WebSocket URL for the target device.
    let fallback_ws_url = build_ws_url(
        &state.settings.public_ingress.base_public_url,
        &format!("/api/agent/self/public-ingress/relay/{stream_id}?token={relay_target_token}"),
    );

    // 11. Dispatch ServerMsg::PublicIngressAccept to the target device.
    let accept_msg = ServerMsg::PublicIngressAccept {
        stream_id: stream_id.clone(),
        route_id,
        target: target_wire,
        edge_tls_host,
        edge_tls_port,
        stream_token,
        fallback_ws_url,
    };
    if let Err(e) = state.fleet.rc_hub.send_to_agent(target_agent_id, accept_msg) {
        state.public_ingress_bridge.remove_slot(&stream_id);
        debug!(
            target = %target_agent_id,
            %stream_id,
            %e,
            "public ingress dial: target send failed"
        );
        send_dial_error(
            edge_tx,
            stream_id,
            "target_offline",
            "target gateway device disconnected before accepting tunnel",
        );
    }
}

async fn authorize_lan_target_for_route(
    state: &NetworkState,
    tenant_id: ObjectId,
    created_by: ObjectId,
) -> bool {
    if guards::is_platform_admin(&state.core, created_by)
        || state.core.platform_admins.contains(&created_by)
    {
        return true;
    }
    match state
        .core
        .tenants
        .get_member_permissions(tenant_id, created_by)
        .await
    {
        Ok(perms) => permissions::has(perms, permissions::MANAGE_AGENTS),
        Err(_) => false,
    }
}

#[derive(Debug, Deserialize)]
pub struct RelayQuery {
    pub token: String,
}

fn map_claim_error(err: BridgeClaimError) -> ApiError {
    match err {
        BridgeClaimError::NotFoundOrExpired => {
            ApiError::NotFound("public ingress relay slot not found or expired".to_string())
        }
        BridgeClaimError::AlreadyUsed => {
            ApiError::Unauthorized("public ingress relay token has already been used".to_string())
        }
        BridgeClaimError::WrongAgent => {
            ApiError::Forbidden("authenticated agent does not match relay slot".to_string())
        }
        BridgeClaimError::InvalidToken => {
            ApiError::Unauthorized("invalid public ingress relay token".to_string())
        }
        BridgeClaimError::TargetNotReady => {
            ApiError::Conflict("target device has not attached to relay slot yet".to_string())
        }
    }
}

/// `GET /api/agent/self/public-ingress/relay/{stream_id}`
/// Target device fallback WebSocket endpoint.
pub async fn target_relay_ws(
    State(state): State<NetworkState>,
    Path(stream_id): Path<String>,
    Query(query): Query<RelayQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if !is_valid_stream_id(&stream_id) {
        return Err(ApiError::BadRequest("invalid stream_id".to_string()));
    }
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    let claimed = state
        .public_ingress_bridge
        .claim_target(&stream_id, auth_agent.agent_id, &query.token)
        .map_err(map_claim_error)?;

    let bridge = state.public_ingress_bridge.clone();
    let hub = state.fleet.rc_hub.clone();
    let base_public_url = state.settings.public_ingress.base_public_url.clone();
    let stream_id_owned = stream_id.clone();

    Ok(ws
        .max_message_size(MAX_RELAY_WS_MESSAGE_BYTES)
        .on_upgrade(move |mut target_ws| async move {
            let relay_ws_url = build_ws_url(
                &base_public_url,
                &format!(
                    "/api/internal/public-ingress/relay/{stream_id_owned}?token={}",
                    claimed.relay_edge_token
                ),
            );
            let use_relay = ServerMsg::PublicIngressUseRelay {
                stream_id: stream_id_owned.clone(),
                relay_ws_url,
                relay_token: claimed.relay_edge_token,
            };
            if let Err(e) = hub.send_to_agent(claimed.edge_agent_id, use_relay) {
                debug!(
                    edge = %claimed.edge_agent_id,
                    stream_id = %stream_id_owned,
                    %e,
                    "public ingress relay: failed to notify edge to use relay"
                );
                bridge.remove_slot(&stream_id_owned);
                let _ = target_ws.close().await;
                return;
            }

            match tokio::time::timeout(EDGE_ATTACH_TIMEOUT, claimed.edge_ws_rx).await {
                Ok(Ok(edge_ws)) => {
                    let is_mux = is_mux_stream_id(&stream_id_owned);
                    let _relay_guard = bridge.begin_relay(is_mux);
                    splice_binary_websockets(target_ws, edge_ws).await;
                }
                Ok(Err(_)) | Err(_) => {
                    debug!(
                        stream_id = %stream_id_owned,
                        "public ingress relay: edge did not attach within timeout"
                    );
                    bridge.remove_slot(&stream_id_owned);
                    let _ = target_ws.close().await;
                }
            }
            bridge.remove_slot(&stream_id_owned);
        }))
}

/// `GET /api/internal/public-ingress/relay/{stream_id}`
/// Forwarding edge fallback WebSocket endpoint.
pub async fn edge_relay_ws(
    State(state): State<NetworkState>,
    Path(stream_id): Path<String>,
    Query(query): Query<RelayQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    if !is_valid_stream_id(&stream_id) {
        return Err(ApiError::BadRequest("invalid stream_id".to_string()));
    }
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    let edge_handoff_tx = state
        .public_ingress_bridge
        .claim_edge(&stream_id, auth_agent.agent_id, &query.token)
        .map_err(map_claim_error)?;

    Ok(ws
        .max_message_size(MAX_RELAY_WS_MESSAGE_BYTES)
        .on_upgrade(move |edge_ws| async move {
            if let Err(mut ws_returned) = edge_handoff_tx.send(edge_ws) {
                let _ = ws_returned.close().await;
            }
        }))
}

/// Bidirectionally splice `Message::Binary` frames between `target_ws` and
/// `edge_ws` with periodic 20 s WebSocket Ping keepalives and a 60 s RX
/// liveness deadline on each leg so persistent multiplexed reverse tunnels
/// survive NAT/proxy idle timeouts and detect half-open peers promptly.
async fn splice_binary_websockets(target_ws: WebSocket, edge_ws: WebSocket) {
    splice_binary_websockets_with_timers(
        target_ws,
        edge_ws,
        RELAY_WS_PING_INTERVAL,
        RELAY_WS_RX_DEADLINE,
    )
    .await;
}

async fn splice_binary_websockets_with_timers(
    target_ws: WebSocket,
    edge_ws: WebSocket,
    ping_interval: Duration,
    rx_deadline: Duration,
) {
    let (mut target_tx, mut target_rx) = target_ws.split();
    let (mut edge_tx, mut edge_rx) = edge_ws.split();

    let (t_out_tx, mut t_out_rx) = mpsc::channel::<Message>(64);
    let (e_out_tx, mut e_out_rx) = mpsc::channel::<Message>(64);

    let target_writer = async move {
        let mut ping_tick = tokio::time::interval(ping_interval);
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_tick.tick().await;
        loop {
            tokio::select! {
                maybe = t_out_rx.recv() => match maybe {
                    Some(msg) => {
                        if target_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = target_tx.send(Message::Close(None)).await;
                        break;
                    }
                },
                _ = ping_tick.tick() => {
                    if target_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let edge_writer = async move {
        let mut ping_tick = tokio::time::interval(ping_interval);
        ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_tick.tick().await;
        loop {
            tokio::select! {
                maybe = e_out_rx.recv() => match maybe {
                    Some(msg) => {
                        if edge_tx.send(msg).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = edge_tx.send(Message::Close(None)).await;
                        break;
                    }
                },
                _ = ping_tick.tick() => {
                    if edge_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let t_out_for_t = t_out_tx.clone();
    let e_out_for_t = e_out_tx.clone();
    let t_to_e = async move {
        loop {
            match tokio::time::timeout(rx_deadline, target_rx.next()).await {
                Ok(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        if e_out_for_t.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = t_out_for_t.try_send(Message::Pong(payload));
                    }
                    Message::Pong(_) | Message::Text(_) => {}
                    Message::Close(_) => break,
                },
                Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
            }
        }
    };

    let t_out_for_e = t_out_tx.clone();
    let e_out_for_e = e_out_tx.clone();
    let e_to_t = async move {
        loop {
            match tokio::time::timeout(rx_deadline, edge_rx.next()).await {
                Ok(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        if t_out_for_e.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = e_out_for_e.try_send(Message::Pong(payload));
                    }
                    Message::Pong(_) | Message::Text(_) => {}
                    Message::Close(_) => break,
                },
                Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
            }
        }
    };

    tokio::select! {
        _ = t_to_e => {}
        _ = e_to_t => {}
        _ = target_writer => {}
        _ = edge_writer => {}
    }
    drop(t_out_tx);
    drop(e_out_tx);
}

#[cfg(test)]
mod public_ingress_bridge_tests {
    use super::*;
    use crate::public_ingress::derive_edge_hmac_key;

    #[test]
    fn stream_id_validation_enforces_length_and_charset() {
        assert!(is_valid_stream_id("abcd1234"));
        assert!(is_valid_stream_id("Stream_ID-0123456789abcdef"));
        assert!(is_valid_stream_id(&"a".repeat(64)));

        for bad in [
            "",
            "short7",
            &"a".repeat(65),
            "bad/streamid",
            "bad.streamid",
            "bad streamid",
            "bad?streamid",
            "bad#streamid",
            "bad:streamid",
        ] {
            assert!(!is_valid_stream_id(bad), "expected reject for {bad:?}");
        }
    }

    #[test]
    fn stream_token_hmac_format_and_verification() {
        let edge_id = ObjectId::new();
        let route_id = ObjectId::new();
        let other_route = ObjectId::new();
        let key = derive_edge_hmac_key("bridge-test-secret", edge_id);
        let other_key = derive_edge_hmac_key("bridge-test-secret", ObjectId::new());
        let now_ms = 1_760_000_000_000_i64;
        let exp_ms = now_ms + STREAM_TOKEN_TTL_MS;

        let token = sign_stream_token(&key, "stream_01234567", route_id, exp_ms);
        // Exact wire format: "<exp_ms>.<base64url_nopad(32-byte HMAC)>"
        let (exp_part, sig_part) = token.split_once('.').expect("dot separator");
        assert_eq!(exp_part, exp_ms.to_string());
        assert_eq!(sig_part.len(), 43, "32 bytes base64url no-pad = 43 chars");
        assert!(!sig_part.contains('='));

        assert!(verify_stream_token(
            &key,
            &token,
            "stream_01234567",
            route_id,
            now_ms,
        ));
        // Wrong stream_id
        assert!(!verify_stream_token(
            &key,
            &token,
            "stream_99999999",
            route_id,
            now_ms,
        ));
        // Wrong route_id
        assert!(!verify_stream_token(
            &key,
            &token,
            "stream_01234567",
            other_route,
            now_ms,
        ));
        // Wrong key
        assert!(!verify_stream_token(
            &other_key,
            &token,
            "stream_01234567",
            route_id,
            now_ms,
        ));
        // Expired
        assert!(!verify_stream_token(
            &key,
            &token,
            "stream_01234567",
            route_id,
            exp_ms + 1,
        ));
        // Tampered
        let tampered = format!("{exp_part}.{}", "A".repeat(43));
        assert!(!verify_stream_token(
            &key,
            &tampered,
            "stream_01234567",
            route_id,
            now_ms,
        ));
    }

    #[test]
    fn edge_tls_host_and_ws_url_helpers() {
        let mut settings = PublicIngressSettings::default();
        assert_eq!(compute_edge_tls_target(&settings, "isvoro-hk", true), (None, 0));

        settings.base_domain = Some("s.itachi.fans".to_string());
        settings.public_port = 2083;
        assert_eq!(
            compute_edge_tls_target(&settings, "Isvoro_HK 01", true),
            (Some("isvoro-hk-01.edge.s.itachi.fans".to_string()), 2083)
        );
        // Non-platform BYO edge never emits platform edge TLS host.
        assert_eq!(
            compute_edge_tls_target(&settings, "byo-vps", false),
            (None, 0)
        );

        assert_eq!(
            build_ws_url(
                "https://www.itachi.fans/meshharbor/",
                "/api/agent/self/public-ingress/relay/stream123?token=abc"
            ),
            "wss://www.itachi.fans/meshharbor/api/agent/self/public-ingress/relay/stream123?token=abc"
        );
        assert_eq!(
            build_ws_url(
                "http://127.0.0.1:8080",
                "/api/internal/public-ingress/relay/stream123?token=def"
            ),
            "ws://127.0.0.1:8080/api/internal/public-ingress/relay/stream123?token=def"
        );
    }

    #[test]
    fn bridge_hub_enforces_single_use_tokens_agent_binding_and_capacity() {
        assert_eq!(RELAY_SLOT_TTL, Duration::from_secs(15));
        assert_eq!(MAX_PENDING_RELAY_SLOTS, 4096);
        assert_eq!(MAX_PENDING_SLOTS_PER_ROUTE, 32);
        assert_eq!(MAX_PENDING_SLOTS_PER_TENANT, 64);

        let hub = PublicIngressBridgeHub::with_limits(2, Duration::from_secs(15));
        let route_id = ObjectId::new();
        let tenant_id = ObjectId::new();
        let edge_id = ObjectId::new();
        let target_id = ObjectId::new();
        let intruder_id = ObjectId::new();

        let (target_tok, edge_tok) = hub
            .register_slot("stream_aaaaaaaa", route_id, tenant_id, edge_id, target_id)
            .expect("register 1");
        assert_ne!(target_tok, edge_tok);

        // Duplicate stream_id rejected.
        assert_eq!(
            hub.register_slot("stream_aaaaaaaa", route_id, tenant_id, edge_id, target_id),
            Err(BridgeRegisterError::DuplicateStreamId)
        );

        // Edge cannot claim before target claims.
        assert!(matches!(
            hub.claim_edge("stream_aaaaaaaa", edge_id, &edge_tok),
            Err(BridgeClaimError::TargetNotReady)
        ));

        // Wrong agent or wrong token rejected without consuming slot.
        assert!(matches!(
            hub.claim_target("stream_aaaaaaaa", intruder_id, &target_tok),
            Err(BridgeClaimError::WrongAgent)
        ));
        assert!(matches!(
            hub.claim_target("stream_aaaaaaaa", target_id, "wrong-token"),
            Err(BridgeClaimError::InvalidToken)
        ));
        assert!(matches!(
            hub.claim_target("stream_aaaaaaaa", target_id, &edge_tok),
            Err(BridgeClaimError::InvalidToken)
        ));

        // Valid target claim succeeds once; replay immediately fails.
        let claimed = hub
            .claim_target("stream_aaaaaaaa", target_id, &target_tok)
            .expect("target claim");
        assert_eq!(claimed.edge_agent_id, edge_id);
        assert_eq!(claimed.relay_edge_token, edge_tok);
        assert!(matches!(
            hub.claim_target("stream_aaaaaaaa", target_id, &target_tok),
            Err(BridgeClaimError::AlreadyUsed)
        ));

        // Wrong edge agent or wrong token rejected.
        assert!(matches!(
            hub.claim_edge("stream_aaaaaaaa", intruder_id, &edge_tok),
            Err(BridgeClaimError::WrongAgent)
        ));
        assert!(matches!(
            hub.claim_edge("stream_aaaaaaaa", edge_id, &target_tok),
            Err(BridgeClaimError::InvalidToken)
        ));

        // Valid edge claim succeeds once and removes the slot.
        let _tx = hub
            .claim_edge("stream_aaaaaaaa", edge_id, &edge_tok)
            .expect("edge claim");
        assert_eq!(hub.pending_count(), 0);
        assert!(matches!(
            hub.claim_edge("stream_aaaaaaaa", edge_id, &edge_tok),
            Err(BridgeClaimError::NotFoundOrExpired)
        ));

        // Capacity bound prevents unbounded growth.
        hub.register_slot("stream_11111111", route_id, tenant_id, edge_id, target_id)
            .expect("slot 1");
        hub.register_slot("stream_22222222", route_id, tenant_id, edge_id, target_id)
            .expect("slot 2");
        assert_eq!(
            hub.register_slot("stream_33333333", route_id, tenant_id, edge_id, target_id),
            Err(BridgeRegisterError::CapacityExceeded)
        );
    }

    #[test]
    fn bridge_hub_enforces_per_route_and_per_tenant_fairness_caps() {
        let hub = PublicIngressBridgeHub::with_fairness_limits(10, 2, 3, Duration::from_secs(15));
        let tenant_a = ObjectId::new();
        let tenant_b = ObjectId::new();
        let route_a1 = ObjectId::new();
        let route_a2 = ObjectId::new();
        let route_b1 = ObjectId::new();
        let edge_id = ObjectId::new();
        let target_id = ObjectId::new();

        // Fill route_a1 to its per-route cap (2).
        hub.register_slot("stream_a1_0001", route_a1, tenant_a, edge_id, target_id)
            .expect("a1 slot 1");
        hub.register_slot("stream_a1_0002", route_a1, tenant_a, edge_id, target_id)
            .expect("a1 slot 2");
        assert_eq!(
            hub.register_slot("stream_a1_0003", route_a1, tenant_a, edge_id, target_id),
            Err(BridgeRegisterError::CapacityExceeded)
        );

        // Another route in tenant_a still gets 1 slot up to tenant cap (3).
        hub.register_slot("stream_a2_0001", route_a2, tenant_a, edge_id, target_id)
            .expect("a2 slot 1");
        assert_eq!(
            hub.register_slot("stream_a2_0002", route_a2, tenant_a, edge_id, target_id),
            Err(BridgeRegisterError::CapacityExceeded)
        );

        // Tenant B is completely unaffected by noisy tenant A!
        hub.register_slot("stream_b1_0001", route_b1, tenant_b, edge_id, target_id)
            .expect("b1 slot 1");
        hub.register_slot("stream_b1_0002", route_b1, tenant_b, edge_id, target_id)
            .expect("b1 slot 2");
    }

    #[test]
    fn byo_edge_dial_requires_both_edge_and_tenant_match() {
        let edge_a = ObjectId::new();
        let edge_b = ObjectId::new();
        let tenant_a = ObjectId::new();
        let tenant_b = ObjectId::new();

        // Pool route: any verified platform forwarding edge allowed across tenants.
        assert!(authorize_dial_edge_pure(
            true, true, edge_a, tenant_b, edge_b, tenant_a
        ));
        assert!(!authorize_dial_edge_pure(
            true, false, edge_a, tenant_b, edge_a, tenant_b
        ));

        // Non-pool BYO route: MUST match BOTH edge_agent_id AND tenant_id!
        assert!(authorize_dial_edge_pure(
            false, false, edge_a, tenant_a, edge_a, tenant_a
        ));
        assert!(!authorize_dial_edge_pure(
            false, false, edge_a, tenant_a, edge_b, tenant_a
        ));
        assert!(!authorize_dial_edge_pure(
            false, false, edge_a, tenant_a, edge_a, tenant_b
        ));
    }

    #[tokio::test]
    async fn bridge_hub_expires_stale_slots() {
        let hub = PublicIngressBridgeHub::with_limits(4, Duration::from_millis(15));
        let route_id = ObjectId::new();
        let tenant_id = ObjectId::new();
        let edge_id = ObjectId::new();
        let target_id = ObjectId::new();
        let (target_tok, _) = hub
            .register_slot("stream_expiring1", route_id, tenant_id, edge_id, target_id)
            .expect("register");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(matches!(
            hub.claim_target("stream_expiring1", target_id, &target_tok),
            Err(BridgeClaimError::NotFoundOrExpired)
        ));
        assert_eq!(hub.pending_count(), 0);
    }

    #[test]
    fn mux_stream_id_prefix_validates_and_tracks_bridge_stats() {
        assert_eq!(RELAY_WS_PING_INTERVAL, Duration::from_secs(20));
        assert_eq!(RELAY_WS_RX_DEADLINE, Duration::from_secs(60));
        assert!(is_mux_stream_id("mux_0123456789abcdef0123456789ab"));
        assert!(!is_mux_stream_id("0123456789abcdef0123456789abcdef"));
        assert!(!is_mux_stream_id("mux_1")); // too short (< 8)

        let hub = PublicIngressBridgeHub::new();
        {
            let _g1 = hub.begin_relay(true);
            let _g2 = hub.begin_relay(false);
            let s = hub.stats();
            assert_eq!(s.active_relays, 2);
            assert_eq!(s.mux_relays_total, 1);
            assert_eq!(s.legacy_relays_total, 1);
        }
        let after = hub.stats();
        assert_eq!(after.active_relays, 0);
        assert_eq!(after.mux_relays_total, 1);
        assert_eq!(after.legacy_relays_total, 1);
    }
}
