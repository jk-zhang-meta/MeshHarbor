// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Public Ingress control-plane logic: PBKDF2 password hashing, per-edge HKDF
//! HMAC keys, `X-MeshHarbor-Edge-Auth` signing/verification, `PublicIngressMap`
//! compilation/broadcast, and edge telemetry ingestion.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use meshharbor_core::Core;
use meshharbor_db::models::overlay_service::OverlayService;
use meshharbor_db::models::public_ingress::{
    IngressAccessMode, PublicIngressRoute, UpstreamScheme,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{Agent, OsKind};
use meshharbor_remote_control::signaling::{
    IngressAccessModeWire, PublicIngressRouteWire, PublicIngressTelemetryDelta, ServerMsg,
    UpstreamSchemeWire,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hkdf, hmac, pbkdf2};
use tracing::{debug, warn};

use crate::NetworkState;

/// PBKDF2-HMAC-SHA256 iteration count required by the frozen Public Ingress contract.
pub const INGRESS_PBKDF2_ITERATIONS: u32 = 100_000;
const INGRESS_PBKDF2_MIN_ITERATIONS: u32 = 10_000;
const INGRESS_PBKDF2_MAX_ITERATIONS: u32 = 1_000_000;
const INGRESS_PBKDF2_SALT_LEN: usize = 16;
const INGRESS_PBKDF2_DK_LEN: usize = 32;

/// Canonical header name carrying signed control-plane account authorization
/// from `meshharbor-api` to Edge `meshharbord`.
pub const EDGE_AUTH_HEADER: &str = "x-meshharbor-edge-auth";
/// Canonical header name carrying the external public URL prefix
/// (e.g. `/meshharbor/s/<slug>`).
pub const PUBLIC_PREFIX_HEADER: &str = "x-meshharbor-public-prefix";
/// Default TTL (seconds) for `X-MeshHarbor-Edge-Auth` proofs.
pub const EDGE_AUTH_TTL_SECS: i64 = 60;
/// `overlay_policy_sync` reason tag for cross-pod Public Ingress edge map invalidation.
pub const PUBLIC_INGRESS_SYNC_REASON: &str = "public_ingress_map_updated";
const MAX_TELEMETRY_BATCH: usize = 256;

static INGRESS_MAP_REVISION: AtomicU64 = AtomicU64::new(0);

/// Strictly monotonic revision generator for `ServerMsg::PublicIngressMap` so
/// deletions or edge reassignments never regress the revision seen by an edge.
pub fn next_ingress_map_revision() -> u64 {
    let now_ms = now_ms_truncated().timestamp_millis().max(1) as u64;
    let mut prev = INGRESS_MAP_REVISION.load(Ordering::Relaxed);
    loop {
        let next = prev.max(now_ms.saturating_sub(1)).saturating_add(1);
        match INGRESS_MAP_REVISION.compare_exchange_weak(
            prev,
            next,
            Ordering::SeqCst,
            Ordering::Relaxed,
        ) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

/// Advance the per-edge monotonic, restart-safe (wall-clock-ms seeded) revision
/// counter. Callers MUST hold `public_ingress_edge_locks[edge_agent_id]` across
/// compilation, revision assignment, and WS send.
pub fn advance_edge_revision(
    revisions: &DashMap<ObjectId, u64>,
    edge_agent_id: ObjectId,
    now_ms: u64,
) -> u64 {
    let mut entry = revisions.entry(edge_agent_id).or_insert(0);
    let prev = *entry;
    let next = prev.max(now_ms.saturating_sub(1)).saturating_add(1);
    *entry = next;
    next
}

/// Whether `agent` matches the configured `default_edge_name` (case-insensitive
/// against `agent.name` or `agent.display_name`).
pub fn is_default_edge_name_match(agent: &Agent, default_edge_name: &str) -> bool {
    let default_name = default_edge_name.trim();
    if default_name.is_empty() {
        return false;
    }
    agent.name.eq_ignore_ascii_case(default_name)
        || agent
            .display_name
            .as_deref()
            .is_some_and(|d| d.trim().eq_ignore_ascii_case(default_name))
}

/// Whether `agent` is the server's configured default gateway edge.
pub fn is_default_edge_agent(state: &NetworkState, agent: &Agent) -> bool {
    is_default_edge_name_match(agent, &state.settings.public_ingress.default_edge_name)
}

/// Whether `agent` is an ingress-capable edge node that must receive an
/// authoritative `ServerMsg::PublicIngressMap` on reconnect (even when empty)
/// so stale cached routes are immediately cleared:
/// - configured default gateway edge, OR
/// - approved peer relay (`peer_relay_policy.serve`), OR
/// - Linux agent advertising a public IP.
pub fn is_ingress_capable_edge(agent: &Agent, default_edge_name: &str) -> bool {
    if agent.deleted_at.is_some() || agent.ephemeral {
        return false;
    }
    if is_default_edge_name_match(agent, default_edge_name) {
        return true;
    }
    if agent.peer_relay_policy.serve {
        return true;
    }
    let has_public_ip = agent
        .public_ip
        .as_deref()
        .or(agent.physical_public_ip.as_deref())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    agent.os == OsKind::Linux && has_public_ip
}

/// Build the cross-pod `overlay_policy_sync` control payload for a Public
/// Ingress map invalidation targeting `edge_agent_id`.
pub fn public_ingress_sync_payload(db_name: &str, edge_agent_id: ObjectId) -> serde_json::Value {
    serde_json::json!({
        "db": db_name,
        "edge_agent_id": edge_agent_id.to_hex(),
        "reason": PUBLIC_INGRESS_SYNC_REASON,
    })
}

/// Extract `edge_agent_id` from a cross-pod `overlay_policy_sync` control
/// envelope when `reason == "public_ingress_map_updated"` and `db` matches.
pub fn parse_public_ingress_sync_edge_id(
    ctrl: &serde_json::Value,
    expected_db: &str,
) -> Option<ObjectId> {
    if ctrl
        .get("db")
        .and_then(|v| v.as_str())
        .is_some_and(|db| db != expected_db)
    {
        return None;
    }
    if ctrl.get("reason").and_then(|v| v.as_str()) != Some(PUBLIC_INGRESS_SYNC_REASON) {
        return None;
    }
    ctrl.get("edge_agent_id")
        .and_then(|v| v.as_str())
        .and_then(|s| ObjectId::parse_str(s).ok())
}

/// Convert DB [`IngressAccessMode`] to wire [`IngressAccessModeWire`].
pub const fn db_access_mode_to_wire(mode: IngressAccessMode) -> IngressAccessModeWire {
    match mode {
        IngressAccessMode::Public => IngressAccessModeWire::Public,
        IngressAccessMode::Password => IngressAccessModeWire::Password,
        IngressAccessMode::Account => IngressAccessModeWire::Account,
    }
}

/// Convert DB [`UpstreamScheme`] to wire [`UpstreamSchemeWire`].
pub const fn db_upstream_scheme_to_wire(scheme: UpstreamScheme) -> UpstreamSchemeWire {
    match scheme {
        UpstreamScheme::Http => UpstreamSchemeWire::Http,
        UpstreamScheme::Https => UpstreamSchemeWire::Https,
        UpstreamScheme::HttpsInsecure => UpstreamSchemeWire::HttpsInsecure,
    }
}

/// Hash a Public Ingress route password using `ring::pbkdf2` in the frozen
/// wire format `pbkdf2_sha256$100000$<salt_b64>$<dk_b64>`.
pub fn hash_ingress_password(password: &str) -> Result<String, String> {
    if password.is_empty() {
        return Err("ingress password cannot be empty".to_string());
    }
    if password.len() > 512 {
        return Err("ingress password cannot exceed 512 bytes".to_string());
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; INGRESS_PBKDF2_SALT_LEN];
    rng.fill(&mut salt)
        .map_err(|_| "system RNG failure generating password salt".to_string())?;
    let mut dk = [0u8; INGRESS_PBKDF2_DK_LEN];
    let iters = NonZeroU32::new(INGRESS_PBKDF2_ITERATIONS).expect("non-zero iterations");
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &mut dk,
    );
    Ok(format!(
        "pbkdf2_sha256${INGRESS_PBKDF2_ITERATIONS}${}${}",
        BASE64.encode(salt),
        BASE64.encode(dk),
    ))
}

/// Constant-time PBKDF2-HMAC-SHA256 password verification against
/// `pbkdf2_sha256$<iters>$<salt_b64>$<dk_b64>`.
pub fn verify_ingress_password(password: &str, stored_hash: &str) -> bool {
    let mut parts = stored_hash.split('$');
    let (Some(alg), Some(iters_str), Some(salt_b64), Some(dk_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if alg != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters_raw) = iters_str.parse::<u32>() else {
        return false;
    };
    if !(INGRESS_PBKDF2_MIN_ITERATIONS..=INGRESS_PBKDF2_MAX_ITERATIONS).contains(&iters_raw) {
        return false;
    }
    let Some(iters) = NonZeroU32::new(iters_raw) else {
        return false;
    };
    let (Ok(salt), Ok(dk)) = (BASE64.decode(salt_b64), BASE64.decode(dk_b64)) else {
        return false;
    };
    if salt.len() < 8 || dk.len() != INGRESS_PBKDF2_DK_LEN {
        return false;
    }
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &dk,
    )
    .is_ok()
}

struct HkdfKeyLen32;

impl hkdf::KeyType for HkdfKeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Deterministically derive a 32-byte per-edge HMAC-SHA256 key via HKDF-SHA256
/// from `jwt_secret` and `edge_agent_id`.
pub fn derive_edge_hmac_key(jwt_secret: &str, edge_agent_id: ObjectId) -> [u8; 32] {
    let salt = hkdf::Salt::new(
        hkdf::HKDF_SHA256,
        b"meshharbor-public-ingress-edge-hmac-v1",
    );
    let prk = salt.extract(jwt_secret.as_bytes());
    let info_str = format!("edge:{}", edge_agent_id.to_hex());
    let info = [info_str.as_bytes()];
    let okm = prk
        .expand(&info, HkdfKeyLen32)
        .expect("HKDF-SHA256 expand to 32 bytes cannot fail");
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .expect("HKDF-SHA256 fill 32 bytes cannot fail");
    key
}

/// Deterministically derive the 32-byte per-edge HMAC secret from [`Core`]'s
/// configured `jwt.secret` and `edge_agent_id`.
pub fn edge_hmac_key(core: &Core, edge_agent_id: ObjectId) -> [u8; 32] {
    derive_edge_hmac_key(&core.settings.jwt.secret, edge_agent_id)
}

/// Base64-encoded 32-byte per-edge HMAC secret carried in `ServerMsg::PublicIngressMap`.
pub fn edge_hmac_key_b64(core: &Core, edge_agent_id: ObjectId) -> String {
    BASE64.encode(edge_hmac_key(core, edge_agent_id))
}

fn edge_account_auth_payload(route_id: ObjectId, exp_unix: i64, client_ip: &str) -> String {
    format!("mh-edge-auth:v1:{}:{exp_unix}:{client_ip}", route_id.to_hex())
}

/// Sign an `X-MeshHarbor-Edge-Auth` header value:
/// `<route_id_hex>.<exp_unix>.<hmac_sha256_hex>`
/// using `HMAC-SHA256(key, "mh-edge-auth:v1:{route_id}:{exp_unix}:{client_ip}")`.
pub fn sign_edge_account_auth(
    key: &[u8; 32],
    route_id: ObjectId,
    exp_unix: i64,
    client_ip: &str,
) -> String {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let payload = edge_account_auth_payload(route_id, exp_unix, client_ip);
    let tag = hmac::sign(&signing_key, payload.as_bytes());
    format!(
        "{}.{}.{}",
        route_id.to_hex(),
        exp_unix,
        hex::encode(tag.as_ref()),
    )
}

/// Constant-time verification of an `X-MeshHarbor-Edge-Auth` header value.
pub fn verify_edge_account_auth(
    key: &[u8; 32],
    header_value: &str,
    expected_route_id: ObjectId,
    client_ip: &str,
    now_unix: i64,
) -> bool {
    let mut parts = header_value.trim().split('.');
    let (Some(route_hex), Some(exp_str), Some(sig_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if route_hex != expected_route_id.to_hex() {
        return false;
    }
    let Ok(exp_unix) = exp_str.parse::<i64>() else {
        return false;
    };
    if exp_unix < now_unix || exp_unix > now_unix.saturating_add(3600) {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    if sig_bytes.len() != 32 {
        return false;
    }
    let verify_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let payload = edge_account_auth_payload(expected_route_id, exp_unix, client_ip);
    hmac::verify(&verify_key, payload.as_bytes(), &sig_bytes).is_ok()
}

/// Compile `ServerMsg::PublicIngressMap` for a single Edge Ingress agent.
pub fn compile_public_ingress_map_pure(
    hmac_key_b64: String,
    revision: u64,
    routes: &[PublicIngressRoute],
    services_by_id: &HashMap<ObjectId, &OverlayService>,
) -> ServerMsg {
    let mut wire_routes = Vec::with_capacity(routes.len());
    for route in routes {
        let Some(route_id) = route.id else {
            continue;
        };
        let Some(svc) = services_by_id.get(&route.service_id).copied() else {
            continue;
        };
        wire_routes.push(PublicIngressRouteWire {
            route_id,
            tenant_id: route.tenant_id,
            service_id: route.service_id,
            display_name: route.display_name.clone(),
            slug: route.slug.clone(),
            custom_domain: route.custom_domain.clone(),
            vip_v4: svc.vip_v4.clone(),
            listen_port: svc.listen_port,
            upstream_scheme: db_upstream_scheme_to_wire(route.upstream_scheme),
            strip_prefix: route.strip_prefix,
            access_mode: db_access_mode_to_wire(route.access_mode),
            password_hash: if route.access_mode == IngressAccessMode::Password {
                route.password_hash.clone()
            } else {
                None
            },
            ip_allowlist: route.ip_allowlist.clone(),
            rate_limit_rpm: route.rate_limit_rpm,
            enabled: route.enabled,
            expires_at_ms: route.expires_at.map(|ts| ts.timestamp_millis()),
            revision: route.revision,
        });
    }
    ServerMsg::PublicIngressMap {
        revision,
        hmac_key_b64,
        routes: wire_routes,
    }
}

async fn compile_public_ingress_map_with_loaders<FR, RFut, FS, SFut>(
    hmac_key_b64: String,
    next_revision: impl FnOnce() -> u64,
    load_routes: FR,
    mut load_tenant_services: FS,
) -> anyhow::Result<ServerMsg>
where
    FR: FnOnce() -> RFut,
    RFut: Future<Output = anyhow::Result<Vec<PublicIngressRoute>>>,
    FS: FnMut(ObjectId) -> SFut,
    SFut: Future<Output = anyhow::Result<Vec<OverlayService>>>,
{
    let routes = load_routes().await?;
    let mut tenant_ids: Vec<ObjectId> = routes
        .iter()
        .map(|r| r.tenant_id)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    tenant_ids.sort();

    let mut all_services = Vec::new();
    for tid in tenant_ids {
        // Fail closed: ANY overlay_services DB lookup failure MUST abort map
        // compilation so we never emit a partial table that wipes live routes.
        let svcs = load_tenant_services(tid).await?;
        all_services.extend(svcs);
    }

    let services_by_id: HashMap<ObjectId, &OverlayService> = all_services
        .iter()
        .filter_map(|s| s.id.map(|id| (id, s)))
        .collect();
    let revision = next_revision();
    Ok(compile_public_ingress_map_pure(
        hmac_key_b64,
        revision,
        &routes,
        &services_by_id,
    ))
}

/// Load all routes + backing `OverlayService` VIPs for `edge_agent_id` and
/// compile an authoritative `ServerMsg::PublicIngressMap`.
///
/// Fails closed (returns `Err`) if loading routes OR ANY tenant's
/// `overlay_services` fails — never emits a partial map.
/// Callers MUST hold `state.public_ingress_edge_locks[edge_agent_id]` so the
/// revision generated inside stays strictly ordered with WS delivery.
pub async fn compile_public_ingress_map_for_edge(
    state: &NetworkState,
    edge_agent_id: ObjectId,
) -> anyhow::Result<ServerMsg> {
    let hmac_b64 = edge_hmac_key_b64(&state.core, edge_agent_id);
    compile_public_ingress_map_with_loaders(
        hmac_b64,
        || {
            let now_ms = now_ms_truncated().timestamp_millis().max(1) as u64;
            advance_edge_revision(&state.public_ingress_edge_revisions, edge_agent_id, now_ms)
        },
        || async {
            state
                .public_ingress
                .list_by_edge_agent(edge_agent_id)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "public ingress route load failed for edge {edge_agent_id}: {e}"
                    )
                })
        },
        |tid| async move {
            state
                .overlay_services
                .list_for_tenant(tid)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "overlay services load failed for edge {edge_agent_id} tenant {tid}: {e}"
                    )
                })
        },
    )
    .await
}

fn acquire_edge_push_lock_from_map(
    locks: &DashMap<ObjectId, Arc<tokio::sync::Mutex<()>>>,
    edge_agent_id: ObjectId,
) -> Arc<tokio::sync::Mutex<()>> {
    // Drop the DashMap shard guard immediately before awaiting on the Mutex.
    locks
        .entry(edge_agent_id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn acquire_edge_push_lock(
    state: &NetworkState,
    edge_agent_id: ObjectId,
) -> Arc<tokio::sync::Mutex<()>> {
    acquire_edge_push_lock_from_map(&state.public_ingress_edge_locks, edge_agent_id)
}

/// Push an authoritative `ServerMsg::PublicIngressMap` to `edge_agent_id` if
/// its WS connection is held by THIS pod, serialized per edge so concurrent
/// mutations cannot deliver snapshots out of order.
pub async fn broadcast_public_ingress_map_for_edge_local(
    state: &NetworkState,
    edge_agent_id: ObjectId,
) {
    if !state.fleet.rc_hub.is_agent_online(edge_agent_id) {
        return;
    }
    let lock = acquire_edge_push_lock(state, edge_agent_id);
    let _guard = lock.lock().await;
    if !state.fleet.rc_hub.is_agent_online(edge_agent_id) {
        return;
    }
    let msg = match compile_public_ingress_map_for_edge(state, edge_agent_id).await {
        Ok(m) => m,
        Err(e) => {
            warn!(
                edge_agent = %edge_agent_id,
                %e,
                "public ingress map compilation aborted (fail-closed; refusing partial push)"
            );
            return;
        }
    };
    let (revision, route_count) = match &msg {
        ServerMsg::PublicIngressMap {
            revision, routes, ..
        } => (*revision, routes.len()),
        _ => (0, 0),
    };
    if let Err(e) = state.fleet.rc_hub.send_to_agent(edge_agent_id, msg) {
        debug!(edge_agent = %edge_agent_id, %e, "public ingress map push failed");
    } else {
        debug!(
            edge_agent = %edge_agent_id,
            revision,
            routes = route_count,
            "public ingress map pushed to edge"
        );
    }
}

/// Push `ServerMsg::PublicIngressMap` to `edge_agent_id` on this pod AND
/// broadcast a cross-pod `overlay_policy_sync` invalidation so whichever pod
/// holds `edge_agent_id`'s live WS rebuilds and pushes immediately.
pub async fn broadcast_public_ingress_map_for_edge(
    state: &NetworkState,
    edge_agent_id: ObjectId,
) {
    broadcast_public_ingress_map_for_edge_local(state, edge_agent_id).await;
    meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
        state,
        "overlay_policy_sync",
        public_ingress_sync_payload(state.core.db.name(), edge_agent_id),
    )
    .await;
}

/// Called on agent WS connect and overlay join: pushes an authoritative
/// `ServerMsg::PublicIngressMap` (even when `routes` is empty!) to every
/// reconnecting ingress-capable edge (default edge, `peer_relay_policy.serve`,
/// or Linux agent with a public IP) and any agent owning Public Ingress routes,
/// so an edge whose last route was removed while disconnected immediately
/// clears its stale table on reconnect.
pub async fn push_public_ingress_map_on_connect(state: &NetworkState, agent_id: ObjectId) {
    if !state.fleet.rc_hub.is_agent_online(agent_id) {
        return;
    }
    let routes = match state.public_ingress.list_by_edge_agent(agent_id).await {
        Ok(r) => r,
        Err(e) => {
            debug!(agent = %agent_id, %e, "public ingress connect check failed");
            return;
        }
    };
    let should_push = if !routes.is_empty() {
        true
    } else {
        state
            .fleet
            .agents
            .find_by_id(agent_id)
            .await
            .map(|a| is_ingress_capable_edge(&a, &state.settings.public_ingress.default_edge_name))
            .unwrap_or(false)
    };
    if !should_push {
        return;
    }
    broadcast_public_ingress_map_for_edge_local(state, agent_id).await;
}

/// Ingest batched traffic telemetry from an Edge Ingress node.
/// Strictly verifies `route.edge_agent_id == caller_agent_id` before updating
/// counters in PostgreSQL so no other agent can forge telemetry.
pub async fn handle_telemetry(
    state: &NetworkState,
    caller_agent_id: ObjectId,
    reports: Vec<PublicIngressTelemetryDelta>,
) {
    for delta in reports.into_iter().take(MAX_TELEMETRY_BATCH) {
        let route = match state.public_ingress.find_by_id(delta.route_id).await {
            Ok(Some(r)) => r,
            Ok(None) => {
                debug!(
                    caller = %caller_agent_id,
                    route_id = %delta.route_id,
                    "ignoring public ingress telemetry for unknown route"
                );
                continue;
            }
            Err(e) => {
                warn!(
                    caller = %caller_agent_id,
                    route_id = %delta.route_id,
                    %e,
                    "failed to look up route for public ingress telemetry"
                );
                continue;
            }
        };
        if route.edge_agent_id != caller_agent_id {
            warn!(
                caller = %caller_agent_id,
                expected_edge = %route.edge_agent_id,
                route_id = %delta.route_id,
                "rejected public ingress telemetry from non-owning agent"
            );
            continue;
        }
        let last_access_at = delta
            .last_access_at_ms
            .and_then(DateTime::<Utc>::from_timestamp_millis);
        if let Err(e) = state
            .public_ingress
            .increment_telemetry(
                delta.route_id,
                delta.requests_delta,
                delta.bytes_in_delta,
                delta.bytes_out_delta,
                delta.active_connections,
                last_access_at,
            )
            .await
        {
            warn!(
                caller = %caller_agent_id,
                route_id = %delta.route_id,
                %e,
                "failed to persist public ingress telemetry delta"
            );
        }
    }
}

#[cfg(test)]
mod public_ingress_crypto_tests {
    use super::*;
    use meshharbor_db::models::overlay_service::{ServiceProto, ServiceTargetModel};
    use meshharbor_remote_control::models::AgentStatus;

    fn mk_agent(name: &str, os: OsKind) -> Agent {
        let now = now_ms_truncated();
        let mut agent: Agent = serde_json::from_value(serde_json::json!({
            "_id": ObjectId::new(),
            "tenant_id": ObjectId::new(),
            "owner_user_id": ObjectId::new(),
            "name": name,
            "machine_id": format!("mach-{name}"),
            "os": os,
            "agent_version": "7.3.0",
            "agent_token_hash": "hash",
            "status": AgentStatus::Online,
            "last_seen_at": now,
            "created_at": now,
            "updated_at": now,
        }))
        .expect("construct test Agent");
        agent.arch = Some("x86_64".to_string());
        agent
    }

    #[test]
    fn pbkdf2_hash_and_verify_roundtrip_and_rejections() {
        let h1 = hash_ingress_password("correct-horse-battery-staple").expect("hash 1");
        let h2 = hash_ingress_password("correct-horse-battery-staple").expect("hash 2");
        assert!(h1.starts_with("pbkdf2_sha256$100000$"), "{h1}");
        assert_ne!(h1, h2, "unique random salt per hash");
        assert!(verify_ingress_password("correct-horse-battery-staple", &h1));
        assert!(verify_ingress_password("correct-horse-battery-staple", &h2));
        assert!(!verify_ingress_password("wrong-password", &h1));
        assert!(!verify_ingress_password("", &h1));
        assert!(hash_ingress_password("").is_err());
        assert!(hash_ingress_password(&"x".repeat(513)).is_err());

        // Malformed hashes must fail closed.
        for bad in [
            "",
            "pbkdf2_sha256$100$AAAA$BBBB",
            "pbkdf2_sha512$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "pbkdf2_sha256$100000$not-b64!$not-b64!",
            "pbkdf2_sha256$100000$AAAA$BBBB$extra",
        ] {
            assert!(!verify_ingress_password("anything", bad), "{bad:?}");
        }
    }

    #[test]
    fn edge_hmac_key_is_deterministic_and_edge_scoped() {
        let edge_a = ObjectId::new();
        let edge_b = ObjectId::new();
        let k1 = derive_edge_hmac_key("super-secret-jwt-key", edge_a);
        let k2 = derive_edge_hmac_key("super-secret-jwt-key", edge_a);
        let k3 = derive_edge_hmac_key("super-secret-jwt-key", edge_b);
        let k4 = derive_edge_hmac_key("different-jwt-key", edge_a);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3, "different edge agents must get distinct HMAC keys");
        assert_ne!(k1, k4, "different jwt secrets must get distinct HMAC keys");
    }

    #[test]
    fn edge_account_auth_sign_and_verify_enforces_route_ip_and_expiry() {
        let edge = ObjectId::new();
        let route_id = ObjectId::new();
        let other_route = ObjectId::new();
        let key = derive_edge_hmac_key("jwt-secret-for-test", edge);
        let other_key = derive_edge_hmac_key("jwt-secret-for-test", ObjectId::new());
        let now = 1_760_000_000_i64;
        let exp = now + EDGE_AUTH_TTL_SECS;

        let hdr = sign_edge_account_auth(&key, route_id, exp, "203.0.113.42");
        assert!(verify_edge_account_auth(
            &key,
            &hdr,
            route_id,
            "203.0.113.42",
            now,
        ));
        // Wrong route
        assert!(!verify_edge_account_auth(
            &key,
            &hdr,
            other_route,
            "203.0.113.42",
            now,
        ));
        // Wrong client IP
        assert!(!verify_edge_account_auth(
            &key,
            &hdr,
            route_id,
            "203.0.113.99",
            now,
        ));
        // Wrong edge key
        assert!(!verify_edge_account_auth(
            &other_key,
            &hdr,
            route_id,
            "203.0.113.42",
            now,
        ));
        // Expired
        assert!(!verify_edge_account_auth(
            &key,
            &hdr,
            route_id,
            "203.0.113.42",
            exp + 1,
        ));
        // Tampered signature
        let tampered = format!("{hdr}00");
        assert!(!verify_edge_account_auth(
            &key,
            &tampered,
            route_id,
            "203.0.113.42",
            now,
        ));
    }

    #[test]
    fn compile_public_ingress_map_resolves_vip_and_omits_password_for_non_password_modes() {
        let now = now_ms_truncated();
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let sid = ObjectId::new();
        let rid = ObjectId::new();
        let edge_aid = ObjectId::new();
        let edge_nid = ObjectId::new();
        let uid = ObjectId::new();

        let svc = OverlayService {
            id: Some(sid),
            tenant_id: tid,
            network_id: nid,
            name: meshharbor_db::models::public_ingress::ingress_backing_service_name(rid),
            vip_v4: "100.65.72.41".into(),
            listen_port: 8888,
            proto: ServiceProto::Tcp,
            backends: vec![meshharbor_db::models::overlay_service::OverlayServiceBackend {
                gateway_node_id: ObjectId::new(),
                gateway_agent_id: ObjectId::new(),
                target: ServiceTargetModel::Loopback {
                    port: 8888,
                    bind_ip: None,
                },
                enabled: true,
                owner_user_id: Some(uid),
            }],
            revision: 1,
            ingress_managed: true,
            created_at: now,
            updated_at: now,
        };
        let pw_hash = hash_ingress_password("secret").unwrap();
        let route = PublicIngressRoute {
            id: Some(rid),
            tenant_id: tid,
            service_id: sid,
            display_name: "SIAT63 JupyterLab".into(),
            slug: "siat63-jupyter".into(),
            custom_domain: Some("jupyter.itachi.fans".into()),
            edge_agent_id: edge_aid,
            edge_node_id: edge_nid,
            upstream_scheme: UpstreamScheme::Http,
            strip_prefix: true,
            access_mode: IngressAccessMode::Password,
            password_hash: Some(pw_hash.clone()),
            ip_allowlist: vec!["203.0.113.0/24".into()],
            rate_limit_rpm: 600,
            enabled: true,
            expires_at: None,
            requests_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            active_connections: 0,
            last_access_at: None,
            revision: 3,
            created_by: uid,
            created_at: now,
            updated_at: now,
        };
        let services_by_id = HashMap::from([(sid, &svc)]);
        let msg = compile_public_ingress_map_pure(
            "aG1hYy1rZXk=".into(),
            99,
            &[route],
            &services_by_id,
        );
        match msg {
            ServerMsg::PublicIngressMap {
                revision,
                hmac_key_b64,
                routes,
            } => {
                assert_eq!(revision, 99);
                assert_eq!(hmac_key_b64, "aG1hYy1rZXk=");
                assert_eq!(routes.len(), 1);
                assert_eq!(routes[0].vip_v4, "100.65.72.41");
                assert_eq!(routes[0].listen_port, 8888);
                assert_eq!(routes[0].access_mode, IngressAccessModeWire::Password);
                assert_eq!(routes[0].password_hash.as_deref(), Some(pw_hash.as_str()));
            }
            other => panic!("unexpected msg: {other:?}"),
        }
    }

    #[test]
    fn advance_edge_revision_is_strictly_monotonic_and_restart_safe() {
        let map: DashMap<ObjectId, u64> = DashMap::new();
        let edge_a = ObjectId::new();
        let edge_b = ObjectId::new();

        // Seeded from wall-clock ms.
        let r1 = advance_edge_revision(&map, edge_a, 1_760_000_000_000);
        assert_eq!(r1, 1_760_000_000_000);
        // Same-millisecond burst still strictly increases.
        let r2 = advance_edge_revision(&map, edge_a, 1_760_000_000_000);
        assert_eq!(r2, 1_760_000_000_001);
        // Backward NTP clock jump still strictly increases.
        let r3 = advance_edge_revision(&map, edge_a, 1_759_999_999_500);
        assert_eq!(r3, 1_760_000_000_002);
        // Independent per-edge tracking.
        let rb = advance_edge_revision(&map, edge_b, 1_760_000_000_000);
        assert_eq!(rb, 1_760_000_000_000);

        // Simulated server restart (empty map) 100ms later still exceeds prior rev.
        let restarted_map: DashMap<ObjectId, u64> = DashMap::new();
        let r_after_restart = advance_edge_revision(&restarted_map, edge_a, 1_760_000_000_100);
        assert!(
            r_after_restart > r3,
            "restarted server revision {r_after_restart} must exceed pre-restart {r3}"
        );
    }

    #[tokio::test]
    async fn compile_public_ingress_map_aborts_on_partial_db_error() {
        let now = now_ms_truncated();
        let tid_ok = ObjectId::new();
        let tid_err = ObjectId::new();
        let sid_ok = ObjectId::new();
        let sid_err = ObjectId::new();
        let edge_aid = ObjectId::new();
        let edge_nid = ObjectId::new();
        let uid = ObjectId::new();

        let mk_route = |tid: ObjectId, sid: ObjectId, slug: &str| PublicIngressRoute {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            service_id: sid,
            display_name: slug.into(),
            slug: slug.into(),
            custom_domain: None,
            edge_agent_id: edge_aid,
            edge_node_id: edge_nid,
            upstream_scheme: UpstreamScheme::Http,
            strip_prefix: true,
            access_mode: IngressAccessMode::Public,
            password_hash: None,
            ip_allowlist: Vec::new(),
            rate_limit_rpm: 600,
            enabled: true,
            expires_at: None,
            requests_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            active_connections: 0,
            last_access_at: None,
            revision: 1,
            created_by: uid,
            created_at: now,
            updated_at: now,
        };
        let routes = vec![
            mk_route(tid_ok, sid_ok, "app-ok"),
            mk_route(tid_err, sid_err, "app-err"),
        ];
        let rev_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rev_called_inner = rev_called.clone();

        let res = compile_public_ingress_map_with_loaders(
            "aG1hYy1rZXk=".into(),
            move || {
                rev_called_inner.store(true, Ordering::SeqCst);
                42
            },
            move || async move { Ok(routes) },
            move |tid| async move {
                if tid == tid_err {
                    Err(anyhow::anyhow!("simulated pg timeout for tenant {tid}"))
                } else {
                    Ok(vec![OverlayService {
                        id: Some(sid_ok),
                        tenant_id: tid_ok,
                        network_id: ObjectId::new(),
                        name: "ing-ok".into(),
                        vip_v4: "100.65.0.20".into(),
                        listen_port: 8080,
                        proto: ServiceProto::Tcp,
                        backends: Vec::new(),
                        revision: 1,
                        ingress_managed: true,
                        created_at: now,
                        updated_at: now,
                    }])
                }
            },
        )
        .await;

        assert!(
            res.is_err(),
            "partial overlay_services DB failure MUST abort PublicIngressMap compilation"
        );
        assert!(
            !rev_called.load(Ordering::SeqCst),
            "failed compilation must not advance revision watermark"
        );
    }

    #[test]
    fn is_ingress_capable_edge_covers_default_relay_and_public_linux_edges() {
        let default_edge = mk_agent("isvoro-hk", OsKind::Linux);
        assert!(is_ingress_capable_edge(&default_edge, "isvoro-hk"));

        let mut default_by_display = mk_agent("hk-node-1", OsKind::Linux);
        default_by_display.display_name = Some("Isvoro-HK".into());
        assert!(is_ingress_capable_edge(&default_by_display, "isvoro-hk"));

        let mut relay_edge = mk_agent("relay-sg", OsKind::Macos);
        relay_edge.peer_relay_policy.serve = true;
        assert!(is_ingress_capable_edge(&relay_edge, "isvoro-hk"));

        let mut linux_pub = mk_agent("vps-tokyo", OsKind::Linux);
        linux_pub.public_ip = Some("203.0.113.10".into());
        assert!(is_ingress_capable_edge(&linux_pub, "isvoro-hk"));

        let mut linux_phys_pub = mk_agent("vps-eu", OsKind::Linux);
        linux_phys_pub.physical_public_ip = Some("198.51.100.20".into());
        assert!(is_ingress_capable_edge(&linux_phys_pub, "isvoro-hk"));

        let linux_private = mk_agent("lab-gpu", OsKind::Linux);
        assert!(!is_ingress_capable_edge(&linux_private, "isvoro-hk"));

        let mut win_pub = mk_agent("win-box", OsKind::Windows);
        win_pub.public_ip = Some("203.0.113.99".into());
        assert!(!is_ingress_capable_edge(&win_pub, "isvoro-hk"));

        let mut ephemeral_edge = mk_agent("isvoro-hk", OsKind::Linux);
        ephemeral_edge.ephemeral = true;
        assert!(!is_ingress_capable_edge(&ephemeral_edge, "isvoro-hk"));
    }

    #[test]
    fn cross_pod_public_ingress_sync_payload_roundtrips_and_filters_db() {
        let edge_id = ObjectId::new();
        let payload = public_ingress_sync_payload("meshharbor", edge_id);
        assert_eq!(
            parse_public_ingress_sync_edge_id(&payload, "meshharbor"),
            Some(edge_id)
        );
        assert_eq!(
            parse_public_ingress_sync_edge_id(&payload, "other_db"),
            None
        );
        let unrelated = serde_json::json!({
            "db": "meshharbor",
            "edge_agent_id": edge_id.to_hex(),
            "reason": "service_map_updated",
        });
        assert_eq!(
            parse_public_ingress_sync_edge_id(&unrelated, "meshharbor"),
            None
        );
    }

    #[tokio::test]
    async fn per_edge_push_lock_serializes_concurrent_revisions_in_delivery_order() {
        let locks: Arc<DashMap<ObjectId, Arc<tokio::sync::Mutex<()>>>> = Arc::new(DashMap::new());
        let revisions: Arc<DashMap<ObjectId, u64>> = Arc::new(DashMap::new());
        let delivered: Arc<tokio::sync::Mutex<Vec<u64>>> = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let edge_id = ObjectId::new();

        let mut handles = Vec::new();
        for idx in 0..8u64 {
            let locks = locks.clone();
            let revisions = revisions.clone();
            let delivered = delivered.clone();
            handles.push(tokio::spawn(async move {
                let lock = acquire_edge_push_lock_from_map(&locks, edge_id);
                let _guard = lock.lock().await;
                // Simulate variable DB latency while holding the per-edge lock.
                tokio::time::sleep(std::time::Duration::from_millis((8 - idx) % 4)).await;
                let rev = advance_edge_revision(&revisions, edge_id, 1_760_000_000_000);
                delivered.lock().await.push(rev);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let seen = delivered.lock().await;
        assert_eq!(seen.len(), 8);
        for pair in seen.windows(2) {
            assert!(
                pair[1] > pair[0],
                "delivered revisions must be strictly increasing, got {seen:?}"
            );
        }
    }
}
