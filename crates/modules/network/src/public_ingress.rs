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
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use meshharbor_config::PublicIngressSettings;
use meshharbor_core::Core;
use meshharbor_db::models::overlay_service::OverlayService;
use meshharbor_db::models::public_ingress::{
    IngressAccessMode, PublicIngressRoute, UpstreamScheme,
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{Agent, AgentStatus, OsKind};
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
/// TTL for cached platform default forwarding edge lookups (`resolve_default_edge_agent`).
pub const DEFAULT_EDGE_CACHE_TTL: Duration = Duration::from_secs(5);
/// TTL for per-edge active connection telemetry gauges summed per `route_id`.
pub const EDGE_ACTIVE_CONNS_TTL: Duration = Duration::from_secs(120);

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

/// Whether `agent` is owned by a configured platform admin (`platform_admins`)
/// AND matches `default_edge_name`.
pub fn is_platform_default_edge_pure(
    agent: &Agent,
    default_edge_name: &str,
    platform_admins: &HashSet<ObjectId>,
) -> bool {
    platform_admins.contains(&agent.owner_user_id)
        && is_default_edge_name_match(agent, default_edge_name)
}

/// Whether `agent` is the server's configured platform default gateway edge
/// (MUST be owned by a configured platform admin so a non-admin tenant can
/// never rename a device to `default_edge_name` and hijack the platform pool).
pub fn is_default_edge_agent(state: &NetworkState, agent: &Agent) -> bool {
    is_platform_default_edge_pure(
        agent,
        &state.settings.public_ingress.default_edge_name,
        &state.core.platform_admins,
    )
}

/// Invalidate the short-TTL platform default forwarding edge cache.
pub fn invalidate_default_edge_cache(state: &NetworkState) {
    let mut guard = state
        .public_ingress_default_edge_cache
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

/// Whether `agent` satisfies the permanent, non-guest, non-retired,
/// non-`receive_only` (`!external_contained`) baseline required for Public
/// Ingress forwarding edges and target gateways.
pub fn is_permanent_trusted_agent(agent: &Agent) -> bool {
    agent.deleted_at.is_none()
        && !matches!(
            agent.status,
            AgentStatus::Unenrolled | AgentStatus::Quarantined
        )
        && !agent.ephemeral
        && !agent.is_guest
        && !agent.external_contained
}

/// Whether `agent` is a member of the shared platform global forwarding edge
/// pool: belongs to the same tenant as the default edge (`default_edge_name`),
/// AND either IS the platform-admin-owned default edge itself OR has
/// `peer_relay_policy.serve == true`, AND is permanent, non-guest, non-retired,
/// and not `receive_only`.
pub fn is_platform_forwarding_edge_pure(
    agent: &Agent,
    default_edge_tenant_id: ObjectId,
    default_edge_name: &str,
    platform_admins: &HashSet<ObjectId>,
) -> bool {
    is_permanent_trusted_agent(agent)
        && agent.tenant_id == default_edge_tenant_id
        && (is_platform_default_edge_pure(agent, default_edge_name, platform_admins)
            || agent.peer_relay_policy.serve)
}

/// Resolve the configured platform default forwarding edge (`default_edge_name`)
/// among permanent, non-guest, non-retired, uncontained agents owned by a
/// configured platform admin (`state.core.platform_admins`), backed by a 5 s
/// TTL cache and targeted platform-admin query to avoid full-table scans.
pub async fn resolve_default_edge_agent(state: &NetworkState) -> anyhow::Result<Option<Agent>> {
    let default_name = state.settings.public_ingress.default_edge_name.trim();
    if default_name.is_empty() || state.core.platform_admins.is_empty() {
        return Ok(None);
    }

    let now = Instant::now();
    {
        let guard = state
            .public_ingress_default_edge_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((cached_at, cached_agent)) = guard.as_ref()
            && now.saturating_duration_since(*cached_at) < DEFAULT_EDGE_CACHE_TTL
        {
            return Ok(cached_agent.clone());
        }
    }

    let admin_ids: Vec<ObjectId> = state.core.platform_admins.iter().copied().collect();
    let candidate_ids: Vec<ObjectId> = sqlx::query_scalar(
        "SELECT a.id \
         FROM agents a \
         INNER JOIN tenants t ON t.id = a.tenant_id \
         WHERE a.deleted_at IS NULL \
           AND t.deleted_at IS NULL \
           AND NOT t.is_archived \
           AND a.owner_user_id = ANY($1::text[]) \
           AND ( \
               LOWER(a.name) = LOWER($2) \
               OR (a.display_name IS NOT NULL AND LOWER(BTRIM(a.display_name)) = LOWER($2)) \
           )",
    )
    .bind(&admin_ids)
    .bind(default_name)
    .fetch_all(state.core.db.pool())
    .await
    .map_err(|e| anyhow::anyhow!("resolve default public ingress edge failed: {e}"))?;

    let candidates = if candidate_ids.is_empty() {
        Vec::new()
    } else {
        state
            .fleet
            .agents
            .list_active_by_ids(&candidate_ids)
            .await
            .map_err(|e| anyhow::anyhow!("resolve default public ingress edge load failed: {e}"))?
    };

    let mut matches: Vec<Agent> = candidates
        .into_iter()
        .filter(|a| {
            is_permanent_trusted_agent(a)
                && is_platform_default_edge_pure(a, default_name, &state.core.platform_admins)
        })
        .collect();
    matches.sort_by(|a, b| {
        let a_on = a
            .id
            .is_some_and(|id| state.fleet.rc_hub.is_agent_online(id))
            || a.status == AgentStatus::Online;
        let b_on = b
            .id
            .is_some_and(|id| state.fleet.rc_hub.is_agent_online(id))
            || b.status == AgentStatus::Online;
        b_on.cmp(&a_on).then_with(|| a.id.cmp(&b.id))
    });
    let resolved = matches.into_iter().next();

    {
        let mut guard = state
            .public_ingress_default_edge_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some((Instant::now(), resolved.clone()));
    }

    Ok(resolved)
}

/// Resolve the platform default edge AND all permanent, non-guest, non-retired,
/// uncontained platform forwarding edges in the same tenant (default edge +
/// `peer_relay_policy.serve == true`).
pub async fn list_platform_forwarding_edges(
    state: &NetworkState,
) -> anyhow::Result<Option<(Agent, Vec<Agent>)>> {
    let Some(default_edge) = resolve_default_edge_agent(state).await? else {
        return Ok(None);
    };
    let default_name = state.settings.public_ingress.default_edge_name.trim();
    let tenant_agents = state
        .fleet
        .agents
        .list_all_active_for_tenant(default_edge.tenant_id)
        .await
        .map_err(|e| anyhow::anyhow!("list platform forwarding edges failed: {e}"))?;

    let mut excluded = meshharbor_mod_fleet::device_invite::temporary_agent_ids_in_tenant(
        &state.fleet,
        default_edge.tenant_id,
    )
    .await
    .unwrap_or_default();
    if let Ok(facts) = meshharbor_core::containment::contained_agents_in_tenant(
        &state.core,
        default_edge.tenant_id,
        now_ms_truncated(),
    )
    .await
    {
        for (aid, fact) in facts {
            if fact.contained {
                excluded.insert(aid);
            }
        }
    }

    let pool: Vec<Agent> = tenant_agents
        .into_iter()
        .filter(|a| {
            a.id.is_some_and(|id| !excluded.contains(&id))
                && is_platform_forwarding_edge_pure(
                    a,
                    default_edge.tenant_id,
                    default_name,
                    &state.core.platform_admins,
                )
        })
        .collect();
    Ok(Some((default_edge, pool)))
}

/// Whether `agent` is an ingress-capable edge node that must receive an
/// authoritative `ServerMsg::PublicIngressMap` on reconnect (even when empty)
/// so stale cached routes are immediately cleared:
/// - configured default gateway edge, OR
/// - approved peer relay (`peer_relay_policy.serve`), OR
/// - Linux agent advertising a public IP.
pub fn is_ingress_capable_edge(agent: &Agent, default_edge_name: &str) -> bool {
    if !is_permanent_trusted_agent(agent) {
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

/// Control-plane URL for `Account`-mode cross-origin handoff, advertised in
/// `ServerMsg::PublicIngressMap`.
pub fn account_handoff_url(settings: &PublicIngressSettings) -> Option<String> {
    let base = settings.base_public_url.trim().trim_end_matches('/');
    (!base.is_empty()).then(|| format!("{base}/api/public-ingress/account-handoff"))
}

/// Choose the key-derivation `ObjectId` for an edge:
/// - Platform forwarding edges share `default_edge_id`'s key so password/account
///   cookies and handoff tokens stay consistent across GeoDNS/regional edges.
/// - Non-platform tenant BYO edges use their own `edge_agent_id`.
pub fn effective_hmac_edge_id_pure(
    edge_agent_id: ObjectId,
    is_platform_edge: bool,
    default_edge_id: Option<ObjectId>,
) -> ObjectId {
    if is_platform_edge
        && let Some(def_id) = default_edge_id
    {
        def_id
    } else {
        edge_agent_id
    }
}

/// Resolve the 32-byte HMAC key effective for `edge_agent_id` (shared pool key
/// derived from `default_edge_id` for platform forwarding edges, or per-edge
/// key derived from `edge_agent_id` for BYO edges).
pub async fn effective_edge_hmac_key(state: &NetworkState, edge_agent_id: ObjectId) -> [u8; 32] {
    if let Ok(Some(default_edge)) = resolve_default_edge_agent(state).await
        && let Some(default_edge_id) = default_edge.id
    {
        if edge_agent_id == default_edge_id {
            return edge_hmac_key(&state.core, default_edge_id);
        }
        if let Ok(agent) = state.fleet.agents.find_by_id(edge_agent_id).await
            && is_platform_forwarding_edge_pure(
                &agent,
                default_edge.tenant_id,
                &state.settings.public_ingress.default_edge_name,
                &state.core.platform_admins,
            )
        {
            return edge_hmac_key(&state.core, default_edge_id);
        }
    }
    edge_hmac_key(&state.core, edge_agent_id)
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

/// Filter and merge routes visible to `edge`:
/// - Untrusted/contained/guest/ephemeral/retired edge: empty (fail-closed).
/// - Platform forwarding edge: ALL enabled/unexpired routes bound to
///   `default_edge_id` (across ALL tenants!) PLUS any routes explicitly bound to
///   `edge.id` (deduplicated by route id).
/// - Tenant BYO edge: ONLY routes where `route.edge_agent_id == edge.id &&
///   route.tenant_id == edge.tenant_id`.
pub fn select_routes_for_edge_pure(
    edge: &Agent,
    is_platform_edge: bool,
    default_edge_id: Option<ObjectId>,
    pool_routes: &[PublicIngressRoute],
    own_routes: &[PublicIngressRoute],
    now: DateTime<Utc>,
) -> Vec<PublicIngressRoute> {
    let Some(edge_id) = edge.id else {
        return Vec::new();
    };
    if !is_permanent_trusted_agent(edge) {
        return Vec::new();
    }
    if is_platform_edge {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if let Some(def_id) = default_edge_id {
            for r in pool_routes {
                if r.edge_agent_id == def_id
                    && r.is_active_at(now)
                    && let Some(rid) = r.id
                    && seen.insert(rid)
                {
                    out.push(r.clone());
                }
            }
        }
        if default_edge_id != Some(edge_id) {
            for r in own_routes {
                if r.edge_agent_id == edge_id
                    && let Some(rid) = r.id
                    && seen.insert(rid)
                {
                    out.push(r.clone());
                }
            }
        }
        out
    } else {
        own_routes
            .iter()
            .filter(|r| r.edge_agent_id == edge_id && r.tenant_id == edge.tenant_id)
            .cloned()
            .collect()
    }
}

/// Compile `ServerMsg::PublicIngressMap` for a single Edge Ingress agent.
pub fn compile_public_ingress_map_pure(
    edge_tenant_id: ObjectId,
    hmac_key_b64: String,
    revision: u64,
    routes: &[PublicIngressRoute],
    services_by_id: &HashMap<ObjectId, &OverlayService>,
    domain_suffixes: Vec<String>,
    public_port: u16,
    account_handoff_url: Option<String>,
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
            cross_tenant: route.tenant_id != edge_tenant_id,
        });
    }
    ServerMsg::PublicIngressMap {
        revision,
        hmac_key_b64,
        routes: wire_routes,
        domain_suffixes,
        public_port,
        account_handoff_url,
    }
}

#[allow(clippy::too_many_arguments)]
async fn compile_public_ingress_map_with_loaders<FR, RFut, FS, SFut>(
    edge_tenant_id: ObjectId,
    hmac_key_b64: String,
    domain_suffixes: Vec<String>,
    public_port: u16,
    account_handoff_url: Option<String>,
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
        edge_tenant_id,
        hmac_key_b64,
        revision,
        &routes,
        &services_by_id,
        domain_suffixes,
        public_port,
        account_handoff_url,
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
    let domain_suffixes = state.settings.public_ingress.domain_suffixes();
    let public_port = state.settings.public_ingress.public_port;
    let handoff_url = account_handoff_url(&state.settings.public_ingress);
    let now = now_ms_truncated();

    let edge_agent = match state.fleet.agents.find_by_id(edge_agent_id).await {
        Ok(a) => a,
        Err(meshharbor_services::dao::base::DaoError::NotFound) => {
            let now_ms = now.timestamp_millis().max(1) as u64;
            let revision =
                advance_edge_revision(&state.public_ingress_edge_revisions, edge_agent_id, now_ms);
            return Ok(ServerMsg::PublicIngressMap {
                revision,
                hmac_key_b64: edge_hmac_key_b64(&state.core, edge_agent_id),
                routes: Vec::new(),
                domain_suffixes,
                public_port,
                account_handoff_url: handoff_url,
            });
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "edge agent lookup failed for {edge_agent_id}: {e}"
            ));
        }
    };

    let contained = !matches!(
        meshharbor_core::containment::is_agent_contained(&state.core, edge_agent_id, now).await,
        Ok(false)
    );
    let temporary_invite = !matches!(
        meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, edge_agent_id).await,
        Ok(None)
    );
    if !is_permanent_trusted_agent(&edge_agent) || contained || temporary_invite {
        let now_ms = now.timestamp_millis().max(1) as u64;
        let revision =
            advance_edge_revision(&state.public_ingress_edge_revisions, edge_agent_id, now_ms);
        return Ok(ServerMsg::PublicIngressMap {
            revision,
            hmac_key_b64: edge_hmac_key_b64(&state.core, edge_agent_id),
            routes: Vec::new(),
            domain_suffixes,
            public_port,
            account_handoff_url: handoff_url,
        });
    }

    let default_edge = resolve_default_edge_agent(state).await?;
    let default_edge_id = default_edge.as_ref().and_then(|a| a.id);
    let is_platform_edge = default_edge.as_ref().is_some_and(|def| {
        is_platform_forwarding_edge_pure(
            &edge_agent,
            def.tenant_id,
            &state.settings.public_ingress.default_edge_name,
            &state.core.platform_admins,
        )
    });

    let key_edge_id =
        effective_hmac_edge_id_pure(edge_agent_id, is_platform_edge, default_edge_id);
    let hmac_b64 = edge_hmac_key_b64(&state.core, key_edge_id);
    let edge_tenant_id = edge_agent.tenant_id;

    compile_public_ingress_map_with_loaders(
        edge_tenant_id,
        hmac_b64,
        domain_suffixes,
        public_port,
        handoff_url,
        || {
            let now_ms = now_ms_truncated().timestamp_millis().max(1) as u64;
            advance_edge_revision(&state.public_ingress_edge_revisions, edge_agent_id, now_ms)
        },
        || async {
            let pool_routes = if is_platform_edge
                && let Some(def_id) = default_edge_id
            {
                state
                    .public_ingress
                    .list_by_edge_agent(def_id)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "public ingress pool route load failed for default edge {def_id}: {e}"
                        )
                    })?
            } else {
                Vec::new()
            };
            let own_routes = if !is_platform_edge || default_edge_id != Some(edge_agent_id) {
                state
                    .public_ingress
                    .list_by_edge_agent(edge_agent_id)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "public ingress route load failed for edge {edge_agent_id}: {e}"
                        )
                    })?
            } else {
                Vec::new()
            };
            Ok(select_routes_for_edge_pure(
                &edge_agent,
                is_platform_edge,
                default_edge_id,
                &pool_routes,
                &own_routes,
                now,
            ))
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

/// Push an authoritative `ServerMsg::PublicIngressMap` to a single
/// `edge_agent_id` if its WS connection is held by THIS pod, serialized per
/// edge so concurrent mutations cannot deliver snapshots out of order.
async fn push_single_edge_map_local(state: &NetworkState, edge_agent_id: ObjectId) {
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

/// Push an authoritative `ServerMsg::PublicIngressMap` on THIS pod.
/// When `edge_agent_id` is the platform `default_edge_id`, fans out to ALL
/// online platform forwarding edges connected to this pod.
pub async fn broadcast_public_ingress_map_for_edge_local(
    state: &NetworkState,
    edge_agent_id: ObjectId,
) {
    if let Ok(Some((default_edge, pool_edges))) = list_platform_forwarding_edges(state).await
        && default_edge.id == Some(edge_agent_id)
    {
        let mut target_ids: Vec<ObjectId> = pool_edges.into_iter().filter_map(|a| a.id).collect();
        if !target_ids.contains(&edge_agent_id) {
            target_ids.push(edge_agent_id);
        }
        for eid in target_ids {
            if state.fleet.rc_hub.is_agent_online(eid) {
                push_single_edge_map_local(state, eid).await;
            }
        }
        return;
    }
    push_single_edge_map_local(state, edge_agent_id).await;
}

/// Push `ServerMsg::PublicIngressMap` to `edge_agent_id` (or fan out across
/// all online platform forwarding edges when `edge_agent_id == default_edge_id`)
/// on this pod AND broadcast a cross-pod `overlay_policy_sync` invalidation so
/// every other pod fans out to its connected edges too.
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

/// Alias for [`broadcast_public_ingress_map_for_edge`].
pub async fn push_public_ingress_map_for_edge(state: &NetworkState, edge_agent_id: ObjectId) {
    broadcast_public_ingress_map_for_edge(state, edge_agent_id).await;
}

/// Called on agent WS connect and overlay join: pushes an authoritative
/// `ServerMsg::PublicIngressMap` (even when `routes` is empty!) to every
/// reconnecting platform forwarding edge, ingress-capable edge, or agent owning
/// Public Ingress routes, so an edge whose last route was removed while
/// disconnected immediately clears its stale table on reconnect.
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
    } else if let Ok(agent) = state.fleet.agents.find_by_id(agent_id).await {
        let is_platform = resolve_default_edge_agent(state)
            .await
            .ok()
            .flatten()
            .is_some_and(|def| {
                is_platform_forwarding_edge_pure(
                    &agent,
                    def.tenant_id,
                    &state.settings.public_ingress.default_edge_name,
                    &state.core.platform_admins,
                )
            });
        is_platform
            || is_ingress_capable_edge(&agent, &state.settings.public_ingress.default_edge_name)
    } else {
        false
    };
    if !should_push {
        return;
    }
    push_single_edge_map_local(state, agent_id).await;
}

/// Record `edge_agent_id`'s latest active-connection gauge for `route_id`,
/// prune gauges older than `ttl`, and return the live sum across all forwarding
/// edges serving `route_id` so an idle regional edge never clobbers another
/// active edge's connection count.
pub fn record_and_sum_edge_active_connections(
    gauges: &DashMap<(ObjectId, ObjectId), (u32, Instant)>,
    route_id: ObjectId,
    edge_agent_id: ObjectId,
    active_connections: u32,
    now: Instant,
    ttl: Duration,
) -> u32 {
    gauges.insert((route_id, edge_agent_id), (active_connections, now));
    let mut total = 0u32;
    let mut stale_keys = Vec::new();
    for entry in gauges.iter() {
        let (count, updated_at) = *entry.value();
        if now.saturating_duration_since(updated_at) > ttl {
            stale_keys.push(*entry.key());
        } else if entry.key().0 == route_id {
            total = total.saturating_add(count);
        }
    }
    for key in stale_keys {
        gauges.remove(&key);
    }
    total
}

/// Ingest batched traffic telemetry from an Edge Ingress node.
/// Strictly verifies `route.edge_agent_id == caller_agent_id` (same tenant) OR
/// that the route belongs to the platform forwarding pool and `caller_agent_id`
/// is a valid platform forwarding edge, so no other agent can forge telemetry.
pub async fn handle_telemetry(
    state: &NetworkState,
    caller_agent_id: ObjectId,
    reports: Vec<PublicIngressTelemetryDelta>,
) {
    let default_edge = resolve_default_edge_agent(state).await.ok().flatten();
    let default_edge_id = default_edge.as_ref().and_then(|a| a.id);
    let caller_agent = state.fleet.agents.find_by_id(caller_agent_id).await.ok();
    let caller_is_platform_edge = match (&default_edge, &caller_agent) {
        (Some(def), Some(agent)) => is_platform_forwarding_edge_pure(
            agent,
            def.tenant_id,
            &state.settings.public_ingress.default_edge_name,
            &state.core.platform_admins,
        ),
        _ => false,
    };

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
        let authorized = (caller_is_platform_edge && default_edge_id == Some(route.edge_agent_id))
            || (route.edge_agent_id == caller_agent_id
                && caller_agent.as_ref().is_some_and(|a| {
                    a.tenant_id == route.tenant_id && is_permanent_trusted_agent(a)
                }));
        if !authorized {
            warn!(
                caller = %caller_agent_id,
                expected_edge = %route.edge_agent_id,
                route_id = %delta.route_id,
                "rejected public ingress telemetry from non-owning agent"
            );
            continue;
        }
        let aggregated_active = record_and_sum_edge_active_connections(
            &state.public_ingress_edge_active_conns,
            delta.route_id,
            caller_agent_id,
            delta.active_connections,
            Instant::now(),
            EDGE_ACTIVE_CONNS_TTL,
        );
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
                aggregated_active,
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
            allowed_user_ids: Vec::new(),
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
            tid,
            "aG1hYy1rZXk=".into(),
            99,
            &[route],
            &services_by_id,
            vec!["s.itachi.fans".into(), "hk.s.itachi.fans".into()],
            2083,
            Some("https://www.itachi.fans/meshharbor/api/public-ingress/account-handoff".into()),
        );
        match msg {
            ServerMsg::PublicIngressMap {
                revision,
                hmac_key_b64,
                routes,
                domain_suffixes,
                public_port,
                account_handoff_url,
            } => {
                assert_eq!(revision, 99);
                assert_eq!(hmac_key_b64, "aG1hYy1rZXk=");
                assert_eq!(domain_suffixes, vec!["s.itachi.fans", "hk.s.itachi.fans"]);
                assert_eq!(public_port, 2083);
                assert_eq!(
                    account_handoff_url.as_deref(),
                    Some("https://www.itachi.fans/meshharbor/api/public-ingress/account-handoff")
                );
                assert_eq!(routes.len(), 1);
                assert_eq!(routes[0].vip_v4, "100.65.72.41");
                assert_eq!(routes[0].listen_port, 8888);
                assert_eq!(routes[0].access_mode, IngressAccessModeWire::Password);
                assert_eq!(routes[0].password_hash.as_deref(), Some(pw_hash.as_str()));
                assert!(!routes[0].cross_tenant);
            }
            other => panic!("unexpected msg: {other:?}"),
        }
    }

    #[test]
    fn platform_pool_fanout_cross_tenant_flag_and_shared_hmac_key() {
        let now = now_ms_truncated();
        let platform_tid = ObjectId::new();
        let tenant_b = ObjectId::new();
        let uid = ObjectId::new();

        let admin_uid = ObjectId::new();
        let platform_admins = HashSet::from([admin_uid]);

        let mut default_edge = mk_agent("isvoro-hk", OsKind::Linux);
        default_edge.tenant_id = platform_tid;
        default_edge.owner_user_id = admin_uid;
        let def_id = default_edge.id.unwrap();

        let mut hijacked_edge = mk_agent("isvoro-hk", OsKind::Linux);
        hijacked_edge.tenant_id = platform_tid;
        // Owned by a non-admin user: MUST NOT match platform default edge!

        let mut regional_edge = mk_agent("edge-jp", OsKind::Linux);
        regional_edge.tenant_id = platform_tid;
        regional_edge.peer_relay_policy.serve = true;
        let jp_id = regional_edge.id.unwrap();

        let mut byo_edge = mk_agent("tenant-b-vps", OsKind::Linux);
        byo_edge.tenant_id = tenant_b;
        byo_edge.peer_relay_policy.serve = true;
        let byo_id = byo_edge.id.unwrap();

        let mut guest_relay = mk_agent("guest-node", OsKind::Linux);
        guest_relay.tenant_id = platform_tid;
        guest_relay.peer_relay_policy.serve = true;
        guest_relay.is_guest = true;

        let mut contained_relay = mk_agent("ro-node", OsKind::Linux);
        contained_relay.tenant_id = platform_tid;
        contained_relay.peer_relay_policy.serve = true;
        contained_relay.external_contained = true;

        assert!(is_platform_default_edge_pure(&default_edge, "isvoro-hk", &platform_admins));
        assert!(!is_platform_default_edge_pure(&hijacked_edge, "isvoro-hk", &platform_admins));
        assert!(!is_platform_default_edge_pure(&default_edge, "isvoro-hk", &HashSet::new()));
        assert!(is_platform_forwarding_edge_pure(&default_edge, platform_tid, "isvoro-hk", &platform_admins));
        assert!(!is_platform_forwarding_edge_pure(&hijacked_edge, platform_tid, "isvoro-hk", &platform_admins));
        assert!(is_platform_forwarding_edge_pure(&regional_edge, platform_tid, "isvoro-hk", &platform_admins));
        assert!(!is_platform_forwarding_edge_pure(&byo_edge, platform_tid, "isvoro-hk", &platform_admins));
        assert!(!is_platform_forwarding_edge_pure(&guest_relay, platform_tid, "isvoro-hk", &platform_admins));
        assert!(!is_platform_forwarding_edge_pure(&contained_relay, platform_tid, "isvoro-hk", &platform_admins));

        // Shared pool HMAC key: both default_edge and regional_edge derive from def_id,
        // while tenant BYO edge derives from its own byo_id.
        let key_def = derive_edge_hmac_key("secret", effective_hmac_edge_id_pure(def_id, true, Some(def_id)));
        let key_jp = derive_edge_hmac_key("secret", effective_hmac_edge_id_pure(jp_id, true, Some(def_id)));
        let key_byo = derive_edge_hmac_key("secret", effective_hmac_edge_id_pure(byo_id, false, Some(def_id)));
        assert_eq!(key_def, key_jp, "platform forwarding edges must share pool HMAC key");
        assert_ne!(key_def, key_byo, "BYO tenant edge must keep distinct HMAC key");

        let mk_route = |tid: ObjectId, edge_id: ObjectId, slug: &str, enabled: bool, expired: bool| {
            PublicIngressRoute {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                service_id: ObjectId::new(),
                display_name: slug.into(),
                slug: slug.into(),
                custom_domain: None,
                edge_agent_id: edge_id,
                edge_node_id: ObjectId::new(),
                upstream_scheme: UpstreamScheme::Http,
                strip_prefix: true,
                access_mode: IngressAccessMode::Public,
                password_hash: None,
                allowed_user_ids: Vec::new(),
                ip_allowlist: Vec::new(),
                rate_limit_rpm: 600,
                enabled,
                expires_at: expired.then(|| now - chrono::Duration::seconds(10)),
                requests_total: 0,
                bytes_in: 0,
                bytes_out: 0,
                active_connections: 0,
                last_access_at: None,
                revision: 1,
                created_by: uid,
                created_at: now,
                updated_at: now,
            }
        };

        let r_platform_same = mk_route(platform_tid, def_id, "admin-app", true, false);
        let r_tenant_b_pool = mk_route(tenant_b, def_id, "tenant-b-app", true, false);
        let r_disabled = mk_route(tenant_b, def_id, "paused-app", false, false);
        let r_expired = mk_route(tenant_b, def_id, "expired-app", true, true);
        let r_jp_explicit = mk_route(platform_tid, jp_id, "jp-only", true, false);
        let r_byo_own = mk_route(tenant_b, byo_id, "byo-own", true, false);
        let r_byo_cross_forged = mk_route(platform_tid, byo_id, "byo-leak", true, false);

        let pool_routes = vec![
            r_platform_same.clone(),
            r_tenant_b_pool.clone(),
            r_disabled,
            r_expired,
        ];
        // Regional platform edge gets active pool routes across all tenants + own explicit routes.
        let jp_selected = select_routes_for_edge_pure(
            &regional_edge,
            true,
            Some(def_id),
            &pool_routes,
            &[r_jp_explicit.clone()],
            now,
        );
        let jp_slugs: Vec<&str> = jp_selected.iter().map(|r| r.slug.as_str()).collect();
        assert_eq!(jp_slugs, vec!["admin-app", "tenant-b-app", "jp-only"]);

        // Compile map for regional_edge: tenant_b route MUST have cross_tenant = true,
        // platform_tid routes MUST have cross_tenant = false.
        let svcs: Vec<OverlayService> = jp_selected
            .iter()
            .map(|r| OverlayService {
                id: Some(r.service_id),
                tenant_id: r.tenant_id,
                network_id: ObjectId::new(),
                name: format!("ing-{}", r.slug),
                vip_v4: "100.65.0.10".into(),
                listen_port: 8080,
                proto: ServiceProto::Tcp,
                backends: Vec::new(),
                revision: 1,
                ingress_managed: true,
                created_at: now,
                updated_at: now,
            })
            .collect();
        let svcs_by_id: HashMap<ObjectId, &OverlayService> =
            svcs.iter().map(|s| (s.id.unwrap(), s)).collect();
        let map = compile_public_ingress_map_pure(
            regional_edge.tenant_id,
            BASE64.encode(key_jp),
            10,
            &jp_selected,
            &svcs_by_id,
            vec!["s.itachi.fans".into()],
            2083,
            Some("https://www.itachi.fans/meshharbor/api/public-ingress/account-handoff".into()),
        );
        match map {
            ServerMsg::PublicIngressMap { routes, .. } => {
                assert_eq!(routes.len(), 3);
                let by_slug: HashMap<&str, bool> = routes
                    .iter()
                    .map(|r| (r.slug.as_str(), r.cross_tenant))
                    .collect();
                assert_eq!(by_slug["admin-app"], false);
                assert_eq!(by_slug["tenant-b-app"], true);
                assert_eq!(by_slug["jp-only"], false);
            }
            other => panic!("unexpected msg: {other:?}"),
        }

        // BYO tenant edge MUST see ONLY its own tenant's routes bound to byo_id (zero cross-tenant).
        let byo_selected = select_routes_for_edge_pure(
            &byo_edge,
            false,
            Some(def_id),
            &pool_routes,
            &[r_byo_own, r_byo_cross_forged],
            now,
        );
        assert_eq!(byo_selected.len(), 1);
        assert_eq!(byo_selected[0].slug, "byo-own");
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
            allowed_user_ids: Vec::new(),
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
            tid_ok,
            "aG1hYy1rZXk=".into(),
            Vec::new(),
            2083,
            None,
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

    #[test]
    fn multi_edge_active_connections_aggregate_and_expire_cleanly() {
        let gauges: DashMap<(ObjectId, ObjectId), (u32, Instant)> = DashMap::new();
        let route_a = ObjectId::new();
        let route_b = ObjectId::new();
        let edge_hk = ObjectId::new();
        let edge_cn = ObjectId::new();
        let edge_us = ObjectId::new();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(120);

        // Edge HK reports 5 active connections on route A.
        assert_eq!(
            record_and_sum_edge_active_connections(&gauges, route_a, edge_hk, 5, t0, ttl),
            5
        );
        // Idle Edge CN reports 0 -> MUST NOT clobber HK's 5!
        assert_eq!(
            record_and_sum_edge_active_connections(
                &gauges,
                route_a,
                edge_cn,
                0,
                t0 + Duration::from_secs(10),
                ttl,
            ),
            5
        );
        // Edge US reports 3 on route A and 7 on route B (independent routes).
        assert_eq!(
            record_and_sum_edge_active_connections(
                &gauges,
                route_a,
                edge_us,
                3,
                t0 + Duration::from_secs(20),
                ttl,
            ),
            8
        );
        assert_eq!(
            record_and_sum_edge_active_connections(
                &gauges,
                route_b,
                edge_us,
                7,
                t0 + Duration::from_secs(20),
                ttl,
            ),
            7
        );
        // After 125s, HK's entry (>120s stale) is pruned while US/CN stay live.
        assert_eq!(
            record_and_sum_edge_active_connections(
                &gauges,
                route_a,
                edge_cn,
                2,
                t0 + Duration::from_secs(125),
                ttl,
            ),
            5
        );
        assert!(!gauges.contains_key(&(route_a, edge_hk)));
    }
}
