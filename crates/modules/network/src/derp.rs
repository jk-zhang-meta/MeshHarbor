// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! `/derp` — a pubkey-addressed WebSocket relay for the both-UDP-blocked
//! overlay carrier tier (NAT-traversal Phase D, DERP).
//!
//! # Why this exists
//!
//! The overlay carrier cascade (LAN-direct → public-direct → srflx-punch →
//! single-relay) covers every peer pair EXCEPT one: two nodes that are BOTH on
//! all-UDP-blocked networks (a strict corp firewall that permits only
//! TCP/TLS-443). Single-relay provably can't serve them — exactly one side must
//! be the raw-UDP dialer, and neither has UDP. DERP breaks the deadlock because
//! **both peers dial OUT** over TCP/TLS-443 to this rendezvous relay: no UDP, no
//! inbound-reachable allocation, no TURN permission model. It's Tailscale's
//! DERP, scoped to a single overlay network.
//!
//! # What the relay does
//!
//! It is a dumb, opaque, pubkey-keyed forwarder. A node opens ONE `/derp` WSS,
//! sends its 32-byte WireGuard public key as the first (registration) frame,
//! then exchanges binary data frames of the form `[dst_pubkey(32) || payload]`.
//! The relay rewrites the prefix to the SENDER's pubkey and delivers
//! `[src_pubkey(32) || payload]` to the destination — but ONLY to a peer
//! registered in the **same overlay network** (hard tenant/network isolation,
//! the same scope the netmap fan-out enforces). The payload is opaque WG
//! ciphertext; the relay never inspects or decrypts it — WireGuard is
//! end-to-end between the two nodes.
//!
//! # Security
//!
//! - **Auth**: the agent JWT, same audience as `/ws?role=agent`
//!   (`verify_agent_token`). The DB is authoritative for the agent's tenant, so
//!   a forged tenant claim can't widen scope.
//! - **Registration authz**: a node may only register a pubkey that matches its
//!   OWN `overlay_nodes.wg_public_key` — it can't claim a peer's key to
//!   intercept that peer's frames.
//! - **Network scoping**: a frame is delivered only to a pubkey registered in
//!   the sender's own network. The `(network_id, pubkey)` registry key makes a
//!   cross-network delivery structurally impossible.
//!
//! Placement (v1): on the `meshharbor2` API pods (hostNetwork, :443), behind the
//! dedicated `/derp` nginx `location`. The registry is in-memory on a
//! single-replica Recreate deployment, so a web deploy severs all DERP links
//! (they rebuild via the carrier `dead` latch) and it can't scale past one
//! replica — fine for the handful of corp pairs this tier serves.
use crate::NetworkState;
use crate::derp_acl::DerpAclCache;
use crate::overlay::{NodeIdentity, current_node_fresh};
use axum::{
    extract::{
        Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use meshharbor_core::control_cache::RevocationEvent;
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::AgentStatus;
use meshharbor_services::dao::stats::{Meter, UsageIncrementInput};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use meshharbor_core::ws::upgrade::WsParams;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{info, warn};

// FR-69 P7a — the registry's key and map types moved to the network module
// with the overlay engine that addresses them; re-exported under their old
// names so every path in this crate reads as before.
pub use crate::derp_types::{DerpCancelRegistry, DerpKey, DerpPubKey, DerpRegistry};
/// Per-connection outbound queue depth. Bounded so a slow or hostile consumer
/// can't grow the relay's memory without bound; on overflow we DROP the frame
/// (WG/QUIC are loss-tolerant — a dropped carrier datagram just retransmits).
const DERP_SEND_QUEUE: usize = 256;
/// Max DERP frame = `[pubkey(32) || WG-carrier datagram]`. The carrier datagram
/// stays ≤ the overlay MTU (~1280–1420) + WG overhead; 2 KiB matches the relay
/// carrier's `MAX_DATAGRAM` with headroom for the 32-byte pubkey prefix and is
/// comfortably ≥ `mtu + WG_OVERHEAD + 32`.
const DERP_MAX_FRAME: usize = 2048;
/// Server→client keepalive Ping cadence on every `/derp` connection. Must sit
/// WELL inside the shortest idle timeout on the path — HAProxy fronts the
/// pods with `timeout client/server 300s` and NO `timeout tunnel`, so an
/// idle standby link dies at 300 s without this (field 2026-08-16: the
/// synchronized 21:55:37Z disconnect wave one idle window after post-roll
/// traffic settled). 30 s matches the control-WS keepalive convention and
/// gives 10× headroom.
const DERP_KEEPALIVE: Duration = Duration::from_secs(30);
/// Lifetime counters for the two forward-path drop classes. A missing dst is
/// byte-identical to peer-offline from the sender's side, so the count is the
/// ONLY server-side evidence of a one-way DERP pair (the split-brain class).
static DERP_MISS_TOTAL: AtomicU64 = AtomicU64::new(0);
static DERP_FULL_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Per-(network, dst) pacing for the drop evidence lines — WG retries at
/// handshake rate (~every 5 s per pair), so an unpaced log would emit
/// hundreds of identical lines per dead pair per minute.
static MISS_LOG_AT: LazyLock<DashMap<DerpKey, Instant>> = LazyLock::new(DashMap::new);
static FULL_LOG_AT: LazyLock<DashMap<DerpKey, Instant>> = LazyLock::new(DashMap::new);
/// Frames dropped because their network had no relay table in this process
/// (#18/#21 load-before-serve). Nonzero after boot means a registration path
/// skipped `derp_acl::ensure_built`, or a table was removed under live nodes.
static DERP_NO_TABLE_TOTAL: AtomicU64 = AtomicU64::new(0);
/// FR-124 — how long a zone-refused registration is held open before the
/// close (see `handle_derp_socket`).
const ZONE_REFUSAL_HOLD: Duration = Duration::from_secs(60);
static NO_TABLE_LOG_AT: LazyLock<DashMap<DerpKey, Instant>> = LazyLock::new(DashMap::new);
/// R4 — tunnel-leg shaping. The `quic-derp-v1` tunnel flavor multiplexes
/// QUIC over this relay, and unlike the WG floor traffic the plane was
/// sized for, a tunnel can be an elephant flow (a git clone). Per
/// (network, src) token bucket, applied ONLY to tunnel-class payloads
/// (non-WG/non-disco first bytes — the same classifier both mux ends use);
/// WG + disco frames are never shaped. ~3 Mbit/s sustained with a 1 MiB
/// burst: the leg is a last resort whose job is "usable", not "fast", and
/// a modest cap keeps the floor honest for every other tenant on the pod.
static DERP_TUNNEL_SHAPED_TOTAL: AtomicU64 = AtomicU64::new(0);
static TUNNEL_SHAPE_LOG_AT: LazyLock<DashMap<DerpKey, Instant>> = LazyLock::new(DashMap::new);
static TUNNEL_BUCKETS: LazyLock<DashMap<DerpKey, std::sync::Mutex<(f64, Instant)>>> =
    LazyLock::new(DashMap::new);
const TUNNEL_RATE_BYTES_PER_SEC: f64 = 375_000.0; // ~3 Mbit/s sustained
const TUNNEL_BURST_BYTES: f64 = 1_048_576.0; // 1 MiB burst
/// FR-115 P4a — bulk frames dropped by the relay allowance (an org past its
/// plan's monthly relay, `crate::relay_allowance`), and their paced log.
static DERP_ALLOWANCE_SHAPED_TOTAL: AtomicU64 = AtomicU64::new(0);
static ALLOWANCE_LOG_AT: LazyLock<DashMap<DerpKey, Instant>> = LazyLock::new(DashMap::new);
/// Debit `len` bytes from the (network, src) tunnel bucket; `false` = over
/// budget, drop the frame (QUIC retransmits under its congestion control,
/// which converges onto the sustained rate).
fn tunnel_budget_permits(network_id: ObjectId, src: &DerpPubKey, len: usize) -> bool {
    let entry = TUNNEL_BUCKETS
        .entry((network_id, *src))
        .or_insert_with(|| std::sync::Mutex::new((TUNNEL_BURST_BYTES, Instant::now())));
    let mut bucket = entry.lock().unwrap();
    let now = Instant::now();
    let refill = now.duration_since(bucket.1).as_secs_f64() * TUNNEL_RATE_BYTES_PER_SEC;
    bucket.0 = (bucket.0 + refill).min(TUNNEL_BURST_BYTES);
    bucket.1 = now;
    if bucket.0 >= len as f64 {
        bucket.0 -= len as f64;
        true
    } else {
        false
    }
}
// ── FR-20 collection point A — per-network relayed bytes ─────────────
//
// Accumulated lock-free on the forward path and drained by
// `spawn_derp_usage_flush` every `USAGE_FLUSH`. Keyed by NETWORK because that
// is what `forward_frame` holds; the flusher resolves network → tenant, which
// is a query it can afford and the hot path cannot.
static DERP_NETWORK_BYTES: LazyLock<DashMap<ObjectId, AtomicU64>> = LazyLock::new(DashMap::new);
const USAGE_FLUSH: Duration = Duration::from_secs(60);
/// Add `n` relayed bytes for `network_id`.
///
/// Steady state is a DashMap `get` (hash + shard read-lock) followed by one
/// relaxed atomic add — the lookup dominates, not the atomic. Measured by
/// `bench_add_network_bytes_cost` below; see FR-20 for the numbers and what
/// they mean against the fleet's real frame rate.
fn add_network_bytes(network_id: ObjectId, n: u64) {
    if let Some(c) = DERP_NETWORK_BYTES.get(&network_id) {
        c.fetch_add(n, Ordering::Relaxed);
        return;
    }
    // First frame for this network on this pod. `or_insert` races benignly —
    // whichever writer lands second adds onto the winner's counter.
    DERP_NETWORK_BYTES
        .entry(network_id)
        .or_insert_with(|| AtomicU64::new(0))
        .fetch_add(n, Ordering::Relaxed);
}
/// Take and zero every network's accumulated bytes.
///
/// `swap(0)` rather than remove-and-reinsert: a frame arriving mid-drain lands
/// on the live counter and is carried into the NEXT bucket instead of being
/// lost to a removed entry.
fn drain_network_bytes() -> Vec<(ObjectId, u64)> {
    DERP_NETWORK_BYTES
        .iter()
        .filter_map(|e| {
            let n = e.value().swap(0, Ordering::Relaxed);
            (n > 0).then(|| (*e.key(), n))
        })
        .collect()
}
/// Metadata tracked per live `/derp` socket on this pod for the single
/// process-wide 5s batched DERP reconciler ([`spawn_derp_reconciler`]).
#[derive(Clone)]
pub struct DerpSessionMeta {
    pub tenant_id: ObjectId,
    pub network_id: ObjectId,
    pub node_id: ObjectId,
    pub agent_id: ObjectId,
    pub owner_user_id: ObjectId,
    pub pubkey: DerpPubKey,
    pub pubkey_b64: String,
    pub key_epoch: u32,
    pub token_gen: u32,
    pub cancel: Arc<tokio::sync::Notify>,
}

fn refusal_reason_for_facts(deleted: bool, status: AgentStatus) -> Option<&'static str> {
    if deleted {
        Some("agent has been deleted")
    } else if matches!(status, AgentStatus::Quarantined) {
        Some("agent is quarantined")
    } else {
        None
    }
}

/// Single process-wide 5s batched DERP reconciler (replaces per-socket DB
/// watchdogs). Checks zone refusal in RAM, then executes at most 1 batched
/// `OverlayNodeDao::check_active_keys_batch` query and 1 batched
/// `AgentDao::find_admission_facts_batch` query for ALL live DERP sockets on
/// this pod (0 QPS when idle). Transient DB blips/timeouts fail open so a
/// momentary database hiccup never mass-evicts a healthy fleet.
pub fn spawn_derp_reconciler(state: NetworkState) {
    tokio::spawn(async move {
        let interval =
            meshharbor_core::admission::admission_watchdog_interval(&state.settings.app.environment)
                .min(Duration::from_secs(5));
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick so boot-time sessions settle.
        tick.tick().await;
        loop {
            tick.tick().await;
            let sessions: Vec<DerpSessionMeta> = state
                .derp_sessions
                .iter()
                .map(|entry| entry.value().clone())
                .collect();
            if sessions.is_empty() {
                continue;
            }

            // 1. RAM-only zone refusal sweep (0 DB).
            let mut surviving = Vec::with_capacity(sessions.len());
            for session in sessions {
                let refused = state
                    .derp_acl
                    .get(&session.network_id)
                    .is_some_and(|t| t.refuses_registration(&session.pubkey));
                if refused {
                    info!(
                        agent_id = %session.agent_id,
                        network_id = %session.network_id,
                        node_id = %session.node_id,
                        "derp reconciler: closing — zone change keeps device on in-zone relays"
                    );
                    state
                        .derp_registry
                        .remove(&(session.network_id, session.pubkey));
                    session.cancel.notify_one();
                } else {
                    surviving.push(session);
                }
            }
            if surviving.is_empty() {
                continue;
            }

            // 2. Single batched active-key check across all live DERP sockets.
            let key_checks: Vec<(ObjectId, String)> = surviving
                .iter()
                .map(|s| (s.node_id, s.pubkey_b64.clone()))
                .collect();
            let mut after_keys = Vec::with_capacity(surviving.len());
            match tokio::time::timeout(
                Duration::from_secs(3),
                state.overlay_nodes.check_active_keys_batch(&key_checks),
            )
            .await
            {
                Ok(Ok(valid_keys)) => {
                    let now = now_ms_truncated();
                    for session in surviving {
                        if valid_keys.contains(&(session.node_id, session.pubkey_b64.clone())) {
                            after_keys.push(session);
                            continue;
                        }
                        // Preserve B4 expiry side-effects when a live DERP key expired.
                        if let Ok(current) = state.overlay_nodes.find_by_id(session.node_id).await
                            && current.deleted_at.is_none()
                            && current.wg_public_key == session.pubkey_b64
                            && !current.is_key_authorized_at(now)
                        {
                            let evicted = state
                                .overlay_nodes
                                .revoke_current_key(session.node_id, "expired")
                                .await
                                .unwrap_or(current);
                            super::overlay::enforce_node_key_revocation_or_expiry(&state, &evicted)
                                .await;
                            super::overlay::order_auto_key_rotate_if_needed(
                                &state, &evicted, "auto_ttl",
                            )
                            .await;
                        }
                        state
                            .derp_registry
                            .remove(&(session.network_id, session.pubkey));
                        session.cancel.notify_one();
                    }
                }
                Ok(Err(e)) => {
                    warn!(%e, count = surviving.len(), "derp reconciler: transient key batch error; retaining sockets");
                    after_keys = surviving;
                }
                Err(_) => {
                    warn!(
                        count = surviving.len(),
                        "derp reconciler: key batch timed out; retaining sockets"
                    );
                    after_keys = surviving;
                }
            }
            if after_keys.is_empty() {
                continue;
            }

            // 3. Single batched agent admission-facts check across all live DERP sockets.
            let mut unique_agents: Vec<ObjectId> = after_keys.iter().map(|s| s.agent_id).collect();
            unique_agents.sort_unstable();
            unique_agents.dedup();
            let mut after_agents = Vec::with_capacity(after_keys.len());
            match tokio::time::timeout(
                Duration::from_secs(3),
                state
                    .fleet
                    .agents
                    .find_admission_facts_batch(&unique_agents),
            )
            .await
            {
                Ok(Ok(rows)) => {
                    let by_id: std::collections::HashMap<ObjectId, _> =
                        rows.into_iter().map(|r| (r.id, r)).collect();
                    let gen_enforced = state.fleet.settings.rc.token_generation_check;
                    for mut session in after_keys {
                        let Some(facts) = by_id.get(&session.agent_id) else {
                            // Authoritatively reaped / gone.
                            info!(agent_id = %session.agent_id, "derp reconciler: agent row gone; closing");
                            state
                                .derp_registry
                                .remove(&(session.network_id, session.pubkey));
                            session.cancel.notify_one();
                            continue;
                        };
                        state
                            .core
                            .control_cache
                            .agent_admission
                            .put_direct(session.agent_id, Some(facts.clone()));
                        if let Some(reason) =
                            refusal_reason_for_facts(facts.deleted_at.is_some(), facts.status)
                        {
                            info!(agent_id = %session.agent_id, reason, "derp reconciler: agent revoked; closing");
                            state
                                .derp_registry
                                .remove(&(session.network_id, session.pubkey));
                            session.cancel.notify_one();
                            continue;
                        }
                        if let Some(reason) = meshharbor_mod_fleet::auth_agent::generation_refusal(
                            session.token_gen,
                            facts.token_gen,
                            gen_enforced,
                        ) {
                            info!(agent_id = %session.agent_id, reason, "derp reconciler: agent token_gen superseded; closing");
                            state
                                .derp_registry
                                .remove(&(session.network_id, session.pubkey));
                            session.cancel.notify_one();
                            continue;
                        }
                        session.owner_user_id = facts.owner_user_id;
                        after_agents.push(session);
                    }
                }
                Ok(Err(e)) => {
                    warn!(%e, count = after_keys.len(), "derp reconciler: transient agent batch error; retaining sockets");
                    after_agents = after_keys;
                }
                Err(_) => {
                    warn!(
                        count = after_keys.len(),
                        "derp reconciler: agent batch timed out; retaining sockets"
                    );
                    after_agents = after_keys;
                }
            }

            // 4. Account-approval owner gate (deduplicated per unique owner, backed
            //    by `core.control_cache.user_admission`, fail-open on transient error).
            if state.settings.auth.account_approval.enabled && !after_agents.is_empty() {
                let mut unique_owners: Vec<ObjectId> =
                    after_agents.iter().map(|s| s.owner_user_id).collect();
                unique_owners.sort_unstable();
                unique_owners.dedup();
                let mut revoked_owners = std::collections::HashSet::new();
                for uid in unique_owners {
                    let result = tokio::time::timeout(
                        Duration::from_secs(3),
                        meshharbor_core::admission::authorize_user_id_watchdog(
                            &state.core,
                            uid,
                            None,
                        ),
                    )
                    .await;
                    if meshharbor_core::admission::is_authoritative_revocation(
                        &state.settings.auth.account_approval,
                        &result,
                    ) {
                        revoked_owners.insert(uid);
                    } else if let Ok(Err(e)) = result {
                        warn!(user_id = %uid, %e, "derp reconciler: owner admission transient error; retaining sockets");
                    } else if result.is_err() {
                        warn!(user_id = %uid, "derp reconciler: owner admission timed out; retaining sockets");
                    }
                }
                if !revoked_owners.is_empty() {
                    for session in after_agents {
                        if revoked_owners.contains(&session.owner_user_id) {
                            info!(
                                agent_id = %session.agent_id,
                                owner_user_id = %session.owner_user_id,
                                "derp reconciler: owner account admission revoked; closing"
                            );
                            state
                                .derp_registry
                                .remove(&(session.network_id, session.pubkey));
                            session.cancel.notify_one();
                        }
                    }
                }
            }
        }
    });
}

/// FR-20 P1 — drain the per-network byte counters into `stats_usage` every
const MAX_DERP_NETWORK_COUNTERS: usize = 16_384;

fn requeue_network_bytes(drained: Vec<(ObjectId, u64)>) {
    for (network_id, bytes) in drained {
        if bytes == 0 {
            continue;
        }
        if let Some(c) = DERP_NETWORK_BYTES.get(&network_id) {
            c.fetch_add(bytes, Ordering::Relaxed);
        } else if DERP_NETWORK_BYTES.len() < MAX_DERP_NETWORK_COUNTERS {
            DERP_NETWORK_BYTES
                .entry(network_id)
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

/// Flush accumulated per-network DERP byte counters once into `stats_usage`.
/// Called periodically every [`USAGE_FLUSH`] and once on graceful shutdown.
/// On transient DB lookup or write errors, re-credits drained counters back
/// into `DERP_NETWORK_BYTES` so usage is not silently dropped (`P1-10`).
pub async fn flush_derp_usage_once(state: &NetworkState) {
    if !state.settings.stats.enabled {
        return;
    }
    let drained = drain_network_bytes();
    if drained.is_empty() {
        return;
    }
    // ONE query for every network in this batch, not one per network:
    // the flusher runs while frames keep arriving, so its cost has to
    // stay flat in the number of active tenants.
    let ids: Vec<String> = drained.iter().map(|(id, _)| id.to_hex()).collect();
    let mut tenant_of: std::collections::HashMap<ObjectId, ObjectId> =
        std::collections::HashMap::new();
    let lookup: Result<Vec<(String, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT id, tenant_id FROM overlay_networks WHERE id = ANY($1::text[])",
    )
    .bind(&ids)
    .fetch_all(state.core.db.pool())
    .await;
    match lookup {
        Ok(rows) => {
            for (nid_s, tid_s) in rows {
                if let (Ok(nid), Ok(tid)) =
                    (ObjectId::parse_str(&nid_s), ObjectId::parse_str(&tid_s))
                {
                    tenant_of.insert(nid, tid);
                }
            }
        }
        Err(e) => {
            warn!(%e, batches = drained.len(), "fr-20: usage flush failed (network lookup failed); re-queuing bytes");
            requeue_network_bytes(drained);
            return;
        }
    }
    let now = now_ms_truncated().timestamp();
    let mut batch: Vec<UsageIncrementInput> = Vec::with_capacity(drained.len());
    let mut attributed: Vec<(ObjectId, u64)> = Vec::with_capacity(drained.len());
    let (mut written, mut unattributed) = (0u64, 0u64);
    for (network_id, bytes) in drained {
        let Some(tenant_id) = tenant_of.get(&network_id).copied() else {
            // The network row is gone (tenant deleted mid-bucket).
            // Counted and logged, never guessed at — an unattributed
            // byte must not become a wrongly-attributed one.
            unattributed += bytes;
            continue;
        };
        batch.push(UsageIncrementInput {
            tenant_id,
            meter: Meter::DerpBytes,
            unix: now,
            value: bytes as i64,
        });
        attributed.push((network_id, bytes));
        written += bytes;
    }
    if !batch.is_empty() {
        let Ok(_permit) = state.core.control_cache.telemetry_write_sem.acquire().await else {
            requeue_network_bytes(attributed);
            return;
        };
        // `batch_inc_usage` is a single atomic PostgreSQL UNNEST statement:
        // on Err the entire batch rolled back, so re-crediting is safe.
        if let Err(e) = state.stats.batch_inc_usage(&batch).await {
            warn!(%e, rows = batch.len(), "fr-20: usage batch write failed; re-queuing bytes");
            requeue_network_bytes(attributed);
            written = 0;
        }
    }
    if unattributed > 0 {
        warn!(
            unattributed_bytes = unattributed,
            "fr-20: relayed bytes could not be attributed to a tenant"
        );
    }
    if written > 0 {
        tracing::debug!(derp_bytes = written, "fr-20: usage flushed");
    }
}

/// [`USAGE_FLUSH`].
///
/// Runs on all pods. Each writes only the bytes IT relayed into the shared
/// deterministic bucket via PostgreSQL atomic `ON CONFLICT DO UPDATE` addition
/// under `core.control_cache.telemetry_write_sem`.
pub fn spawn_derp_usage_flush(state: NetworkState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(USAGE_FLUSH);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            flush_derp_usage_once(&state).await;
        }
    });
}
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(30);
/// First 8 hex chars of a pubkey — enough to correlate registration,
/// forward-drop, and client-side lines without dumping whole keys.
pub fn pk8(pk: &DerpPubKey) -> String {
    pk.iter().take(4).map(|b| format!("{b:02x}")).collect()
}
/// `true` once per [`DROP_LOG_INTERVAL`] per key — books the emission slot.
fn drop_log_due(map: &DashMap<DerpKey, Instant>, key: DerpKey) -> bool {
    // Opportunistic sweep so dead pairs don't accrete on a long-lived pod.
    if map.len() > 4096 {
        map.retain(|_, at| at.elapsed() < DROP_LOG_INTERVAL);
    }
    let due = map
        .get(&key)
        .map(|at| at.elapsed() >= DROP_LOG_INTERVAL)
        .unwrap_or(true);
    if due {
        map.insert(key, Instant::now());
    }
    due
}
/// Minute-cadence census of this pod's DERP registry: per-network entry
/// counts, plus the two lifetime drop counters. One greppable line per pod
/// per minute while anything is registered (and one final line on the
/// transition to empty) — the ground truth the split-brain diagnosis
/// compares against clients' "connected + registered" claims.
pub fn spawn_registry_census(state: &NetworkState) {
    let reg = state.derp_registry.clone();
    let pod = state.pod.pod_id.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_summary = String::new();
        loop {
            tick.tick().await;
            let mut per_net: std::collections::BTreeMap<String, usize> = Default::default();
            for e in reg.iter() {
                *per_net.entry(e.key().0.to_hex()).or_default() += 1;
            }
            let summary = per_net
                .iter()
                .map(|(n, c)| format!("{n}={c}"))
                .collect::<Vec<_>>()
                .join(" ");
            // Quiet only while empty AND already reported empty.
            if summary.is_empty() && last_summary.is_empty() {
                continue;
            }
            info!(
                %pod,
                entries = reg.len(),
                networks = per_net.len(),
                %summary,
                derp_miss_total = DERP_MISS_TOTAL.load(Ordering::Relaxed),
                derp_full_total = DERP_FULL_TOTAL.load(Ordering::Relaxed),
                derp_no_table_total = DERP_NO_TABLE_TOTAL.load(Ordering::Relaxed),
                "derp registry census"
            );
            last_summary = summary;
        }
    });
}
/// `GET /derp?token=<agent-jwt>` — upgrade to the DERP relay WS. Agent-only,
/// same audience as `/ws?role=agent`.
pub async fn derp_upgrade(
    State(state): State<NetworkState>,
    Query(params): Query<WsParams>,
    ws: WebSocketUpgrade,
) -> Response {
    // `WsParams::token` became optional when `/ws` learned to accept a browser
    // session cookie. DERP is agent-only — no cookie jar on this side, and a
    // browser must never be able to register as a relay node — so the token
    // stays REQUIRED here.
    let Some(token) = params.token.as_deref() else {
        return Response::builder()
            .status(401)
            .body("Unauthorized (derp)".into())
            .unwrap();
    };
    let claims = match state.auth.verify_agent_token(token) {
        Ok(c) => c,
        Err(_) => {
            return Response::builder()
                .status(401)
                .body("Unauthorized (derp)".into())
                .unwrap();
        }
    };
    // S6 — DERP relays are pod-local: two mesh peers only meet if their
    // /derp sockets land on the SAME pod, so the LB hashes on `tid` and
    // the server rejects a present-but-wrong claim.
    if let Some(t) = &params.tid
        && t != &claims.tenant_id
    {
        return Response::builder()
            .status(403)
            .body("tid does not match token tenant".into())
            .unwrap();
    }
    let agent_id = match ObjectId::parse_str(&claims.sub) {
        Ok(id) => id,
        Err(_) => {
            return Response::builder()
                .status(400)
                .body("Invalid agent ID".into())
                .unwrap();
        }
    };
    let tenant_id = match ObjectId::parse_str(&claims.tenant_id) {
        Ok(id) => id,
        Err(_) => {
            return Response::builder()
                .status(400)
                .body("Invalid tenant ID".into())
                .unwrap();
        }
    };
    // The agent's row is the revocation list — an agent token is valid for a
    // year, so its signature says nothing about whether we still accept the
    // device. DELETION was already covered here by accident: the cascade
    // tombstones the overlay node, and `current_node` below is live-scoped, so
    // a deleted agent found no node. QUARANTINE was not — it leaves the node
    // row alone, so a quarantined device kept relaying through DERP.
    //
    // Checked BEFORE the upgrade: refusing the handshake is a clean signal,
    // whereas accepting and then dropping looks like a network fault to a
    // client that marks its mux "up" on send.
    //
    // ANY, not live (#1821): the tombstone is what this read is for — a
    // removed device is refused with its REASON in the log, and the `Err` arm
    // keeps meaning "the row could not be read", which is a different fault.
    // Single projected admission-facts read (~140 B vs full Agent row),
    // deduplicating the pre-upgrade revocation + owner admission checks.
    let facts = match state
        .fleet
        .agents
        .find_admission_facts_in_tenant(tenant_id, agent_id)
        .await
    {
        Ok(facts) => {
            state
                .core
                .control_cache
                .agent_admission
                .put_direct(agent_id, Some(facts.clone()));
            if let Some(reason) =
                refusal_reason_for_facts(facts.deleted_at.is_some(), facts.status)
            {
                info!(%agent_id, %tenant_id, reason, "derp: REFUSED before upgrade");
                return Response::builder()
                    .status(401)
                    .body("Unauthorized (derp)".into())
                    .unwrap();
            }
            // FR-103 — a token minted before the device was removed.
            if let Some(reason) = meshharbor_mod_fleet::auth_agent::generation_refusal(
                claims.generation,
                facts.token_gen,
                state.fleet.settings.rc.token_generation_check,
            ) {
                info!(%agent_id, %tenant_id, reason, row_gen = facts.token_gen, "derp: REFUSED before upgrade");
                return Response::builder()
                    .status(401)
                    .body("Unauthorized (derp)".into())
                    .unwrap();
            }
            facts
        }
        Err(e) => {
            info!(%agent_id, %tenant_id, %e, "derp: REFUSED — agent row unavailable");
            return Response::builder()
                .status(401)
                .body("Unauthorized (derp)".into())
                .unwrap();
        }
    };
    if state.settings.auth.account_approval.enabled {
        let gate = tokio::time::timeout(
            Duration::from_secs(3),
            meshharbor_core::admission::authorize_user_id(&state.core, facts.owner_user_id, None),
        )
        .await;
        if !matches!(gate, Ok(Ok(()))) {
            return Response::builder()
                .status(403)
                .body("Device owner admission required".into())
                .unwrap();
        }
    }
    let owner_user_id = facts.owner_user_id;
    let token_gen = claims.generation;
    ws.max_message_size(meshharbor_core::ws::upgrade::MAX_WS_MESSAGE_BYTES)
        .max_frame_size(meshharbor_core::ws::upgrade::MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| {
            handle_derp_socket(state, socket, agent_id, owner_user_id, token_gen)
        })
}
/// Immediately evict a WireGuard public key from the local DERP registry and
/// notify its active socket loop (`derp_cancels`) to close.
pub fn evict_pubkey(state: &NetworkState, network_id: ObjectId, wg_public_key_b64: &str) {
    if let Ok(bytes) = BASE64.decode(wg_public_key_b64)
        && let Ok(pk) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        state.derp_registry.remove(&(network_id, pk));
        if let Some(cancel) = state.derp_cancels.get(&(network_id, pk)) {
            cancel.notify_one();
        }
    }
}

/// Drive one DERP connection: resolve the agent's node, validate its
/// registration pubkey, add it to the registry, then pump frames until the
/// socket closes.
async fn handle_derp_socket(
    state: NetworkState,
    socket: WebSocket,
    agent_id: ObjectId,
    owner_user_id: ObjectId,
    token_gen: u32,
) {
    // Subscribe BEFORE reading the registration frame so revocations landing
    // between HTTP upgrade and frame receipt are never missed.
    let mut rev_rx = state.core.control_cache.revocation_tx.subscribe();
    // Resolve this agent's overlay node → its network + its stored pubkey.
    // Refusals log at INFO: the client marks its mux "up" after merely
    // SENDING the registration frame, so a silent server-side refusal is a
    // both-ends-look-healthy dark window (the split-brain class).
    let node = match current_node_fresh(&state, NodeIdentity::Agent(agent_id)).await {
        Some(n) => n,
        None => {
            info!(%agent_id, "derp: registration REFUSED — no overlay node for agent; closing");
            return;
        }
    };
    let network_id = node.network_id;
    let node_hex = node
        .id
        .map(|i| i.to_hex())
        .unwrap_or_else(|| "-".to_string());
    let (mut ws_tx, mut ws_rx) = socket.split();
    // First frame MUST be the 32-byte registration pubkey, and it MUST equal
    // this node's own `wg_public_key` — a node can only register ITS OWN key,
    // never a peer's (which would let it intercept that peer's frames).
    let self_pubkey: DerpPubKey = match ws_rx.next().await {
        Some(Ok(Message::Binary(b))) if b.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b[..]);
            k
        }
        _ => {
            info!(%agent_id, node = %node_hex, "derp: registration REFUSED — bad or absent registration frame; closing");
            return;
        }
    };
    let Some(node_id) = node.id else {
        return;
    };
    let self_pubkey_b64 = BASE64.encode(self_pubkey);
    let admitted = state
        .overlay_nodes
        .accepts_current_key(node_id, &self_pubkey_b64, node.key_epoch)
        .await;
    if !matches!(admitted, Ok(true)) {
        warn!(
            %agent_id, %network_id, node = %node_hex,
            got = %pk8(&self_pubkey),
            stored = %node.wg_public_key.chars().take(8).collect::<String>(),
            "derp: registration REFUSED — pubkey != node's wg_public_key (stale node row or key rotation race)"
        );
        return;
    }
    // Recheck after the registration frame using the shared single-flight
    // `user_admission` cache (0 DB reads on warm hit; instant invalidation on
    // suspension/revocation): a client can delay that frame past an account
    // suspension which happened after the HTTP upgrade.
    if state.settings.auth.account_approval.enabled {
        let gate = tokio::time::timeout(
            Duration::from_secs(3),
            meshharbor_core::admission::authorize_user_id(&state.core, owner_user_id, None),
        )
        .await;
        if !matches!(gate, Ok(Ok(()))) {
            return;
        }
    }
    // Load before serve (#18/#21): no frame from this node is forwarded until
    // its network's DERP table exists in this process. After a restart the
    // cache is empty, and `forward_frame` drops on a missing table, so the
    // first registration of each network builds it here (single-flight,
    // bounded). On failure we refuse; the client's reconnect retries.
    if !crate::derp_acl::ensure_built(&state, node.tenant_id, network_id).await {
        info!(
            %agent_id, %network_id, node = %node_hex,
            "derp: registration DEFERRED — the network's relay table could not be built yet; closing so the client reconnects"
        );
        return;
    }
    // FR-124 — a zone is a boundary: a device whose strict zone does not hold
    // this relay holds no socket to it (its netmap offers no DERP tier, so an
    // honest client never dials; this is for one that does).
    let zone_refused = || {
        state
            .derp_acl
            .get(&network_id)
            .is_some_and(|t| t.refuses_registration(&self_pubkey))
    };
    if zone_refused() {
        info!(
            %agent_id, %network_id, node = %node_hex, pk = %pk8(&self_pubkey),
            "derp: registration REFUSED — this device's zone keeps it on relays inside the zone"
        );
        // Held before the close: a client that predates FR-124 resets its
        // backoff on every successful connect, so an immediate close would have
        // it redial once a second. Unregistered, nothing is forwarded to or
        // from it meanwhile.
        tokio::time::sleep(ZONE_REFUSAL_HOLD).await;
        return;
    }
    let key_epoch = node.key_epoch;
    let key: DerpKey = (network_id, self_pubkey);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(DERP_SEND_QUEUE);
    // Last-writer-wins on re-registration: a reconnect for the same pubkey
    // replaces the stale sender (corp middleboxes leave half-open TCP, so the
    // old entry would otherwise black-hole inbound frames). The old socket's
    // read loop keeps working as a SENDER until it notices its own close; only
    // inbound routing moves to the new connection.
    if state.derp_registry.insert(key, out_tx.clone()).is_some() {
        info!(
            %agent_id, %network_id, node = %node_hex, pk = %pk8(&self_pubkey),
            "derp: re-registration displaced a live socket (reconnect churn — old flow was still parked)"
        );
    }
    // C-5 — cancel handle (rehome + process-wide reconciler eviction) +
    // session metadata + directory record + convergence sweep.
    let cancel = Arc::new(tokio::sync::Notify::new());
    state.derp_cancels.insert(key, cancel.clone());
    state.derp_sessions.insert(
        key,
        DerpSessionMeta {
            tenant_id: node.tenant_id,
            network_id,
            node_id,
            agent_id,
            owner_user_id,
            pubkey: self_pubkey,
            pubkey_b64: self_pubkey_b64.clone(),
            key_epoch,
            token_gen,
            cancel: cancel.clone(),
        },
    );
    super::derp_cluster::on_derp_register(&state, network_id, &self_pubkey, agent_id).await;
    info!(%agent_id, %network_id, node = %node_hex, pk = %pk8(&self_pubkey), "derp: node registered");
    // Write task: drain outbound frames → WS binary, interleaved with a
    // server-side keepalive Ping. A DERP link whose pairs are all parked on
    // better carriers goes COMPLETELY quiet (it exists as standby), and
    // neither side pinged — so the HAProxy hop in front of the pods
    // (timeout client/server 300 s, no `timeout tunnel`) reaped every idle
    // link 5 minutes after its last frame. Field 2026-08-16 21:55:37Z: a
    // synchronized disconnect wave across BOTH pods + networks exactly one
    // idle window after the post-roll rebuild traffic settled, then 1-4 min
    // re-register gaps during which every frame toward the absent peer hit
    // `derp_miss_total` — the rolling one-way-DERP windows task #15 chased
    // as a split-brain. Pinging from the SERVER fixes every fleet version
    // at once (tungstenite clients auto-pong, which also refreshes the
    // client→server direction through the proxy).
    let mut write = tokio::spawn(async move {
        let mut ping = tokio::time::interval(DERP_KEEPALIVE);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                frame = out_rx.recv() => match frame {
                    Some(frame) => {
                        if ws_tx.send(Message::Binary(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                _ = ping.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });
    // Read loop: forward each data frame to its dst within THIS network,
    // reacting immediately to event-driven revocations (0 periodic DB QPS per
    // socket; the single process-wide 5s `spawn_derp_reconciler` covers
    // cross-pod / expiry / lagged revocations via batched PG queries).
    loop {
        tokio::select! {
            rev = rev_rx.recv() => match rev {
                Ok(RevocationEvent::OverlayKeyRevoked { tenant_id, node_id: nid })
                    if tenant_id == node.tenant_id && nid == node_id =>
                {
                    info!(%agent_id, %network_id, node = %node_hex, "derp: overlay key revoked; closing");
                    break;
                }
                Ok(RevocationEvent::AgentRevoked { tenant_id, agent_id: aid })
                    if tenant_id == node.tenant_id && aid == agent_id =>
                {
                    info!(%agent_id, %network_id, node = %node_hex, "derp: agent revoked; closing");
                    break;
                }
                Ok(RevocationEvent::UserRevoked { user_id })
                    if user_id == owner_user_id && state.settings.auth.account_approval.enabled =>
                {
                    let check = tokio::time::timeout(
                        Duration::from_secs(3),
                        meshharbor_core::admission::authorize_user_id(&state.core, owner_user_id, None),
                    )
                    .await;
                    if meshharbor_core::admission::is_authoritative_revocation(
                        &state.settings.auth.account_approval,
                        &check,
                    ) {
                        info!(%agent_id, %owner_user_id, "derp: owner account admission revoked; closing");
                        break;
                    }
                }
                Ok(RevocationEvent::TenantSecurityBumped { tenant_id })
                    if tenant_id == node.tenant_id =>
                {
                    if zone_refused() {
                        info!(%agent_id, %network_id, node = %node_hex, "derp: closing — zone change keeps device on in-zone relays");
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if zone_refused() {
                        info!(%agent_id, %network_id, node = %node_hex, "derp: closing after lag — zone refused");
                        break;
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
            },
            msg = ws_rx.next() => match msg {
                Some(Ok(Message::Binary(frame))) => {
                    forward_frame(
                        &state.derp_registry,
                        &state.derp_acl,
                        network_id,
                        &self_pubkey,
                        &frame[..],
                    );
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                // Ignore text / ping / pong (axum auto-pongs).
                Some(Ok(_)) => {}
            },
            // If the write task ends (peer's socket died on the write side),
            // stop reading too.
            _ = &mut write => break,
            // C-5 — cluster rehome or process-wide reconciler eviction.
            _ = cancel.notified() => {
                info!(%agent_id, %network_id, "derp: closing for cluster rehome or admission eviction");
                break;
            }
        }
    }
    // Stop outbound IO before directory persistence can block cleanup.
    write.abort();
    // Deregister — but ONLY if we're still the registered sender. A newer
    // reconnect (last-writer-wins) may have replaced us; we must not evict it.
    let removal_was_ours = state
        .derp_registry
        .remove_if(&key, |_, tx| tx.same_channel(&out_tx))
        .is_some();
    state
        .derp_sessions
        .remove_if(&key, |_, meta| Arc::ptr_eq(&meta.cancel, &cancel));
    super::derp_cluster::remove_cancel_if_ours(&state, &key, &cancel);
    if removal_was_ours {
        // C-5 — release the directory record (a displaced older socket
        // skips this: the record belongs to its replacement).
        super::derp_cluster::on_derp_teardown(&state, network_id, &self_pubkey).await;
    }
    write.abort();
    info!(%agent_id, %network_id, node = %node_hex, pk = %pk8(&self_pubkey), "derp: node disconnected");
}
/// Parse `[dst_pubkey(32) || payload]` sent by `src_pubkey`, and forward
/// `[src_pubkey(32) || payload]` to the destination — but ONLY to a peer
/// registered in the SAME `network_id` (hard scope). Silently drops on: a short
/// or oversized frame, an unknown dst (peer offline / not in this network), or a
/// full destination queue (the carrier is loss-tolerant).
///
/// **Overlay-ACL gated.** Beyond the `network_id` scope, a frame is dropped when
/// the tenant is ENFORCING and the ACL would not let `src_pubkey` see the
/// destination — otherwise a stale or modified client holding a denied peer's
/// key could relay straight around the netmap (an honest client never learns a
/// withheld key). The decision is a precomputed [`crate::derp_acl`] table read,
/// not a policy query: this is a synchronous per-datagram path. A MISSING table
/// drops the frame: every built network has an entry (open when nothing gates),
/// and registration builds it first — see that module.
fn forward_frame(
    registry: &DerpRegistry,
    acl: &DerpAclCache,
    network_id: ObjectId,
    src_pubkey: &DerpPubKey,
    frame: &[u8],
) {
    if frame.len() < 32 || frame.len() > DERP_MAX_FRAME {
        return;
    }
    let mut dst = [0u8; 32];
    dst.copy_from_slice(&frame[..32]);
    let payload = &frame[32..];
    // One lock-free lookup. Absent ⇒ DROP: the network has not been built in
    // this process (an ungated network carries an open table), so there is no
    // decision to apply yet — fail closed (#18/#21).
    match acl.get(&network_id) {
        None => {
            DERP_NO_TABLE_TOTAL.fetch_add(1, Ordering::Relaxed);
            if drop_log_due(&NO_TABLE_LOG_AT, (network_id, *src_pubkey)) {
                info!(
                    %network_id,
                    src = %pk8(src_pubkey),
                    "derp: dropped a frame — no relay table built for this network yet"
                );
            }
            return;
        }
        Some(table) if !table.permits(src_pubkey, &dst) => {
            // Rate-limited by the tenant's own churn, not per frame: a denied
            // pair retries on the WG handshake timer (~5 s), not per packet.
            info!(
                %network_id,
                src = %pk8(src_pubkey),
                dst = %pk8(&dst),
                "derp: dropped a frame the overlay ACL or business isolation denies"
            );
            return;
        }
        Some(_) => {}
    }
    // FR-115 P4a — the relay allowance. A network whose org is past its
    // plan's monthly relay has its BULK frames held to its rate; a WireGuard
    // handshake and disco always pass, so the floor still connects. While no
    // network is over, this is one relaxed atomic load.
    if let Some(rate) = crate::relay_allowance::rate_of(&network_id)
        && crate::relay_allowance::frame_is_bulk(payload)
        && !crate::relay_allowance::permits(network_id, frame.len(), rate)
    {
        let total = DERP_ALLOWANCE_SHAPED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
        if drop_log_due(&ALLOWANCE_LOG_AT, (network_id, *src_pubkey)) {
            info!(
                %network_id,
                src = %pk8(src_pubkey),
                rate_bytes_per_sec = rate,
                derp_allowance_shaped_total = total,
                "derp: bulk frame dropped by the relay allowance (the org is past its plan's monthly relay)"
            );
        }
        return;
    }
    // R4 — shape tunnel-class payloads (see the bucket's doc); WG + disco
    // frames pass untouched, and so does a bridged org-relay frame (FR-142):
    // it is WireGuard on its way to a zone gateway, not a QUIC tunnel.
    if !tunnel_core::transport::derp::payload_is_wg_or_disco(payload)
        && meshharbor_remote_control::derp_frame::org_bridge_inner(payload).is_none()
        && !tunnel_budget_permits(network_id, src_pubkey, frame.len())
    {
        let total = DERP_TUNNEL_SHAPED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
        if drop_log_due(&TUNNEL_SHAPE_LOG_AT, (network_id, *src_pubkey)) {
            info!(
                %network_id,
                src = %pk8(src_pubkey),
                derp_tunnel_shaped_total = total,
                "derp: tunnel-leg frame dropped by the rate shaper (over ~3 Mbit/s sustained)"
            );
        }
        return;
    }
    // Clone the sender out of the shard guard so we don't hold the DashMap lock
    // across the (non-blocking) try_send.
    let sender = match registry.get(&(network_id, dst)) {
        Some(r) => r.clone(),
        None => {
            // dst offline or not registered on THIS pod. Indistinguishable
            // from peer-offline at the sender, so this paced line + counter
            // is the only server-side evidence of a one-way DERP pair.
            let total = DERP_MISS_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
            if drop_log_due(&MISS_LOG_AT, (network_id, dst)) {
                info!(
                    %network_id,
                    src = %pk8(src_pubkey),
                    dst = %pk8(&dst),
                    derp_miss_total = total,
                    "derp: dropped a frame for an unregistered dst (peer offline, or registered on another pod/relay)"
                );
            }
            return;
        }
    };
    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(src_pubkey);
    out.extend_from_slice(payload);
    let out_len = out.len() as u64;
    // Bounded, non-blocking: drop on overflow (loss-tolerant carrier).
    if sender.try_send(out).is_err() {
        let total = DERP_FULL_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
        if drop_log_due(&FULL_LOG_AT, (network_id, dst)) {
            warn!(
                %network_id,
                src = %pk8(src_pubkey),
                dst = %pk8(&dst),
                derp_full_total = total,
                "derp: dropped a frame on a full destination queue (slow or half-open consumer)"
            );
        }
    } else {
        // FR-19 — the pod actually relayed `out_len` bytes for this pair over
        // the control plane. Counted only on a SUCCESSFUL enqueue: a dropped
        // frame is not carried, so it must not inflate the offload baseline.
        meshharbor_core::cluster::metrics::DERP_BYTES_RELAYED_TOTAL
            .fetch_add(out_len, Ordering::Relaxed);
        // FR-20 collection point A — the same bytes, attributed per network so
        // they can become a per-tenant cost bucket.
        //
        // ⚠ Counted at the SAME point and on the same condition as the line
        // above, deliberately: we bill only for what we actually carried. A
        // frame dropped by the shaper, the ACL, or a full queue costs us
        // nothing and must not appear on anyone's ledger.
        //
        // ⚠ One `fetch_add` and nothing else. This is the relay latency path —
        // FR-18 exists because of queueing here — so there is no Mongo write,
        // no allocation and no lock held across an await. The flusher
        // (`spawn_derp_usage_flush`) does the I/O on its own timer.
        add_network_bytes(network_id, out_len);
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// FR-115 P4a (AC7): over the relay allowance, a BULK frame past the
    /// bucket is dropped and billed nothing, while a WireGuard handshake on
    /// the same network still passes and is billed as carried. This is
    /// FR-20's rule, that only carried bytes are billed, applied to the new
    /// drop.
    #[test]
    fn the_allowance_holds_bulk_and_passes_the_handshake() {
        let _map = crate::relay_allowance::TEST_MAP_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let network = ObjectId::new();
        let (src, dst) = ([1u8; 32], [2u8; 32]);
        let registry: crate::derp_types::DerpRegistry = Arc::new(DashMap::new());
        let (tx, mut rx) = mpsc::channel(1024);
        registry.insert((network, dst), tx);
        let acl: DerpAclCache = Arc::new(DashMap::new());
        acl.insert(
            network,
            Arc::new(crate::derp_acl::DerpAllowTable::default()),
        );
        let frame = |head: [u8; 4], body: usize| {
            let mut f = dst.to_vec();
            f.extend_from_slice(&head);
            f.extend(std::iter::repeat_n(0u8, body));
            f
        };
        let bulk = frame([4, 0, 0, 0], 1200);
        let hello = frame([1, 0, 0, 0], 144);
        let billed = || {
            DERP_NETWORK_BYTES
                .get(&network)
                .map(|c| c.load(Ordering::Relaxed))
                .unwrap_or(0)
        };

        forward_frame(&registry, &acl, network, &src, &bulk);
        assert!(rx.try_recv().is_ok(), "inside the allowance, bulk passes");

        // Over, at 1 B/s: the bucket's 64 KiB minimum burst lets ~53 of
        // these through, and then holds.
        crate::relay_allowance::apply(std::collections::HashMap::from([(network, 1)]));
        let mut passed = 0;
        for _ in 0..200 {
            forward_frame(&registry, &acl, network, &src, &bulk);
            if rx.try_recv().is_ok() {
                passed += 1;
            }
        }
        assert!(
            (40..=60).contains(&passed),
            "the burst passes, then the bucket holds: {passed}"
        );
        let before = billed();
        forward_frame(&registry, &acl, network, &src, &bulk);
        assert!(rx.try_recv().is_err(), "past the bucket, bulk is dropped");
        assert_eq!(billed(), before, "a dropped frame is billed nothing");

        forward_frame(&registry, &acl, network, &src, &hello);
        assert!(rx.try_recv().is_ok(), "the handshake is never held back");
        assert_eq!(billed(), before + 32 + 148, "and it is billed as carried");
        crate::relay_allowance::apply(std::collections::HashMap::new());
    }
    /// FR-20 acceptance: *"measured DERP forward-path overhead is within noise
    /// of the pre-change baseline"*. `#[ignore]`d — it is a measurement, not a
    /// pass/fail assertion, and its numbers are machine-specific.
    ///
    /// ```text
    /// cargo test -p meshharbor-api --lib bench_add_network_bytes_cost \
    ///     -- --ignored --nocapture
    /// ```
    ///
    /// Shape chosen deliberately: every thread hammers the SAME network id.
    /// That is both the realistic case (one busy tenant is one network) and the
    /// worst one — a single DashMap shard and a single cache line contended by
    /// every forwarding task. Spreading across ids would flatter the result.
    #[test]
    #[ignore]
    fn bench_add_network_bytes_cost() {
        use std::time::Instant;
        const ITERS: u64 = 2_000_000;
        let threads: usize = std::thread::available_parallelism()
            .map(|n| n.get().min(8))
            .unwrap_or(4);
        let net = ObjectId::new();
        // Warm the entry so we measure the steady-state `get` path rather than
        // the once-per-network `entry().or_insert_with()` branch.
        add_network_bytes(net, 0);
        let run = |label: &str, f: &(dyn Fn() + Sync)| {
            let t0 = Instant::now();
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    sc.spawn(|| {
                        for _ in 0..ITERS {
                            f();
                        }
                    });
                }
            });
            let el = t0.elapsed();
            let ops = ITERS * threads as u64;
            let per = el.as_nanos() as f64 / ops as f64;
            println!("  {label:<26} {per:>7.2} ns/op   ({ops} ops on {threads} threads)");
            per
        };
        println!("add_network_bytes cost, {threads} threads on ONE network id:");
        // Floor: the atomic alone, with the lookup already done.
        let counter = AtomicU64::new(0);
        let floor = run("atomic add only", &|| {
            counter.fetch_add(1400, Ordering::Relaxed);
        });
        // The real hot path.
        let real = run("add_network_bytes", &|| add_network_bytes(net, 1400));
        println!(
            "  lookup overhead over the atomic: {:.2} ns/op",
            real - floor
        );
        // Grounding: the busiest minute this deployment has ever recorded was
        // 16.87 MB of DERP at ~1.4 KB/frame, i.e. ~200 frames/s fleet-wide.
        let frames_per_sec = 200.0;
        let core_pct = real * frames_per_sec / 1e9 * 100.0;
        println!("  at 200 frames/s (the busiest minute on record): {core_pct:.6}% of one core");
    }
    fn pk(byte: u8) -> DerpPubKey {
        [byte; 32]
    }
    fn frame(dst: &DerpPubKey, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(32 + payload.len());
        f.extend_from_slice(dst);
        f.extend_from_slice(payload);
        f
    }
    /// The given networks are BUILT and ungated: each carries the open table
    /// `derp_acl::rebuild` writes for an Off tenant, which is the pre-ACL
    /// behaviour the forwarding tests assert. (A network with no entry at all
    /// is "not built" and drops — see `a_network_with_no_table_relays_nothing`.)
    fn open_acl(nets: &[ObjectId]) -> DerpAclCache {
        let c: DerpAclCache = Arc::new(DashMap::new());
        for n in nets {
            c.insert(*n, Arc::new(crate::derp_acl::DerpAllowTable::default()));
        }
        c
    }
    /// A cache holding one network's table.
    fn acl_with(net: ObjectId, table: crate::derp_acl::DerpAllowTable) -> DerpAclCache {
        let c: DerpAclCache = Arc::new(DashMap::new());
        c.insert(net, Arc::new(table));
        c
    }
    /// #18/#21 load-before-serve: a network with NO table in this process (it
    /// was never built here, e.g. right after a restart) relays nothing and
    /// bills nothing — even between two registered nodes. Before 2026-11-11 a
    /// miss failed open, so an enforcing tenant's ACL and the cross-zone rule
    /// were both off on this tier until the next join or policy change.
    #[test]
    fn a_network_with_no_table_relays_nothing() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        let empty: DerpAclCache = Arc::new(DashMap::new());
        let before = DERP_NO_TABLE_TOTAL.load(Ordering::Relaxed);
        forward_frame(&reg, &empty, net, &a, &frame(&b, &[1, 2, 3]));
        assert!(
            b_rx.try_recv().is_err(),
            "an unbuilt network must not relay a frame"
        );
        assert_eq!(billed(net), 0, "and must not bill one");
        assert!(DERP_NO_TABLE_TOTAL.load(Ordering::Relaxed) > before);
        // Once the network is built (ungated ⇒ open table), the same frame passes.
        forward_frame(&reg, &open_acl(&[net]), net, &a, &frame(&b, &[1, 2, 3]));
        assert!(b_rx.try_recv().is_ok(), "a built, ungated network relays");
    }
    #[test]
    fn forwards_within_network_and_rewrites_src() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        // A → B with payload [1,2,3]; B should receive [A-pubkey || 1,2,3].
        forward_frame(&reg, &open_acl(&[net]), net, &a, &frame(&b, &[1, 2, 3]));
        let got = b_rx.try_recv().expect("B should receive the frame");
        assert_eq!(&got[..32], &a, "src prefix must be rewritten to the sender");
        assert_eq!(&got[32..], &[1, 2, 3]);
    }
    #[test]
    fn never_crosses_a_network_boundary() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let (net_a, net_b) = (ObjectId::new(), ObjectId::new());
        let (a, b) = (pk(0xAA), pk(0xBB));
        // Same pubkey B registered in BOTH networks with distinct channels.
        let (b_in_a_tx, mut b_in_a_rx) = mpsc::channel::<Vec<u8>>(8);
        let (b_in_b_tx, mut b_in_b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net_a, b), b_in_a_tx);
        reg.insert((net_b, b), b_in_b_tx);
        // A sends from net_a → only net_a's B receives; net_b's B never does.
        forward_frame(&reg, &open_acl(&[net_a]), net_a, &a, &frame(&b, &[9]));
        assert!(b_in_a_rx.try_recv().is_ok(), "same-network dst delivered");
        assert!(
            b_in_b_rx.try_recv().is_err(),
            "cross-network dst must NOT be delivered"
        );
    }
    #[test]
    fn unknown_dst_is_dropped_silently() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        // No registrations at all — forwarding must not panic.
        forward_frame(
            &reg,
            &open_acl(&[net]),
            net,
            &pk(0xAA),
            &frame(&pk(0xCC), &[1]),
        );
    }
    /// The bypass this gate closes: both ends are registered in the same
    /// network and hold each other's pubkeys, but the ACL denies the pair.
    #[test]
    fn enforcing_acl_drops_a_denied_pair_even_though_both_are_registered() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        // Table enforces and lists no A→B pair.
        let acl = acl_with(net, crate::derp_acl::DerpAllowTable::for_test(true, &[]));
        forward_frame(&reg, &acl, net, &a, &frame(&b, &[1, 2, 3]));
        assert!(
            b_rx.try_recv().is_err(),
            "a pair the overlay ACL denies must not relay through DERP"
        );
        // Same registry, same frame — permitted once the pair is allowed.
        let acl = acl_with(
            net,
            crate::derp_acl::DerpAllowTable::for_test(true, &[(a, b)]),
        );
        forward_frame(&reg, &acl, net, &a, &frame(&b, &[1, 2, 3]));
        assert!(b_rx.try_recv().is_ok(), "an allowed pair must still relay");
    }
    /// `warn` must never drop — the evidence-first cutover, mirroring the
    /// netmap shaping and the node-side reverse-path filter.
    #[test]
    fn warn_mode_acl_delivers_even_an_unlisted_pair() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        let acl = acl_with(net, crate::derp_acl::DerpAllowTable::for_test(false, &[]));
        forward_frame(&reg, &acl, net, &a, &frame(&b, &[7]));
        assert!(b_rx.try_recv().is_ok(), "warn mode must not drop");
    }
    #[test]
    fn short_frame_without_full_pubkey_is_dropped() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (dst_tx, mut dst_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, pk(0xBB)), dst_tx);
        // 10 bytes < 32 → no dst pubkey → dropped, nothing delivered.
        forward_frame(&reg, &open_acl(&[net]), net, &pk(0xAA), &[0u8; 10]);
        assert!(dst_rx.try_recv().is_err());
    }
    // ── FR-20: the billing invariant ────────────────────────────────────
    //
    // The ledger must count EXACTLY the bytes this pod carried — no more, and
    // nothing at all for a frame it dropped. That is pinned per DROP PATH
    // rather than once on the happy path, because every `return` in
    // `forward_frame` is a branch where the bytes cost us nothing: an edit
    // that hoisted `add_network_bytes` above one of them would bill a tenant
    // for traffic that never left the pod, and no existing test would notice.
    //
    // ⚠️ Reads the one network's counter directly instead of calling
    // `drain_network_bytes()`: the drain takes EVERY network and zeroes it, so
    // using it here would steal the counters of tests running in parallel in
    // this same binary. A fresh `ObjectId` per test keeps each case isolated.
    fn billed(net: ObjectId) -> u64 {
        DERP_NETWORK_BYTES
            .get(&net)
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }
    #[test]
    fn a_relayed_frame_bills_exactly_the_bytes_it_carried() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        forward_frame(&reg, &open_acl(&[net]), net, &a, &frame(&b, &[1, 2, 3]));
        assert!(b_rx.try_recv().is_ok(), "precondition: the frame relayed");
        // What goes on the wire is `src_pubkey || payload` — 32 + 3 — not the
        // inbound frame length. Billing the inbound length would double-count
        // the dst pubkey the pod strips off.
        assert_eq!(
            billed(net),
            35,
            "the ledger must bill the bytes actually sent (32 src + 3 payload)"
        );
    }
    #[test]
    fn two_relayed_frames_accumulate() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, _b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        forward_frame(&reg, &open_acl(&[net]), net, &a, &frame(&b, &[1, 2, 3]));
        forward_frame(&reg, &open_acl(&[net]), net, &a, &frame(&b, &[4, 5]));
        assert_eq!(billed(net), 35 + 34, "the bucket is additive across frames");
    }
    #[test]
    fn an_unregistered_dst_bills_nothing() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        // Nobody registered: the frame is dropped before it is ever built.
        forward_frame(
            &reg,
            &open_acl(&[net]),
            net,
            &pk(0xAA),
            &frame(&pk(0xBB), &[1, 2, 3]),
        );
        assert_eq!(
            billed(net),
            0,
            "a dropped frame costs nothing and bills nothing"
        );
    }
    #[test]
    fn a_cross_network_frame_bills_neither_network() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let (net_a, net_b) = (ObjectId::new(), ObjectId::new());
        let b = pk(0xBB);
        let (b_tx, _rx) = mpsc::channel::<Vec<u8>>(8);
        // B exists, but only in net_b. A sends from net_a.
        reg.insert((net_b, b), b_tx);
        forward_frame(
            &reg,
            &open_acl(&[net_a]),
            net_a,
            &pk(0xAA),
            &frame(&b, &[1, 2, 3]),
        );
        assert_eq!(billed(net_a), 0, "the sender's network carried nothing");
        assert_eq!(
            billed(net_b),
            0,
            "and the bystander network must not be billed"
        );
    }
    #[test]
    fn an_acl_denied_frame_bills_nothing() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        // Enforcing table that lists neither pair ⇒ the frame is refused.
        // ⚠️ `for_test(true, …)`, not `default()`: a default table is WARN mode,
        // which permits — so the precondition below would pass while billing
        // zero for the wrong reason. It caught exactly that when first written.
        let acl = acl_with(net, crate::derp_acl::DerpAllowTable::for_test(true, &[]));
        forward_frame(&reg, &acl, net, &a, &frame(&b, &[1, 2, 3]));
        assert!(b_rx.try_recv().is_err(), "precondition: the ACL dropped it");
        assert_eq!(
            billed(net),
            0,
            "policy-refused traffic never left the pod, so it must not be billed"
        );
    }
    #[test]
    fn a_frame_dropped_on_a_full_queue_bills_nothing() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        // Capacity 1, pre-filled ⇒ the next try_send fails.
        let (b_tx, _b_rx) = mpsc::channel::<Vec<u8>>(1);
        b_tx.try_send(vec![0u8; 4]).expect("prime the queue");
        reg.insert((net, b), b_tx);
        forward_frame(&reg, &open_acl(&[net]), net, &a, &frame(&b, &[1, 2, 3]));
        assert_eq!(
            billed(net),
            0,
            "a frame the pod could not enqueue was never carried — the slow-consumer \
             path must not become a bill"
        );
    }
    #[test]
    fn warn_mode_acl_delivers_and_therefore_bills() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (a, b) = (pk(0xAA), pk(0xBB));
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, b), b_tx);
        // Warn mode lists no pair but permits anyway — the point of warn is to
        // gather evidence WITHOUT dropping. The bytes really do leave the pod,
        // so the mirror of the test above holds: they must be billed.
        let acl = acl_with(net, crate::derp_acl::DerpAllowTable::for_test(false, &[]));
        forward_frame(&reg, &acl, net, &a, &frame(&b, &[1, 2, 3]));
        assert!(b_rx.try_recv().is_ok(), "precondition: warn mode delivers");
        assert_eq!(
            billed(net),
            35,
            "traffic warn mode carried is traffic we paid for"
        );
    }
    #[test]
    fn a_malformed_frame_bills_nothing() {
        let reg: DerpRegistry = Arc::new(DashMap::new());
        let net = ObjectId::new();
        let (b_tx, _rx) = mpsc::channel::<Vec<u8>>(8);
        reg.insert((net, pk(0xBB)), b_tx);
        // Under 32 bytes: no dst pubkey to parse.
        forward_frame(&reg, &open_acl(&[net]), net, &pk(0xAA), &[0u8; 10]);
        assert_eq!(billed(net), 0);
    }
}
