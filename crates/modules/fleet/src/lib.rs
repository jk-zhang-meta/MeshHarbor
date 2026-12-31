// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! `fleet` — device management as a module (FR-69 P5a): agents, enrollment
//! tokens and keys, presence and its tokens, the agent Hub, crash and log
//! ingest, releases and installer proxies, owner consent, remote config, and
//! fleet RPC (exec) with its audit.
//!
//! The Hub came here from `meshharbor-remote-control` — its consumers are
//! fleet's (the agent socket, presence, exec, consent, org join, forced
//! updates) and `remote`/`network` reach it through this crate, which is the
//! direction the module graph allows (`remote → fleet`, `network → fleet`).
//! The wire crate is wire-only for the server now.
//!
//! # What stays in the host for one more step
//!
//! The agent SOCKET (`ws/remote_control.rs::handle_agent_socket`) and the
//! controller-side `rc:*` dispatch are still the host's: its `rc:*` arms
//! call into overlay, tunnel and org-relay code that has not moved yet, and
//! a socket cannot dispatch to a module it cannot name. P5b moves the socket
//! here behind a core-owned handler registry. Until then the host keeps
//! `Arc` ALIASES of the handles below on `AppState` (`rc_hub`, `agents`, the
//! presence maps…), initialised FROM this module, so every host call site
//! reads as before and the object has one owner.
//!
//! # First use of the hooks
//!
//! Removing an agent releases its overlay lease first — `network`'s, which
//! fleet cannot call. [`removal::remove_agent_device`] runs the holders
//! through [`meshharbor_core::hooks::HookRegistry`] in `HOOK_ORDER` and then
//! deletes the row and kicks the socket; renaming an agent propagates the
//! MagicDNS label the same way. The host registers its transitional
//! implementation of those hooks under the `network` id.

use std::sync::Arc;

use axum::{
    Router,
    extract::{DefaultBodyLimit, FromRef},
    routing::{delete, get, post, put},
};
use meshharbor_id::ObjectId;
use dashmap::DashMap;
use meshharbor_config::Settings;
use meshharbor_core::{Capabilities, Core, Module, TenantCtx, rate_limit::RateLimiter};
use meshharbor_db::indexes::{
    IndexSet, RetentionRule, btree_index, gin_index, partial_index, unique_index,
    unique_nulls_not_distinct, unique_partial_index,
};
use meshharbor_remote_control::audit::AuditSink;
use meshharbor_services::dao::{
    agent::AgentDao, agent_crash::AgentCrashDao, agent_log::AgentLogDao,
    config_audit::ConfigAuditDao, consent_request::ConsentRequestDao,
    enroll_token_issued::EnrollTokenIssuedDao, enrollment_key::EnrollmentKeyDao,
    exec_audit::ExecAuditDao, exec_jobs::{ExecJobsDao, ExecSecretCipher},
    exec_pending::ExecPendingDao, external_rc_audit::ExternalRcAuditDao,
    keep_busy_event::KeepBusyEventDao, rc_resume_scope::RcResumeScopeDao,
    setup_diagnostics::SetupDiagnosticsDao,
};
use tokio::sync::mpsc;

pub mod agent;
pub mod agent_crash;
pub mod agent_exec;
pub mod agent_log;
pub mod agent_org;
pub mod agent_release;
/// MeshHarbor 8.0.0 — Unified device/disk/VPN/GPU alerting rules & events.
pub mod alerts;
pub mod auth_agent;
pub mod consent;
pub mod consent_consumer;
pub mod ctrl;
pub mod device_invite;
pub mod invite_cleanup_retry;
pub mod managed_intake;
pub mod management_consent;
pub mod device_login;
pub mod device_move;
pub mod enroll_key;
pub mod exec_jobs;
pub mod exec_service;
pub mod external_access;
pub mod guest_enroll;
/// FR-139 — GPU servers at a glance: fleet snapshot/leases, history buckets,
/// owner-only edge-triggered alerts, and SSRF-hardened bot channels.
pub mod gpu;
mod grant_routes;
pub mod hub;
pub mod keep_busy;
mod local_releases;
pub mod management_path;
pub mod name_sync;
pub mod nudge;
pub mod presence;
mod release_delivery;
pub mod releases;
pub mod remote_config;
pub mod removal;
/// FR-130 — the platform admin's resume scope and its route.
pub mod resume_scope;
pub mod setup_diagnostics;
pub mod setup_release;
pub mod socket;
pub mod tenant_hooks;
pub mod tunnel_release;
pub mod two_factor;
/// MeshHarbor 8.0.0 — Wake-on-LAN same-subnet relay & Safe Power Control.
pub mod wol;

pub use hub::Hub;

/// Registration entry for a live agent WebSocket watched by the single
/// process-wide 5 s batched admission reconciler.
#[derive(Clone, Debug)]
pub struct LiveAgentAdmission {
    pub invite_cleanup_retry: bool,
    pub conn_id: String,
    pub tenant_id: ObjectId,
    pub owner_user_id: ObjectId,
    pub presented_generation: u32,
    pub revoke: Arc<tokio::sync::Notify>,
}

/// The module's state: the core plus what fleet owns.
#[derive(Clone)]
pub struct FleetState {
    pub core: Core,
    pub agents: Arc<AgentDao>,
    /// FR-51 P2 — reusable ephemeral enrollment keys + their per-use audit.
    pub enrollment_keys: Arc<EnrollmentKeyDao>,
    /// FR-102 P3 — one row per standard enrollment token minted, by jti,
    /// marked when it is redeemed: "tokens issued → redeemed" in the digest.
    /// An id ledger; the token itself is never stored.
    pub enroll_tokens: Arc<EnrollTokenIssuedDao>,
    /// FR-102 P3b — the setup wizard's opt-in step diagnostics, one row per
    /// boundary a ticked run reported; written by `POST /api/setup/diagnostics`
    /// only. No address, no User-Agent, no person: a random run id and codes.
    pub setup_diagnostics: Arc<SetupDiagnosticsDao>,
    pub agent_crashes: Arc<AgentCrashDao>,
    pub agent_logs: Arc<AgentLogDao>,
    /// Phase 4 — owner-side consent requests (email/push approve-link tokens).
    pub consent_requests: Arc<ConsentRequestDao>,
    /// Fleet-RPC attempt log — every exec, allowed or denied.
    pub exec_audit: Arc<ExecAuditDao>,
    /// FR-94 — commands waiting for a Windows device's SYSTEM service to
    /// claim them, and the results it posts back. Shared through PostgreSQL:
    /// the service's calls can land on any pod.
    pub exec_pending: Arc<ExecPendingDao>,
    /// Unified durable fleet exec job orchestrator, typed snippets, attempt
    /// outbox, tagged output chunks, and encrypted secret envelope DAO.
    pub exec_jobs: Arc<ExecJobsDao>,
    /// Server-side AES-256-GCM cipher for short-lived `exec_attempt_secrets`.
    pub exec_secret_cipher: Arc<ExecSecretCipher>,
    /// Live broadcast broker for `/tenant/{tenant_id}/exec/jobs/{job_id}/stream` SSE.
    pub exec_job_broker: Arc<exec_jobs::ExecJobBroker>,
    /// Wakeup signal for the recoverable transactional exec outbox worker (`P1 #7`).
    pub exec_outbox_notify: Arc<tokio::sync::Notify>,
    /// FR-52 — cross-org access decisions: who opened a device to
    /// outsiders, and every refusal. The server's own record, never the
    /// session's.
    pub external_rc_audit: Arc<ExternalRcAuditDao>,
    /// Remote-config decisions (`docs/remote-config.md`): what was ASKED for
    /// on a device, granted or refused — never what the device did.
    pub config_audit: Arc<ConfigAuditDao>,
    /// FR-92 P7 — the permanent keep-busy history: the server's own policy
    /// changes and the devices' reported ons and offs, told apart by
    /// `source`. No TTL (operator, 2026-10-11).
    pub keep_busy_events: Arc<KeepBusyEventDao>,
    /// FR-130 — the orgs and devices a remote session may outlive its
    /// device's control socket on: the platform admin's list, read by the hub
    /// at a device's registration (from P1b). Nothing reads it while
    /// `rc.session_resume_secs` is 0.
    pub rc_resume_scope: Arc<RcResumeScopeDao>,
    /// FR-130 P1b-2 (review 2, N2) — the turn a reading of the scope takes on
    /// this pod (`resume_scope::reconcile`): one at a time, so the last one
    /// applies the newest list.
    pub rc_resume_reconcile: Arc<tokio::sync::Mutex<()>>,
    pub rc_hub: Arc<Hub>,
    /// Phase A-1 — the Redis presence owner-token per locally-registered
    /// agent WS. Written/removed by the agent socket; read by the shutdown
    /// sweep so it can compare-DEL each key (an unconditional DEL could erase
    /// a claim an agent already re-made on the surviving pod mid-roll).
    pub agent_presence_tokens: Arc<DashMap<ObjectId, String>>,
    /// Exact current local WebSocket `conn_id` per registered agent on this pod
    /// (populated regardless of whether Redis is configured, updated right
    /// beside `rc_hub.register_agent_resuming`, and removed conditionally on
    /// teardown so same-pod reconnects are immediately visible).
    pub local_agent_conns: Arc<DashMap<ObjectId, String>>,
    /// P4 — per-tenant `device:presence` batching + member-list cache.
    pub presence_fanout: Arc<presence::PresenceFanout>,
    /// PR-1 rehome — owner-side per-agent nudge pacing (cooldown trio).
    pub agent_nudge_cooldowns: Arc<nudge::NudgeCooldowns>,
    /// PR-1 rehome — requester-side per-agent throttle for `rc.agent_nudge`
    /// RPCs (click storms sent 11 in 15 s pre-PR-1).
    pub agent_nudge_throttle: Arc<nudge::NudgeRequestThrottle>,
    /// The per-(caller, device) exec ceiling (`rate_limit.rs`).
    pub exec_rate_limiter: Arc<RateLimiter>,
    /// The GitHub-releases cache behind every installer and latest-release
    /// proxy; busted fleet-wide over the bus by `POST /api/releases/refresh`.
    pub releases_cache: Arc<releases::ReleasesCache>,
    /// FR-139 — GPU fleet lease controller, snapshot waiters, alert engine,
    /// and bot dispatcher.
    pub gpu: Arc<gpu::GpuManager>,
    /// Instance-owned cache of active/pending temporary device invites (0 DB
    /// reads for permanent devices in tenants with no active invites).
    pub invite_cache: Arc<device_invite::DeviceInviteCache>,
    /// Live local agent sockets reconciled by the single process-wide 5 s
    /// batched admission reconciler (`0.40 QPS` fleet-wide).
    pub live_agent_admissions: Arc<DashMap<ObjectId, LiveAgentAdmission>>,
    /// Coalesced monotonic heartbeat timestamps flushed every 15 s via
    /// `AgentDao::batch_touch_last_seen` (`CodexDesign-1` P0.18).
    pub heartbeat_buffer: Arc<DashMap<ObjectId, (String, meshharbor_id::DbDateTime)>>,
    /// Coalesced `stats_machine` samples flushed every 15 s via `UNNEST`.
    pub machine_stats_buffer:
        Arc<std::sync::Mutex<Vec<meshharbor_services::dao::stats::MachineSampleInput>>>,
    /// Coalesced `stats_mesh` snapshots flushed every 15 s via `UNNEST`.
    pub mesh_stats_buffer:
        Arc<std::sync::Mutex<Vec<meshharbor_services::dao::stats::MeshSnapshotInput>>>,
    /// Instance-owned per-agent FIFO write slots for state-edge heartbeats
    /// (warm-relay/companion/keep-busy transitions).
    pub(crate) heartbeat_slots: Arc<DashMap<ObjectId, std::sync::Weak<socket::AgentHeartbeatSlot>>>,
}

impl FleetState {
    /// Drain coalesced monotonic heartbeat ticks into one guarded PostgreSQL
    /// `UNNEST` update under `core.control_cache.telemetry_write_sem`.
    pub async fn flush_heartbeat_buffer(&self) {
        let snapshot: Vec<(ObjectId, String, meshharbor_id::DbDateTime)> = self
            .heartbeat_buffer
            .iter()
            .map(|e| (*e.key(), e.value().0.clone(), e.value().1))
            .collect();
        if snapshot.is_empty() {
            return;
        }
        // Remove only entries whose `(conn_id, ts)` still matches our snapshot
        // so a newer tick arriving concurrently is never dropped.
        for (aid, conn_id, ts) in &snapshot {
            self.heartbeat_buffer
                .remove_if(aid, |_, cur| cur.0 == *conn_id && cur.1 == *ts);
        }
        let Ok(_permit) = self.core.control_cache.telemetry_write_sem.acquire().await else {
            return;
        };
        if let Err(e) = self.agents.batch_touch_last_seen(&snapshot).await {
            tracing::warn!(count = snapshot.len(), %e, "batched heartbeat last_seen flush failed");
            // Best-effort re-stage if buffer is small and no newer tick arrived.
            if self.heartbeat_buffer.len() < 10_000 {
                for (aid, conn_id, ts) in snapshot {
                    self.heartbeat_buffer
                        .entry(aid)
                        .or_insert((conn_id, ts));
                }
            }
        }
    }

    /// Drain coalesced `stats_machine` and `stats_mesh` buffers into bulk
    /// PostgreSQL `UNNEST` upserts under `core.control_cache.telemetry_write_sem`.
    /// On transient DB error, re-queues failed samples up to the bounded cap
    /// (`10_000`) instead of silently dropping them (`P1-10`).
    pub async fn flush_stats_buffers(&self) {
        const MAX_RETRY_CAP: usize = 10_000;
        let has_work = {
            let m = self
                .machine_stats_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let s = self
                .mesh_stats_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            !m.is_empty() || !s.is_empty()
        };
        if !has_work {
            return;
        }
        let Ok(_permit) = self.core.control_cache.telemetry_write_sem.acquire().await else {
            return;
        };
        let machine_batch = {
            let mut guard = self
                .machine_stats_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let mesh_batch = {
            let mut guard = self
                .mesh_stats_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        if !machine_batch.is_empty()
            && let Err(e) = self.stats.batch_upsert_machine_samples(&machine_batch).await
        {
            tracing::warn!(count = machine_batch.len(), %e, "batched stats_machine flush failed; re-queuing");
            let mut guard = self
                .machine_stats_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let room = MAX_RETRY_CAP.saturating_sub(guard.len());
            if room > 0 {
                let skip = machine_batch.len().saturating_sub(room);
                let mut restored = Vec::with_capacity((machine_batch.len() - skip) + guard.len());
                restored.extend(machine_batch.into_iter().skip(skip));
                restored.append(&mut *guard);
                *guard = restored;
            }
        }
        if !mesh_batch.is_empty()
            && let Err(e) = self.stats.batch_upsert_mesh_snapshots(&mesh_batch).await
        {
            tracing::warn!(count = mesh_batch.len(), %e, "batched stats_mesh flush failed; re-queuing");
            let mut guard = self
                .mesh_stats_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let room = MAX_RETRY_CAP.saturating_sub(guard.len());
            if room > 0 {
                let skip = mesh_batch.len().saturating_sub(room);
                let mut restored = Vec::with_capacity((mesh_batch.len() - skip) + guard.len());
                restored.extend(mesh_batch.into_iter().skip(skip));
                restored.append(&mut *guard);
                *guard = restored;
            }
        }
    }

    /// Phase A-1 graceful shutdown step 1: cancel all local agent sockets FIRST
    /// so telemetry/watermark producers stop, allow per-socket teardowns to run,
    /// then execute a connection-id-guarded bulk offline sweep (`P1-13`) and
    /// release owned Redis presence claims.
    pub async fn cancel_and_offline_agents(&self) {
        let mut owned = self.rc_hub.cancel_all_agents_with_conns();
        for (aid, conn_opt) in &mut owned {
            if conn_opt.is_none() {
                *conn_opt = self.local_agent_conns.get(aid).map(|v| v.value().clone());
            }
        }
        if owned.is_empty() {
            return;
        }
        tracing::info!(
            agents = owned.len(),
            "shutdown: cancelling local agent sockets + conditional bulk offline sweep"
        );
        // Give the per-socket teardowns a beat to run fine-grained cleanup.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let now = meshharbor_id::now_ms_truncated();
        let mut conn_guarded_ids: Vec<ObjectId> = Vec::with_capacity(owned.len());
        let mut conn_guarded_cids: Vec<String> = Vec::with_capacity(owned.len());
        for (aid, conn_opt) in &owned {
            if let Some(cid) = conn_opt
                && !cid.is_empty()
            {
                conn_guarded_ids.push(*aid);
                conn_guarded_cids.push(cid.clone());
            }
        }
        if !conn_guarded_ids.is_empty()
            && let Err(e) = meshharbor_db::sqlx::query(
                "UPDATE agents AS a \
                 SET status = 'offline', \
                     last_seen_at = GREATEST(a.last_seen_at, $3), \
                     updated_at = GREATEST(a.updated_at, $3) \
                 FROM UNNEST($1::text[], $2::text[]) AS u(id, conn_id) \
                 WHERE a.id = u.id \
                   AND a.deleted_at IS NULL \
                   AND a.status = 'online' \
                   AND a.name_sync->>'conn_id' = u.conn_id",
            )
            .bind(&conn_guarded_ids)
            .bind(&conn_guarded_cids)
            .bind(now)
            .execute(self.core.db.pool())
            .await
        {
            tracing::warn!(%e, "shutdown: conditional bulk mark-offline failed");
        }
        if let Some(redis) = &self.redis_pubsub {
            use futures::StreamExt;
            let tokens: Vec<(ObjectId, String)> = owned
                .iter()
                .filter_map(|(id, _)| {
                    self.agent_presence_tokens
                        .remove(id)
                        .map(|(_, tok)| (*id, tok))
                })
                .collect();
            futures::stream::iter(tokens.into_iter().map(|(id, token)| {
                let redis = redis.clone();
                async move {
                    if let Err(e) = redis.agent_presence_del_if_owned(&id.to_hex(), &token).await
                    {
                        tracing::debug!(agent = %id, %e, "shutdown: presence release failed");
                    }
                }
            }))
            .buffer_unordered(32)
            .collect::<Vec<()>>()
            .await;
        }
    }

    /// Phase A-1 graceful shutdown step 2: drain and flush all pending fleet
    /// telemetry & heartbeat buffers AFTER agent producers have stopped (`P1-11`).
    pub async fn flush_all_buffers(&self) {
        self.gpu.flush_all_pending(self).await;
        self.flush_heartbeat_buffer().await;
        self.flush_stats_buffers().await;
    }
}

/// Evict cached full-row agent projections for `(tenant_id, agent_id)` and the
/// tenant's active/zone agent lists locally and broadcast a cross-pod
/// invalidation over Redis when configured. Does NOT emit a socket-kicking
/// [`meshharbor_core::control_cache::RevocationEvent::AgentRevoked`].
pub async fn invalidate_agent_row_cluster(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) {
    state
        .core
        .control_cache
        .invalidate_agent_row(tenant_id, agent_id);
    ctrl::publish_rc_ctrl(
        &state.core,
        "agent_cache_invalidate",
        serde_json::json!({
            "tenant_id": tenant_id.to_hex(),
            "agent_id": agent_id.to_hex(),
            "revoke": false,
        }),
    )
    .await;
}

/// Evict cached admission & full-row agent projections locally and across pods
/// on deletion/quarantine/revocation, broadcasting
/// [`meshharbor_core::control_cache::RevocationEvent::AgentRevoked`].
pub async fn invalidate_agent_cluster(
    state: &FleetState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
) {
    state
        .core
        .control_cache
        .invalidate_agent(tenant_id, agent_id);
    ctrl::publish_rc_ctrl(
        &state.core,
        "agent_cache_invalidate",
        serde_json::json!({
            "tenant_id": tenant_id.to_hex(),
            "agent_id": agent_id.to_hex(),
            "revoke": true,
        }),
    )
    .await;
}

impl std::ops::Deref for FleetState {
    type Target = Core;

    fn deref(&self) -> &Core {
        &self.core
    }
}

/// `State<Core>` in this module's handlers, and the core extractors.
impl FromRef<FleetState> for Core {
    fn from_ref(state: &FleetState) -> Self {
        state.core.clone()
    }
}

impl Module for FleetState {
    const ID: &'static str = "fleet";

    type Deps = ();

    async fn init(core: Core, settings: &Settings, _deps: ()) -> anyhow::Result<Self> {
        let db = &core.db;
        device_invite::ensure_meta_tables_on_db(db).await?;
        let agents = Arc::new(AgentDao::new(db));
        let enrollment_keys = Arc::new(EnrollmentKeyDao::new(db));
        let consent_requests = Arc::new(ConsentRequestDao::new(db));

        let (audit_sink, _audit_handle) = AuditSink::spawn(core.db.clone());
        // Phase 4 — owner-side consent: the Hub emits a `ConsentEvent` for each
        // Email/Push session; the consumer resolves the owner + persists a
        // `ConsentRequest` + sends the email / web-push. Wiring `Some(consent_tx)`
        // is what turns those modes on; with `None` (tests) they'd just time out.
        let (consent_tx, consent_rx) = mpsc::channel::<hub::ConsentEvent>(64);
        let rc_hub = Arc::new(Hub::new_with_consent(
            audit_sink,
            (*core.turn_map).clone(),
            Some(consent_tx),
            core.relay_load.clone(),
        ));
        // MeshHarbor #21 relay locality for remote desktop, under its OWN
        // setting (`app.rc_ice_zone_mode`, default `warn`), never under
        // `business_isolation`: `enforce` strips every STUN/TURN server outside
        // the device's zone, which can break cross-network RC to the operator's
        // own devices. The zones of the deployment's STUN/TURN hosts are
        // resolved off the hot path, now and every 10 minutes.
        rc_hub.set_geoip(core.geoip.clone());
        // FR-121 — a session's ICE gets its device zone's STUN servers.
        rc_hub.set_zone_stun(
            settings
                .turn
                .stun_urls
                .as_deref()
                .map(meshharbor_remote_control::turn_creds::parse_zone_stun_urls)
                .unwrap_or_default(),
        );
        let ice_zones = Arc::new(meshharbor_core::ice_zones::IceServerZones::default());
        // FR-124 — the deployment's own public origin too: its host is where
        // the centre's `/derp` is reached, which a strict zone may use only
        // when that host sits inside the zone's countries.
        let mut ice_urls = meshharbor_core::ice_zones::all_urls(&core.turn_map);
        ice_urls.push(settings.app.frontend_url.clone());
        meshharbor_core::ice_zones::spawn_refresh(core.clone(), ice_zones.clone(), ice_urls);
        rc_hub.set_ice_zones(ice_zones.clone());
        if let Some(mode) = meshharbor_core::ice_zones::gate_mode(&settings.app.rc_ice_zone_mode) {
            tracing::info!(?mode, "rc ice zone: relay-locality gate installed");
            rc_hub.set_ice_gate(hub::IceGate::new(ice_zones, mode));
        }
        // FR-115 P3b — the hub keeps its sessions' slots: renews this pod's
        // leases every round, and gives a slot back when its session ends.
        // Empty until `rc.session_slots` has a caller claim one.
        if let Some(slots) = core.session_slots.clone() {
            rc_hub.set_session_slots(slots.clone());
            let hub = rc_hub.clone();
            let pod_id = core.pod.pod_id.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(
                    meshharbor_core::cluster::session_slots::SLOT_RENEW_SECS,
                ));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    let leases = hub.slot_leases();
                    match slots.renew(&leases).await {
                        // A lease Redis no longer had: put it back only for a
                        // session this hub still holds (a Redis restart), never
                        // for one released while the round was in flight.
                        Ok(missing) => {
                            let live: Vec<_> = missing
                                .into_iter()
                                .filter(|l| hub.session_snapshot(l.session).is_some())
                                .collect();
                            if let Err(e) = slots.restore(&live, &pod_id).await {
                                tracing::warn!(%e, "session slots: restoring lost leases failed");
                            }
                        }
                        Err(e) => tracing::warn!(
                            %e,
                            leases = leases.len(),
                            "session slots: renewal failed; the leases expire unless the next round lands"
                        ),
                    }
                }
            });
        }
        consent_consumer::spawn_consent_consumer(
            consent_rx,
            consent_consumer::ConsentConsumerDeps {
                agents: agents.clone(),
                users: core.users.clone(),
                consent_requests: consent_requests.clone(),
                push_subscriptions: core.push_subscriptions.clone(),
                email: core.email.clone(),
                push: core.push.clone(),
                base_url: settings.oauth.base_url.clone(),
                notifications: core.notifications.clone(),
                ws_storage: core.ws_storage.clone(),
                redis_pubsub: core.redis_pubsub.clone(),
            },
        );

        // The releases cache: `POST /api/releases/refresh` lands on ONE pod,
        // and the bus handler is how the other pods get busted too.
        let releases_cache = releases::ReleasesCache::new();
        if let Some(bus) = &core.cluster_bus {
            let cache = releases_cache.clone();
            let pod_id = core.pod.pod_id.clone();
            bus.register(releases::BUS_CLASS_REFRESH, move |body| {
                let cache = cache.clone();
                let pod_id = pod_id.clone();
                Box::pin(async move {
                    let expect = body
                        .get("expect_tag")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let report = cache.force_refresh(&pod_id, expect.as_deref()).await;
                    serde_json::to_value(report).map_err(|e| e.to_string())
                })
            });
        }

        let state = Self {
            agents,
            enrollment_keys,
            enroll_tokens: Arc::new(EnrollTokenIssuedDao::new(db)),
            setup_diagnostics: Arc::new(SetupDiagnosticsDao::new(db)),
            agent_crashes: Arc::new(AgentCrashDao::new(db)),
            agent_logs: Arc::new(AgentLogDao::new(db)),
            consent_requests,
            exec_audit: Arc::new(ExecAuditDao::new(db)),
            exec_pending: Arc::new(ExecPendingDao::new(db)),
            exec_jobs: Arc::new(ExecJobsDao::new(db)),
            exec_secret_cipher: Arc::new(ExecSecretCipher::derive_from_server_secret(
                if !settings.vault.kek.trim().is_empty() {
                    settings.vault.kek.as_str()
                } else {
                    settings.jwt.secret.as_str()
                },
            )),
            exec_job_broker: Arc::new(exec_jobs::ExecJobBroker::new()),
            exec_outbox_notify: Arc::new(tokio::sync::Notify::new()),
            external_rc_audit: Arc::new(ExternalRcAuditDao::new(db)),
            config_audit: Arc::new(ConfigAuditDao::new(db)),
            keep_busy_events: Arc::new(KeepBusyEventDao::new(db)),
            rc_resume_scope: Arc::new(RcResumeScopeDao::new(db)),
            rc_resume_reconcile: Arc::new(tokio::sync::Mutex::new(())),
            rc_hub,
            agent_presence_tokens: Arc::new(DashMap::new()),
            local_agent_conns: Arc::new(DashMap::new()),
            presence_fanout: Arc::new(presence::PresenceFanout::default()),
            agent_nudge_cooldowns: Arc::new(DashMap::new()),
            agent_nudge_throttle: Arc::new(DashMap::new()),
            exec_rate_limiter: Arc::new(RateLimiter::new()),
            releases_cache,
            gpu: Arc::new(gpu::GpuManager::new(settings.gpu.clone())),
            invite_cache: Arc::new(if core.control_cache.user_admission.ttl().is_zero() {
                device_invite::DeviceInviteCache::with_ttl(std::time::Duration::ZERO)
            } else {
                device_invite::DeviceInviteCache::new()
            }),
            live_agent_admissions: Arc::new(DashMap::new()),
            heartbeat_buffer: Arc::new(DashMap::new()),
            machine_stats_buffer: Arc::new(std::sync::Mutex::new(Vec::new())),
            mesh_stats_buffer: Arc::new(std::sync::Mutex::new(Vec::new())),
            heartbeat_slots: Arc::new(DashMap::new()),
            core,
        };

        // Single process-wide 5 s batched agent admission reconciler (at most
        // 2 SQL queries / 5 s = 0.40 QPS regardless of fleet size; 0 QPS idle),
        // backing the instant (<10 ms) `core.control_cache.revocation_tx` listener
        // on every connected agent socket.
        spawn_agent_admission_reconciler(state.clone());

        // 15 s coalesced heartbeat `last_seen_at` UNNEST flusher (`CodexDesign-1` P0.18).
        {
            let st = state.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    st.flush_heartbeat_buffer().await;
                }
            });
        }

        // 15 s coalesced `stats_machine` + `stats_mesh` UNNEST batch flusher.
        {
            let st = state.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    st.flush_stats_buffers().await;
                }
            });
        }

        // Temporary devices end on time: every 30 s the reaper ends each
        // invitation whose access period is over and removes its device. Runs
        // unconditionally (even when new invitation issuance is disabled) so
        // previously enrolled temporary devices still expire and settle.
        {
            let st = state.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    match device_invite::reap_once(&st).await {
                        Ok(0) => {}
                        Ok(n) => tracing::info!(ended = n, "device-invite: reaper round"),
                        Err(e) => tracing::debug!(error = %e, "device-invite: reaper round failed"),
                    }
                }
            });
        }

        // C-1 — the directory heartbeat: every 30 s, re-assert this pod's
        // agent presence records (gated on STILL holding the hub slot).
        // Redundant with the per-received-heartbeat refresh in the socket
        // handler — deliberately: it heals a record lost to a Redis flap
        // even while the agent is quiet. A CONFLICT (foreign owner) is the
        // fold signal: log it; the socket-level machinery (displacement
        // Goodbye / A2b counter) owns the reaction.
        if let Some(dir) = &state.cluster_directory {
            let dir = dir.clone();
            let hub = state.rc_hub.clone();
            let tokens = state.agent_presence_tokens.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    refresh_agent_presence_tokens(
                        &tokens,
                        |agent_id| hub.is_agent_online(agent_id),
                        |agent_id, token| {
                            let dir = dir.clone();
                            async move {
                                let key = meshharbor_core::cluster::directory::agent_key(
                                    &agent_id.to_hex(),
                                );
                                match dir.refresh_if_mine(&key, &token, 90).await {
                                    Ok(true) => {}
                                    Ok(false) => tracing::warn!(
                                        agent = %agent_id,
                                        "directory heartbeat CONFLICT — foreign pod owns this agent's record"
                                    ),
                                    Err(e) => {
                                        tracing::debug!(agent = %agent_id, %e, "directory heartbeat failed");
                                    }
                                }
                            }
                        },
                    )
                    .await;
                }
            });
        }
        // P4 — the presence staleness sweep (cluster-singleton per cycle via
        // a DB-name-scoped Redis NX claim; first tick a full interval out so
        // tests driving `run_presence_sweep` directly stay deterministic).
        presence::spawn_sweeper(state.clone());
        // FR-130 P1b-2 (review 2, N2) — while the window is on, the resume
        // scope is read again on the same cadence, so a change whose event
        // was lost still reaches this pod's devices. Not spawned at window 0.
        resume_scope::spawn_reconciler(state.clone());
        // C-2/PR-1 — the owner-side idle-agent nudge handler (P7b, from the
        // host): cycles an agent's socket iff every holder reads it idle.
        nudge::register_bus_handler(&state);
        // FR-139 — GPU lease expiry sweep, offline alerts, and 1h/1d rollups.
        state.gpu.spawn_background_tasks(state.clone());
        // Transactional fleet exec outbox recovery worker + periodic expired-secret zeroizer (`P1 #7`, `P2 #6`).
        exec_jobs::spawn_exec_outbox_worker(state.clone());
        Ok(state)
    }

    fn enabled(settings: &Settings) -> bool {
        settings.modules.fleet
    }

    /// Fleet's side of the tenant cascade (device revocation on archive).
    /// Fleet is the CALLER of the agent cascade, never a holder of it.
    fn hooks(&self) -> meshharbor_core::Hooks {
        tenant_hooks::hooks(self)
    }

    fn capabilities(&self, _tenant: &TenantCtx) -> Capabilities {
        Capabilities::enabled(Self::ID)
    }

    /// Exactly the paths the host mounted before P5a. The sub-routes under
    /// `/tenant/{tenant_id}/agent/{agent_id}/…` that belong to `remote` and
    /// `network` (ssh, ssh-policy, peer-relay-policy, overlay-key/rotate) are
    /// NOT here — the host still mounts those under the same prefix.
    fn routes(&self) -> Router {
        let agent = Router::new()
            .route("/", get(agent::list_agents))
            .route("/enroll-token", post(agent::issue_enrollment_token))
            // FR-51 P2 — reusable ephemeral enrollment keys (static segments
            // win over the `{agent_id}` param below, same as `/enroll-token`).
            .route(
                "/enroll-key",
                get(enroll_key::list_keys).post(enroll_key::mint_key),
            )
            .route("/enroll-key/{key_id}", delete(enroll_key::revoke_key))
            .route("/enroll-key/{key_id}/uses", get(enroll_key::list_key_uses))
            // S1a — operator-forced self-update: bulk + per-agent.
            .route("/update", post(agent::trigger_agents_update))
            .route("/{agent_id}/update", post(agent::trigger_agent_update))
            // Multi-org — add an already-enrolled device to a SECOND org.
            .route("/{agent_id}/join-org", post(agent_org::join_org))
            .route("/{agent_id}/join-targets", get(agent_org::join_targets))
            .route(
                "/{agent_id}",
                get(agent::get_agent)
                    .put(agent::update_agent)
                    .delete(agent::delete_agent),
            )
            .route("/{agent_id}/crash", get(agent_crash::list_for_agent))
            // rc.58 — centralized log batch ingest + listing.
            .route(
                "/{agent_id}/logs",
                post(agent_log::ingest_agent).get(agent_log::list_for_agent),
            )
            // Fleet RPC — remote command execution.
            .route("/exec", post(agent_exec::exec_bulk))
            .route("/{agent_id}/exec", post(agent_exec::exec))
            .route(
                "/{agent_id}/exec/{request_id}/cancel",
                post(agent_exec::cancel),
            )
            .route("/{agent_id}/exec-policy", put(agent_exec::set_policy))
            .route("/{agent_id}/two-factor", post(two_factor::two_factor))
            // FR-94 — revoke a device's SYSTEM service without removing it.
            .route("/{agent_id}/exec-anchor", delete(exec_service::unanchor))
            // FR-52 gate 2 — approve a device for control by someone OUTSIDE
            // the org. MANAGE_AGENTS + REMOTE_CONTROL to grant, MANAGE_AGENTS
            // alone to clear (external_access.rs says why); audited both arms.
            .route(
                "/{agent_id}/external-access-policy",
                put(external_access::set_policy),
            )
            // FR-52 §5 — mint or rotate the connect code an outsider names
            // this device by. Rotation IS the revocation story for a leak.
            .route(
                "/{agent_id}/connect-code",
                post(external_access::rotate_connect_code),
            )
            // Remote config — records an INTENT for the device to reconcile.
            .route(
                "/{agent_id}/desired-config",
                put(remote_config::set_desired_config),
            )
            // FR-139 — mark or unmark an agent (permanent or invited) as a GPU server.
            .route("/{agent_id}/gpu-server", put(gpu::routes::set_gpu_server))
            // External-Access Zero-Trust Containment — explicit owner/admin trust restore.
            .route("/{agent_id}/restore-trust", post(agent::restore_trust));

        // FR-139 — GPU fleet overview, history, per-user GPU·h, alert rules, and bot channels.
        let gpu_routes = Router::new()
            .route("/fleet", get(gpu::routes::get_fleet))
            .route("/fleet/{agent_id}", get(gpu::routes::get_fleet_host))
            .route("/history", get(gpu::routes::get_history))
            .route("/users", get(gpu::routes::get_users))
            .route(
                "/alert-rules",
                get(gpu::routes::get_alert_rules).put(gpu::routes::put_alert_rules),
            )
            .route(
                "/channels",
                get(gpu::routes::list_channels).post(gpu::routes::create_channel),
            )
            .route(
                "/channels/{channel_id}",
                axum::routing::patch(gpu::routes::patch_channel)
                    .delete(gpu::routes::delete_channel),
            )
            .route(
                "/channels/{channel_id}/test",
                post(gpu::routes::test_channel),
            );

        // NB `/tenant/{tenant_id}/device` (the device listing) is NOT here: it
        // joins agents with tunnel clients and overlay nodes — a cross-pillar
        // view the host keeps until `network` exists.
        let exec_audit = Router::new().route("/", get(agent_exec::audit));
        // FR-52 — the org switch (gate 1) + the approved-device list, and
        // the decision log. Approval itself is on the agent router, since
        // gate 2 is per device.
        let external_access = Router::new().route(
            "/",
            get(external_access::get_settings).put(external_access::set_enabled),
        );
        let external_rc_audit = Router::new().route("/", get(external_access::audit));
        let exec_settings = Router::new().route(
            "/",
            get(agent_exec::get_org_settings).put(agent_exec::set_org_settings),
        );
        // FR-92 — the org's keep-busy deny + default pattern (any member
        // reads, MANAGE_TENANT sets), and the permanent history (P7,
        // MANAGE_AGENTS).
        let keep_busy_settings = Router::new().route(
            "/",
            get(keep_busy::get_org_settings).put(keep_busy::set_org_settings),
        );
        let keep_busy_history = Router::new().route("/", get(keep_busy::history));
        // FR-51 P2 — the ephemeral-key class switch (MANAGE_TENANT).
        let ephemeral_key_settings = Router::new().route(
            "/",
            get(enroll_key::get_org_settings).put(enroll_key::set_org_settings),
        );
        let log = Router::new().route("/browser", post(agent_log::ingest_browser));

        // Public agent endpoints: enrollment uses an admin-issued enrollment
        // token (no user JWT); the release proxies are unauthenticated because
        // the agent's auto-updater calls them before any session; crash ingest
        // and self-unenroll authenticate with the agent's own JWT (`AuthAgent`).
        let public_agent = Router::new()
            .route("/self/grants/pair", post(grant_routes::issue))
            .route("/enroll", post(agent::enroll_agent))
            .route(
                "/guest-enroll",
                post(guest_enroll::guest_enroll).layer(DefaultBodyLimit::max(8192)),
            )
            .route("/latest-release", get(agent_release::latest_release))
            .route(
                "/artifacts/{tag}/{filename}",
                get(release_delivery::artifact_proxy),
            )
            .route(
                "/installer/{flavour}/health",
                get(agent_release::installer_health),
            )
            .route("/installer/{flavour}", get(agent_release::installer_proxy))
            .route("/crash", post(agent_crash::ingest))
            .route("/self/unenroll", post(agent::self_unenroll))
            // FR-133 — a personal device that moved to another org removes its
            // old row, proving the new enrollment (`device_move`).
            .route("/self/move", post(device_move::self_move))
            .route(
                "/self/name",
                get(name_sync::get_self).post(name_sync::propose),
            )
            // Temporary devices — the device's own deadline and inviter.
            .route(
                "/self/management",
                get(management_consent::get)
                    .post(management_consent::set)
                    .layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route("/self/temporary", get(device_invite::self_view))
            .route(
                "/self/temporary/{invite_id}/features",
                post(device_invite::self_features),
            )
            .route(
                "/self/temporary/{invite_id}/features/ack",
                post(device_invite::self_features_ack),
            )
            .route(
                "/self/temporary/{invite_id}/leave",
                post(device_invite::self_leave),
            )
            // The machine's proofs of the invitations it accepted, presented
            // by its ordinary enrollment (its owner's view).
            .route(
                "/self/link",
                post(device_invite::self_link).layer(axum::extract::DefaultBodyLimit::max(65536)),
            )
            // FR-103 — a device renews its own agent token (a bounded grace
            // past `exp`, the row checked like `AuthAgent`).
            .route("/self/renew", post(agent::self_renew))
            // FR-94 — a Windows device's SYSTEM service. The anchor takes an
            // admin-issued enrollment token, and the claim and the result take
            // the service's OWN credential (`AuthAgentService`), never the
            // agent token the signed-in user can read.
            .route("/anchor", post(exec_service::anchor))
            .route("/service/renew", post(exec_service::renew))
            .route(
                "/service/temporary/{invite_id}/features/pending",
                get(device_invite::service_features_pending),
            )
            .route("/service/rpc/{request_id}/claim", post(exec_service::claim))
            .route(
                "/service/rpc/{request_id}/result",
                post(exec_service::result),
            );

        // Public owner-consent routes (Phase 4). No auth extractor — the
        // unguessable token IS the capability.
        let public_consent = Router::new()
            .route("/{token}/approve", post(consent::approve_consent))
            .route("/{token}/deny", post(consent::deny_consent));

        // `/api/tunnel/{latest-release,installer/{platform}}` — the meshharbor
        // CLI binary's proxy, a separate namespace from the agent's.
        let public_tunnel_release = Router::new()
            .route("/latest-release", get(tunnel_release::latest_release))
            .route(
                "/installer/{platform}/health",
                get(tunnel_release::installer_health),
            )
            .route(
                "/installer/{platform}",
                get(tunnel_release::installer_proxy),
            );

        // `/api/setup/…` — the unified `meshharbor-setup` wizard's proxy. The
        // static `/install.sh` + `/install.ps1` segments win over `/{platform}`.
        //
        // FR-102 P3b — `/diagnostics` is static too, so it wins over the
        // `/{platform}` catch-all for EVERY method: `POST` is the wizard's
        // opt-in diagnostics (body capped by its own layer; the handler
        // answers the empty 404 while `growth.setup_diagnostics` is off),
        // and a `GET /api/setup/diagnostics` is now a 405 where it used to
        // fall into the proxy and be refused as an unknown platform (400).
        // `GET /api/setup/diagnostics/health` still reaches the proxy's
        // `/{platform}/health` and is refused there as before.
        let public_setup = Router::new()
            .route("/latest-release", get(setup_release::setup_latest_release))
            .route("/install.sh", get(setup_release::install_script_sh))
            .route(
                "/install-router.sh",
                get(setup_release::install_script_router_sh),
            )
            .route("/install.ps1", get(setup_release::install_script_ps1))
            .route(
                "/diagnostics",
                post(setup_diagnostics::ingest)
                    .layer(DefaultBodyLimit::max(setup_diagnostics::MAX_BODY_BYTES)),
            )
            .route(
                "/{platform}/health",
                get(setup_release::setup_installer_health),
            )
            .route("/{platform}", get(setup_release::setup_installer_proxy));

        // `/api/releases/refresh` — bearer-authenticated cache-bust called by
        // the release workflows on every published tag.
        let releases = Router::new().route("/refresh", post(releases::refresh));

        // MeshHarbor 8.0.0 — Device tags (`PUT /agents/{aid}/tags`), batch upgrade
        // (`POST /agents/batch/upgrade`), Wake-on-LAN (`POST /agents/{aid}/wol`),
        // and safe power control (`POST /agents/{aid}/power`).
        let agents_v8 = Router::new()
            .route("/{agent_id}/tags", put(agent::set_agent_tags))
            .route("/{agent_id}/wol", post(wol::wake_agent_wol))
            .route("/{agent_id}/power", post(wol::power_control_agent))
            .route("/batch/upgrade", post(agent::batch_upgrade_agents));

        // MeshHarbor 8.0.0 — Unified Alerting Rules & Events.
        let alerts_routes = Router::new()
            .route("/rules", get(alerts::list_rules).post(alerts::create_rule))
            .route(
                "/rules/{id}",
                axum::routing::patch(alerts::patch_rule).delete(alerts::delete_rule),
            )
            .route("/events", get(alerts::list_events));

        Router::new()
            .nest("/tenant/{tenant_id}/agent", agent)
            .nest("/tenant/{tenant_id}/exec", exec_jobs::routes())
            .nest("/tenant/{tenant_id}/agents", agents_v8)
            .nest("/tenant/{tenant_id}/alerts", alerts_routes)
            .nest("/tenant/{tenant_id}/gpu", gpu_routes)
            .nest("/tenant/{tenant_id}/exec-audit", exec_audit)
            .nest("/tenant/{tenant_id}/external-access", external_access)
            .nest("/tenant/{tenant_id}/external-rc-audit", external_rc_audit)
            .nest("/tenant/{tenant_id}/exec-settings", exec_settings)
            .route(
                "/tenant/{tenant_id}/grants",
                get(grant_routes::get)
                    .put(grant_routes::save)
                    .layer(DefaultBodyLimit::max(256 * 1024)),
            )
            .route(
                "/tenant/{tenant_id}/grants/check",
                post(grant_routes::check).layer(DefaultBodyLimit::max(256 * 1024)),
            )
            .route(
                "/tenant/{tenant_id}/grants/pair",
                get(grant_routes::pair_status)
                    .post(grant_routes::pair)
                    .delete(grant_routes::unpair)
                    .layer(DefaultBodyLimit::max(1024)),
            )
            .route(
                "/tenant/{tenant_id}/management-devices",
                get(grant_routes::get_management_devices)
                    .put(grant_routes::set_management_devices)
                    .layer(DefaultBodyLimit::max(64 * 1024)),
            )
            .nest("/tenant/{tenant_id}/keep-busy-settings", keep_busy_settings)
            .nest("/tenant/{tenant_id}/keep-busy-history", keep_busy_history)
            .nest(
                "/tenant/{tenant_id}/ephemeral-key-settings",
                ephemeral_key_settings,
            )
            .nest("/log", log)
            .nest("/agent", public_agent)
            .nest("/consent", public_consent)
            .nest("/tunnel", public_tunnel_release)
            .nest("/setup", public_setup)
            .nest("/releases", releases)
            // Device login (`mh login`): anonymous start + exchange, the
            // approval pair behind a session. Bodies are tiny by contract.
            .route(
                "/native/device-login",
                post(device_login::start).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/device-login/presence",
                post(device_login::presence).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/device-login/preview",
                post(device_login::preview).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/device-login/decision",
                post(device_login::decide).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/device-login/exchange",
                post(device_login::exchange).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route("/platform/managed-devices", get(managed_intake::list))
            .route(
                "/platform/managed-devices/{request_id}/decision",
                post(managed_intake::decision).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route("/native/managed-devices/offer", get(managed_intake::offer))
            .route(
                "/native/managed-devices",
                post(managed_intake::create).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/managed-devices/{request_id}/poll",
                post(managed_intake::poll).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/managed-devices/{request_id}/cancel",
                post(managed_intake::cancel).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/managed-devices/redeem",
                post(device_invite::managed_redeem::redeem)
                    .layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/platform/invite-cleanup-retry",
                post(invite_cleanup_retry::request).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            // Temporary devices: the inviter's create / list / revoke, and the
            // device's anonymous redemption of the code.
            .route(
                "/tenant/{tenant_id}/device-invite",
                get(device_invite::list)
                    .post(device_invite::create)
                    .layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/tenant/{tenant_id}/device-invite/{invite_id}",
                delete(device_invite::revoke),
            )
            .route(
                "/tenant/{tenant_id}/device-invite/{invite_id}/renew",
                post(device_invite::renew).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            .route(
                "/native/device-invite/redeem",
                post(device_invite::redeem).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/native/device-invite/preview",
                post(device_invite::preview).layer(axum::extract::DefaultBodyLimit::max(4096)),
            )
            // The device owner's side: invitations its devices accepted.
            .route(
                "/tenant/{tenant_id}/device-grants",
                get(device_invite::host_list),
            )
            .route(
                "/tenant/{tenant_id}/device-grants/{invite_id}",
                delete(device_invite::host_end),
            )
            // FR-130 — the resume scope, for platform admins only (the 404
            // every `/api/admin/*` route gives anyone else).
            .route(
                "/admin/rc-resume-scope",
                get(resume_scope::get_scope).put(resume_scope::put_scope),
            )
            .with_state(self.clone())
    }

    fn ws(&self) -> meshharbor_core::WsRegistration {
        meshharbor_core::WsRegistration {
            handlers: vec![meshharbor_core::WsHandlerSpec {
                role: meshharbor_core::Role::User,
                namespace: "gpu",
                handler: Arc::new(gpu::ws::GpuWs {
                    state: self.clone(),
                }),
            }],
            upgrades: Vec::new(),
        }
    }

    /// The PostgreSQL tables and indexes this module owns, matching
    /// `crates/db/migrations/0001_initial.sql` verbatim for startup `pg_catalog`
    /// verification and retention sweeps.
    fn indexes(&self) -> Vec<IndexSet> {
        vec![
            // The agent socket records private business source observations
            // (core business_authority). Their expiry index must exist whenever
            // fleet runs, not only when the network module is mounted; the
            // network module declares the same idempotent spec for clients.
            IndexSet {
                collection: meshharbor_core::business_authority::OBSERVATIONS_COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_business_conn_obs_expires_at", &["expires_at"]),
                    btree_index(
                        "idx_business_conn_obs_tenant_device",
                        &["tenant_id", "device_id", "closed_at"],
                    ),
                ],
                retention: Some(RetentionRule {
                    table: meshharbor_core::business_authority::OBSERVATIONS_COLLECTION,
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: "consent_requests",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_consent_requests_token", &["token"]),
                    btree_index("idx_consent_requests_session_id", &["session_id"]),
                    btree_index("idx_consent_requests_expires_at", &["expires_at"]),
                ],
                retention: Some(RetentionRule {
                    table: "consent_requests",
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: "agents",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_agents_tenant_machine", &["tenant_id", "machine_id"]),
                    // FR-52 — globally unique connect code; tombstones retain their
                    // code forever so it can never be recycled onto another device.
                    unique_partial_index(
                        "uq_agents_connect_code",
                        &["connect_code"],
                        "connect_code IS NOT NULL",
                    ),
                    btree_index("idx_agents_tenant_status", &["tenant_id", "status"]),
                    btree_index("idx_agents_owner_user_id", &["owner_user_id"]),
                    // FR-51 — partial ephemeral reaper index (keeps last_seen_at out
                    // of ALL agent indexes so heartbeat updates stay 100% HOT).
                    partial_index(
                        "idx_agents_ephemeral_reap",
                        &["tenant_id"],
                        "ephemeral = TRUE AND deleted_at IS NULL",
                    ),
                    // FR-139 — GPU server fleet sweep.
                    partial_index(
                        "idx_agents_gpu_server_live",
                        &["gpu_server", "deleted_at"],
                        "gpu_server = TRUE AND deleted_at IS NULL",
                    ),
                    // Partial presence & live-fleet indexes eliminating full scans.
                    partial_index(
                        "idx_agents_live_status",
                        &["deleted_at", "status"],
                        "deleted_at IS NULL",
                    ),
                    partial_index(
                        "idx_agents_live_last_presence",
                        &["deleted_at", "last_presence"],
                        "deleted_at IS NULL",
                    ),
                    partial_index("idx_agents_tenant_live", &["tenant_id"], "deleted_at IS NULL"),
                    partial_index(
                        "idx_agents_external_contained",
                        &["tenant_id"],
                        "external_contained = TRUE AND deleted_at IS NULL",
                    ),
                    partial_index(
                        "idx_agents_machine_id",
                        &["machine_id"],
                        "machine_id <> '' AND deleted_at IS NULL",
                    ),
                ],
                retention: None,
            },
            IndexSet {
                collection: "agent_crashes",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index(
                        "idx_agent_crashes_tenant_agent_crashed",
                        &["tenant_id", "agent_id", "crashed_at_unix DESC"],
                    ),
                    btree_index("idx_agent_crashes_reported_at", &["reported_at"]),
                ],
                retention: Some(RetentionRule {
                    table: "agent_crashes",
                    timestamp_column: "reported_at",
                    ttl_secs: 30 * 24 * 60 * 60,
                }),
            },
            IndexSet {
                collection: "enrollment_keys",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_enrollment_keys_jti", &["jti"]),
                    btree_index(
                        "idx_enrollment_keys_tenant_created",
                        &["tenant_id", "created_at DESC"],
                    ),
                ],
                retention: None,
            },
            // FR-51 P2 — one row per successful key use (90-day retention).
            IndexSet {
                collection: "enrollment_key_uses",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index(
                        "idx_enrollment_key_uses_tenant_key_created",
                        &["tenant_id", "key_id", "created_at DESC"],
                    ),
                    btree_index("idx_enrollment_key_uses_agent_id", &["agent_id"]),
                    btree_index("idx_enrollment_key_uses_created_at", &["created_at"]),
                ],
                retention: Some(RetentionRule {
                    table: "enrollment_key_uses",
                    timestamp_column: "created_at",
                    ttl_secs: 90 * 24 * 60 * 60,
                }),
            },
            // FR-102 P3 — standard enrollment token issuance ledger (90-day retention).
            IndexSet {
                collection: meshharbor_services::dao::enroll_token_issued::ENROLL_TOKEN_ISSUED,
                pre_ops: Vec::new(),
                indexes: vec![btree_index(
                    "idx_enroll_token_issued_issued_tenant",
                    &["issued_at", "tenant_id"],
                )],
                retention: Some(RetentionRule {
                    table: meshharbor_services::dao::enroll_token_issued::ENROLL_TOKEN_ISSUED,
                    timestamp_column: "issued_at",
                    ttl_secs:
                        meshharbor_services::dao::enroll_token_issued::ENROLL_TOKEN_ISSUED_TTL_SECS,
                }),
            },
            // FR-102 P3b — opt-in setup wizard step diagnostics (90-day retention).
            IndexSet {
                collection: meshharbor_services::dao::setup_diagnostics::SETUP_DIAGNOSTICS,
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_setup_diagnostics_run", &["run"]),
                    btree_index("idx_setup_diagnostics_ts", &["ts"]),
                ],
                retention: Some(RetentionRule {
                    table: meshharbor_services::dao::setup_diagnostics::SETUP_DIAGNOSTICS,
                    timestamp_column: "ts",
                    ttl_secs:
                        meshharbor_services::dao::setup_diagnostics::SETUP_DIAGNOSTICS_TTL_SECS,
                }),
            },
            // FR-52 — external-access decision log (90-day retention).
            IndexSet {
                collection: "external_rc_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_external_rc_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_external_rc_audit_agent_at", &["agent_id", "at DESC"]),
                    btree_index(
                        "idx_external_rc_audit_tenant_user_at",
                        &["tenant_id", "user_id", "at DESC"],
                    ),
                    btree_index("idx_external_rc_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "external_rc_audit",
                    timestamp_column: "at",
                    ttl_secs: 90 * 24 * 60 * 60,
                }),
            },
            IndexSet {
                collection: "exec_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_exec_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_exec_audit_agent_at", &["agent_id", "at DESC"]),
                    btree_index(
                        "idx_exec_audit_tenant_user_at",
                        &["tenant_id", "user_id", "at DESC"],
                    ),
                    btree_index("idx_exec_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "exec_audit",
                    timestamp_column: "at",
                    ttl_secs: 30 * 24 * 60 * 60,
                }),
            },
            // FR-94 — commands waiting for a Windows device's SYSTEM service.
            IndexSet {
                collection: "exec_pending",
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_exec_pending_request_id", &["request_id"]),
                    btree_index("idx_exec_pending_expires_at", &["expires_at"]),
                ],
                retention: Some(RetentionRule {
                    table: "exec_pending",
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            IndexSet {
                collection: "config_audit",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_config_audit_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index("idx_config_audit_agent_at", &["agent_id", "at DESC"]),
                    btree_index(
                        "idx_config_audit_tenant_user_at",
                        &["tenant_id", "user_id", "at DESC"],
                    ),
                    btree_index("idx_config_audit_at", &["at"]),
                ],
                retention: Some(RetentionRule {
                    table: "config_audit",
                    timestamp_column: "at",
                    ttl_secs: 90 * 24 * 60 * 60,
                }),
            },
            // FR-133 — permanent device move audit.
            IndexSet {
                collection: device_move::AUDIT_COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index(
                        "idx_device_move_audit_tenant_created",
                        &["tenant_id", "created_at DESC"],
                    ),
                    btree_index(
                        "idx_device_move_audit_agent_created",
                        &["agent_id", "created_at DESC"],
                    ),
                ],
                retention: None,
            },
            IndexSet {
                collection: "agent_logs",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index(
                        "idx_agent_logs_tenant_agent_created",
                        &["tenant_id", "agent_id", "created_at DESC"],
                    ),
                    btree_index(
                        "idx_agent_logs_tenant_user_created",
                        &["tenant_id", "user_id", "created_at DESC"],
                    ),
                    btree_index(
                        "idx_agent_logs_tenant_source_created",
                        &["tenant_id", "source", "created_at DESC"],
                    ),
                    btree_index("idx_agent_logs_tenant_session", &["tenant_id", "session_id"]),
                    btree_index("idx_agent_logs_created_at", &["created_at"]),
                ],
                retention: Some(RetentionRule {
                    table: "agent_logs",
                    timestamp_column: "created_at",
                    ttl_secs: 3 * 24 * 60 * 60,
                }),
            },
            // FR-92 P7 — permanent keep-busy history (deliberately no TTL).
            IndexSet {
                collection: "keep_busy_events",
                pre_ops: Vec::new(),
                indexes: vec![
                    btree_index("idx_keep_busy_events_tenant_at", &["tenant_id", "at DESC"]),
                    btree_index(
                        "idx_keep_busy_events_tenant_agent_at",
                        &["tenant_id", "agent_id", "at DESC"],
                    ),
                ],
                retention: None,
            },
            // Device login (`mh login`) requests.
            IndexSet {
                collection: device_login::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index("uq_device_login_user_code_hash", &["user_code_hash"]),
                    unique_index("uq_device_login_device_code_hash", &["device_code_hash"]),
                    btree_index("idx_device_login_enrollment_jti", &["enrollment_jti"]),
                    btree_index("idx_device_login_client_state", &["client_hash", "state"]),
                    btree_index("idx_device_login_expires_at", &["expires_at"]),
                ],
                retention: Some(RetentionRule {
                    table: device_login::COLLECTION,
                    timestamp_column: "expires_at",
                    ttl_secs: 0,
                }),
            },
            // Temporary-device invitations (permanent history, partial pending queues + GIN hosts).
            IndexSet {
                collection: device_invite::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_partial_index(
                        "uq_device_invites_open_code_hash",
                        &["code_hash"],
                        "state = 'open'",
                    ),
                    btree_index("idx_device_invites_token_jti", &["token_jti"]),
                    btree_index("idx_device_invites_agent_state", &["agent_id", "state"]),
                    btree_index(
                        "idx_device_invites_tenant_created",
                        &["tenant_id", "created_at DESC"],
                    ),
                    btree_index(
                        "idx_device_invites_state_access_until",
                        &["state", "access_until"],
                    ),
                    gin_index("idx_device_invites_hosts_gin", &["hosts"]),
                    partial_index(
                        "idx_device_invites_removal_pending",
                        &["id"],
                        "removal_pending = TRUE",
                    ),
                    partial_index(
                        "idx_device_invites_revocation_pending",
                        &["id"],
                        "revocation_pending = TRUE",
                    ),
                    partial_index(
                        "idx_device_invites_projection_sync_pending",
                        &["id"],
                        "projection_sync_pending = TRUE",
                    ),
                    partial_index(
                        "idx_device_invites_activation_pending",
                        &["id"],
                        "activation_pending = TRUE",
                    ),
                    partial_index(
                        "idx_device_invites_device_proof_hash",
                        &["device_proof_hash"],
                        "device_proof_hash IS NOT NULL",
                    ),
                ],
                retention: None,
            },
            // FR-130 — the resume scope: UNIQUE NULLS NOT DISTINCT (kind, target_id).
            IndexSet {
                collection: meshharbor_services::dao::rc_resume_scope::RC_RESUME_SCOPE,
                pre_ops: Vec::new(),
                indexes: vec![unique_nulls_not_distinct(
                    "uq_rc_resume_scope_kind_target",
                    &["kind", "target_id"],
                )],
                retention: None,
            },
            // FR-139 — latest GPU telemetry snapshot per marked device.
            IndexSet {
                collection: gpu::SNAPSHOT_COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![btree_index("idx_gpu_snapshot_tenant_id", &["tenant_id"])],
                retention: None,
            },
            // FR-139 — 1-minute GPU history buckets (3-day retention).
            IndexSet {
                collection: gpu::history::COLL_1M,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index(
                        "uq_stats_gpu_key",
                        &["tenant_id", "agent_id", "uuid", "ts"],
                    ),
                    btree_index("idx_stats_gpu_tenant_ts", &["tenant_id", "ts"]),
                    btree_index("idx_stats_gpu_ts", &["ts"]),
                ],
                retention: Some(RetentionRule {
                    table: gpu::history::COLL_1M,
                    timestamp_column: "ts",
                    ttl_secs: gpu::history::TTL_1M_SECS,
                }),
            },
            // FR-139 — 1-hour GPU history rollups (90-day retention).
            IndexSet {
                collection: gpu::history::COLL_1H,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index(
                        "uq_stats_gpu_1h_key",
                        &["tenant_id", "agent_id", "uuid", "ts"],
                    ),
                    btree_index("idx_stats_gpu_1h_tenant_ts", &["tenant_id", "ts"]),
                    btree_index("idx_stats_gpu_1h_ts", &["ts"]),
                ],
                retention: Some(RetentionRule {
                    table: gpu::history::COLL_1H,
                    timestamp_column: "ts",
                    ttl_secs: gpu::history::TTL_1H_SECS,
                }),
            },
            // FR-139 — 1-day GPU history rollups (730-day retention).
            IndexSet {
                collection: gpu::history::COLL_1D,
                pre_ops: Vec::new(),
                indexes: vec![
                    unique_index(
                        "uq_stats_gpu_1d_key",
                        &["tenant_id", "agent_id", "uuid", "ts"],
                    ),
                    btree_index("idx_stats_gpu_1d_tenant_ts", &["tenant_id", "ts"]),
                    btree_index("idx_stats_gpu_1d_ts", &["ts"]),
                ],
                retention: Some(RetentionRule {
                    table: gpu::history::COLL_1D,
                    timestamp_column: "ts",
                    ttl_secs: gpu::history::TTL_1D_SECS,
                }),
            },
            // FR-139 — per-user GPU alert rules (owner-only).
            IndexSet {
                collection: gpu::alerts::RULES_COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![unique_index(
                    "uq_gpu_alert_rules_tenant_user",
                    &["tenant_id", "user_id"],
                )],
                retention: None,
            },
            // FR-139 — per-user GPU bot channels (masked credentials, owner-only).
            IndexSet {
                collection: gpu::bots::COLLECTION,
                pre_ops: Vec::new(),
                indexes: vec![btree_index(
                    "idx_gpu_alert_channels_tenant_user_created",
                    &["tenant_id", "user_id", "created_at DESC"],
                )],
                retention: None,
            },
        ]
    }

    /// Phase A-1 graceful shutdown: cancel local agent sockets FIRST so
    /// producers stop, run conditional bulk-offline + Redis presence release,
    /// then flush all pending telemetry & heartbeat buffers (`P1-11`, `P1-13`).
    fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send {
        let state = self.clone();
        async move {
            state.cancel_and_offline_agents().await;
            state.flush_all_buffers().await;
        }
    }
}

/// Single process-wide 5 s batched agent admission reconciler.
///
/// Replaces per-socket periodic polling (`2 * N / interval` QPS) with at most
/// 2 batched `WHERE id = ANY($1::text[])` queries every 5 s (**0.40 QPS** total
/// regardless of fleet size, **0 QPS** when no agents are connected). Warms
/// `core.control_cache.{agent_admission, user_admission}` and immediately wakes
/// any revoked socket via its `LiveAgentAdmission::revoke` notifier. Transient
/// PostgreSQL errors or timeouts fail open so a momentary DB blip never
/// mass-disconnects an authenticated fleet.
fn spawn_agent_admission_reconciler(state: FleetState) {
    tokio::spawn(async move {
        let cadence = meshharbor_core::admission::admission_watchdog_interval(
            &state.settings.app.environment,
        )
        .min(std::time::Duration::from_secs(5));
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + cadence, cadence);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            reconcile_live_agent_admissions_once(&state).await;
        }
    });
}

async fn reconcile_live_agent_admissions_once(state: &FleetState) {
    use sqlx::Row;
    use std::collections::{HashMap, HashSet};

    // Snapshot without holding any DashMap shard lock across `.await`.
    let snapshot: Vec<(ObjectId, LiveAgentAdmission)> = state
        .live_agent_admissions
        .iter()
        .map(|e| (*e.key(), e.value().clone()))
        .collect();
    if snapshot.is_empty() {
        return;
    }

    // Fail-closed immediately on a misconfigured account-approval policy.
    if state.settings.auth.account_approval.enabled
        && meshharbor_core::admission::owner_id(&state.settings.auth.account_approval).is_err()
    {
        for (_, entry) in &snapshot {
            entry.revoke.notify_one();
        }
        return;
    }

    let agent_ids: Vec<ObjectId> = snapshot.iter().map(|(id, _)| *id).collect();
    let agent_rows = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        state.agents.find_admission_facts_batch(&agent_ids),
    )
    .await
    {
        Ok(Ok(rows)) => rows,
        Ok(Err(e)) => {
            tracing::warn!(count = agent_ids.len(), %e, "batched agent admission reconciler lookup failed; retaining active sockets");
            return;
        }
        Err(_) => {
            tracing::warn!(count = agent_ids.len(), "batched agent admission reconciler timed out; retaining active sockets");
            return;
        }
    };

    let mut by_agent: HashMap<ObjectId, meshharbor_services::dao::agent::AgentAdmissionFacts> =
        HashMap::with_capacity(agent_rows.len());
    for facts in agent_rows {
        state
            .core
            .control_cache
            .agent_admission
            .put_direct(facts.id, Some(facts.clone()));
        by_agent.insert(facts.id, facts);
    }

    let mut survivors: Vec<(ObjectId, ObjectId, LiveAgentAdmission)> =
        Vec::with_capacity(snapshot.len());
    let mut owner_ids: HashSet<ObjectId> = HashSet::new();

    for (agent_id, entry) in snapshot {
        let Some(facts) = by_agent.get(&agent_id) else {
            // Authoritative absence from `WHERE id = ANY($1::text[])` (hard-deleted / reaped).
            state
                .core
                .control_cache
                .agent_admission
                .put_direct(agent_id, None);
            state
                .core
                .control_cache
                .invalidate_agent_row(entry.tenant_id, agent_id);
            entry.revoke.notify_one();
            continue;
        };
        let refused = facts.tenant_id != entry.tenant_id
            || auth_agent::refusal_reason_parts(facts.deleted_at.is_some(), facts.status).is_some()
            || auth_agent::generation_refusal(
                entry.presented_generation,
                facts.token_gen,
                state.settings.rc.token_generation_check,
            )
            .is_some();
        if refused {
            state
                .core
                .control_cache
                .invalidate_agent_row(entry.tenant_id, agent_id);
            entry.revoke.notify_one();
            continue;
        }
        // Keep tracked owner current if device ownership was reassigned.
        if facts.owner_user_id != entry.owner_user_id
            && let Some(mut slot) = state.live_agent_admissions.get_mut(&agent_id)
            && slot.conn_id == entry.conn_id
        {
            slot.owner_user_id = facts.owner_user_id;
        }
        owner_ids.insert(facts.owner_user_id);
        survivors.push((agent_id, facts.owner_user_id, entry));
    }

    if !state.settings.auth.account_approval.enabled || survivors.is_empty() {
        return;
    }

    let owner_vec: Vec<ObjectId> = owner_ids.into_iter().collect();
    let user_rows = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sqlx::query(
            "SELECT id, account_approval, deleted_at \
             FROM users \
             WHERE id = ANY($1::text[])",
        )
        .bind(&owner_vec)
        .fetch_all(state.core.db.pool()),
    )
    .await
    {
        Ok(Ok(rows)) => rows,
        Ok(Err(e)) => {
            tracing::warn!(owners = owner_vec.len(), %e, "batched user admission reconciler lookup failed; retaining active sockets");
            return;
        }
        Err(_) => {
            tracing::warn!(owners = owner_vec.len(), "batched user admission reconciler timed out; retaining active sockets");
            return;
        }
    };

    let mut by_user: HashMap<ObjectId, meshharbor_services::dao::user::UserAdmissionFacts> =
        HashMap::with_capacity(user_rows.len());
    for row in user_rows {
        let Ok(id) = row.try_get::<ObjectId, _>("id") else {
            continue;
        };
        let approval_json: serde_json::Value = row
            .try_get("account_approval")
            .unwrap_or_else(|_| serde_json::json!({}));
        let account_approval =
            serde_json::from_value(approval_json).unwrap_or_default();
        let deleted_at: Option<meshharbor_id::DbDateTime> =
            row.try_get("deleted_at").unwrap_or(None);
        let facts = meshharbor_services::dao::user::UserAdmissionFacts {
            id,
            account_approval,
            deleted_at,
        };
        state
            .core
            .control_cache
            .user_admission
            .put_direct(id, facts.clone());
        by_user.insert(id, facts);
    }

    for (_agent_id, owner_uid, entry) in survivors {
        let authorized = match by_user.get(&owner_uid) {
            Some(uf) => meshharbor_core::admission::require_user_facts(
                &state.core,
                uf.id,
                uf.account_approval.state,
                uf.deleted_at.is_some(),
                uf.account_approval.revision,
                None,
            )
            .is_ok(),
            // Authoritative absence: owner row gone.
            None => false,
        };
        if !authorized {
            entry.revoke.notify_one();
        }
    }
}

/// Snapshot online `(agent_id, token)` entries out of `agent_presence_tokens`
/// BEFORE running the pipelined async Redis refresh loop, so no `DashMap`
/// shard read guard is ever held across an `.await` point.
async fn refresh_agent_presence_tokens<O, F, Fut>(
    tokens: &DashMap<ObjectId, String>,
    is_online: O,
    mut refresh: F,
) where
    O: Fn(ObjectId) -> bool,
    F: FnMut(ObjectId, String) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use futures::StreamExt;

    let snapshot: Vec<(ObjectId, String)> = tokens
        .iter()
        .filter(|entry| is_online(*entry.key()))
        .map(|entry| (*entry.key(), entry.value().clone()))
        .collect();
    futures::stream::iter(
        snapshot
            .into_iter()
            .map(|(agent_id, token)| refresh(agent_id, token)),
    )
    .buffer_unordered(32)
    .collect::<Vec<()>>()
    .await;
}

#[cfg(test)]
mod presence_refresh_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[test]
    fn refresh_agent_presence_tokens_drops_shard_locks_before_await() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("2-worker runtime");

        let done = Arc::new(AtomicBool::new(false));
        let done_flag = done.clone();
        let worker = std::thread::spawn(move || {
            rt.block_on(async move {
                let map: Arc<DashMap<ObjectId, String>> = Arc::new(DashMap::new());
                let agent_id = ObjectId::new();
                let offline_id = ObjectId::new();
                map.insert(agent_id, "tok-agent".to_string());
                map.insert(offline_id, "tok-offline".to_string());

                let entered = Arc::new(tokio::sync::Notify::new());
                let release = Arc::new(tokio::sync::Notify::new());

                let map_r = map.clone();
                let entered_r = entered.clone();
                let release_r = release.clone();
                let refresh_task = tokio::spawn(async move {
                    refresh_agent_presence_tokens(
                        &map_r,
                        |id| id == agent_id,
                        |id, _tok| {
                            assert_eq!(id, agent_id, "offline agent must be filtered out");
                            let entered = entered_r.clone();
                            let release = release_r.clone();
                            async move {
                                entered.notify_one();
                                release.notified().await;
                            }
                        },
                    )
                    .await;
                });

                entered.notified().await;

                let m1 = map.clone();
                let m2 = map.clone();
                let r1 = tokio::spawn(async move { m1.remove(&agent_id) });
                let r2 = tokio::spawn(async move { m2.remove(&agent_id) });
                let (o1, o2) = tokio::join!(r1, r2);
                assert!(o1.unwrap().is_some() || o2.unwrap().is_some());

                release.notify_one();
                refresh_task.await.unwrap();
                done_flag.store(true, Ordering::Release);
            });
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !done.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            done.load(Ordering::Acquire),
            "refresh_agent_presence_tokens deadlocked concurrent DashMap::remove on a 2-worker runtime"
        );
        worker.join().unwrap();
    }
}
