// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Typed Revisioned `DeviceVPNService` (`wave1_api_contracts.md §1.7`).
//!
//! Guarantees:
//! - Single device-owned authoritative revision (`revision`), monotonic `revision_epoch`,
//!   bounded `command_id` idempotency cache (256 entries), and authoritative config snapshots
//!   (`app_rules`, `game_boost`, `router_lan_policy`) persisted in ONE single atomic file
//!   (`device-vpn-service.json`, `0600`).
//! - Standalone projection files (`app-rules.json`, `game-boost.json`, `router-lan-policy.json`)
//!   are mirrored best-effort AFTER the single atomic primary commit succeeds and are reconciled
//!   automatically from `device-vpn-service.json` on startup, guaranteeing 100% crash consistency
//!   between config and revision across any crash boundary.
//! - Persistence failure ALWAYS propagates (never returns `ok: true` when durable state commit
//!   fails!), rolls back Mihomo overrides, `dns.fake-ip-filter`, and runtime mutations (`Start`,
//!   `Stop`, `SetMode`, `SetRouteMode`, `SelectProxy`, `SwitchTemplate`), and surfaces any
//!   rollback failure explicitly while bumping `revision_epoch` monotonically so callers resync.
//! - Unreadable or corrupt `device-vpn-service.json` with no valid recovery journal NEVER resets
//!   to `(rev=0, epoch=1)`: it quarantines the corrupt file and advances to a fresh monotonic
//!   `revision_epoch = now_unix_ms().max(2)` so stale clients receive a CAS conflict.
//! - Compare-And-Swap (`expected_revision` + `revision_epoch`): on mismatch, builds the conflict
//!   snapshot under the SAME mutex boundary so response revision and snapshot revision always agree.
//! - Routes EVERY VPN mutation (WS `VpnCommand`, LocalAPI `/api/local/vpn/command`, direct
//!   `PUT /api/local/vpn/app-rules`, `PUT /api/local/vpn/game-boost`, `PUT /api/local/router/lan-policy`)
//!   through the single serialized revisioned execution path.
//! - Telemetry probes run completely OUTSIDE the global command mutex.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::vpn_policy::{
    DeviceVpnCommandEnvelope, DeviceVpnCommandResponse, DeviceVpnOperation, GameBoostConfig,
    VpnAppRulesPayload,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

const STATE_FILE: &str = "device-vpn-service.json";
const JOURNAL_FILE: &str = "device-vpn-service.journal.json";
const EPOCH_RECOVERY_MARKER_FILE: &str = "device-vpn-service.epoch-recovery";
const EPOCH_RECOVERY_BACKUP_MARKER_FILE: &str = "device-vpn-service.epoch-recovery.fence";
#[cfg(feature = "vpn-client")]
const ROUTER_LAN_POLICY_FILE: &str = "router-lan-policy.json";
#[cfg(feature = "vpn-client")]
const BEGIN_LAN_POLICY_MARKER: &str = "  # BEGIN MESHHARBOR LAN POLICY";
#[cfg(feature = "vpn-client")]
const END_LAN_POLICY_MARKER: &str = "  # END MESHHARBOR LAN POLICY";
const MAX_IDEMPOTENCY_ENTRIES: usize = 256;
const CLOCK_SKEW_GRACE_MS: u64 = 15_000;

/// Prior runtime snapshot for restoring state-mutating VPN operations (`Start`, `Stop`,
/// `SetMode`, `SetRouteMode`, `SelectProxy`, `SwitchTemplate`) when durable revision commit fails.
#[cfg(feature = "vpn-client")]
#[derive(Debug, Clone)]
enum RuntimeRollback {
    ApplyGateway {
        enabled: bool,
        gateway_mode: String,
        restore_system_proxy: Option<bool>,
    },
    RouteMode {
        route_mode: String,
    },
    SelectProxy {
        group: String,
        prior_member: Option<String>,
    },
    TemplatePreset {
        template_preset: String,
    },
}

/// Rollback bundle capturing the exact prior Mihomo override, DNS filter, or live runtime
/// state for a staged mutation so any failure during atomic `device-vpn-service.json` commit
/// restores runtime truth and surfaces every restoration error explicitly.
#[derive(Default)]
struct ConfigRollback {
    #[cfg(feature = "vpn-client")]
    prior_override: Option<Option<String>>,
    #[cfg(feature = "vpn-client")]
    prior_filters: Option<Option<Vec<String>>>,
    /// Pre-commit in-memory `dns_fake_ip_filter` snapshot restored without touching disk
    /// when Game Boost rollback happens BEFORE `device-vpn-service.json` commits (`P1-05`).
    #[cfg(feature = "vpn-client")]
    prior_filters_in_memory: Option<Option<Vec<String>>>,
    #[cfg(feature = "vpn-client")]
    runtime: Option<RuntimeRollback>,
}

impl ConfigRollback {
    #[cfg(feature = "vpn-client")]
    fn runtime_only(runtime: RuntimeRollback) -> Self {
        Self {
            prior_override: None,
            prior_filters: None,
            prior_filters_in_memory: None,
            runtime: Some(runtime),
        }
    }

    async fn rollback(
        self,
        #[cfg(feature = "vpn-client")] vpn: Option<&Arc<super::VpnRuntimeManager>>,
        #[cfg(feature = "vpn-client")] reconcile_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
    ) -> Result<()> {
        #[cfg(not(feature = "vpn-client"))]
        {
            Ok(())
        }
        #[cfg(feature = "vpn-client")]
        {
            let needs_vpn = self.prior_filters.is_some()
                || self.prior_filters_in_memory.is_some()
                || self.prior_override.is_some()
                || self.runtime.is_some();
            if !needs_vpn {
                return Ok(());
            }
            let Some(vpn) = vpn else {
                anyhow::bail!("VPN runtime unavailable during rollback");
            };

            let mut errors: Vec<String> = Vec::new();
            if let Some(prev_mem_filters) = self.prior_filters_in_memory {
                match reconcile_guard {
                    Some(rg) => {
                        vpn.restore_dns_fake_ip_filter_in_memory_locked(rg, prev_mem_filters)
                            .await;
                    }
                    None => {
                        let rg = vpn.lock_reconcile().await;
                        vpn.restore_dns_fake_ip_filter_in_memory_locked(&rg, prev_mem_filters)
                            .await;
                    }
                }
            }
            if let Some(prev_filters) = self.prior_filters {
                let restore_res = match reconcile_guard {
                    Some(rg) => vpn.restore_dns_fake_ip_filter_locked(rg, prev_filters).await,
                    None => vpn.set_dns_fake_ip_filter_staged(prev_filters).await.map(|_| ()),
                };
                if let Err(e) = restore_res {
                    errors.push(format!("restore dns_fake_ip_filter failed: {e:#}"));
                }
            }
            if let Some(prev_ov) = self.prior_override {
                if let Err(e) = restore_global_override(vpn, prev_ov, reconcile_guard).await {
                    errors.push(format!("restore __global__ override failed: {e:#}"));
                }
            }
            if let Some(rt) = self.runtime {
                if let Err(e) = rollback_runtime_state(vpn, rt).await {
                    errors.push(format!("{e:#}"));
                }
            }

            if errors.is_empty() {
                Ok(())
            } else {
                anyhow::bail!("{}", errors.join("; "))
            }
        }
    }
}

/// Staged Game Boost payload & exact managed DNS filter diff carried into the single
/// atomic `device-vpn-service.json` commit (`P1-05`, `P1-06`).
struct StagedGameBoost {
    config: GameBoostConfig,
    owned_managed_filters: Vec<String>,
    removed_managed_filters: Vec<String>,
    filters_changed: bool,
}

/// Staged mutation output returned by [`DeviceVpnService::dispatch_operation_locked`]:
/// carries optional runtime/override rollback instructions plus any config snapshot to be
/// committed atomically inside `device-vpn-service.json` and mirrored best-effort afterward.
#[derive(Default)]
struct StagedOperation {
    rollback: Option<ConfigRollback>,
    next_app_rules: Option<VpnAppRulesPayload>,
    next_game_boost: Option<StagedGameBoost>,
}

impl StagedOperation {
    #[cfg(feature = "vpn-client")]
    fn none() -> Self {
        Self::default()
    }

    #[cfg(feature = "vpn-client")]
    fn with_rollback(rb: ConfigRollback) -> Self {
        Self {
            rollback: Some(rb),
            next_app_rules: None,
            next_game_boost: None,
        }
    }
}

/// Typed domain errors returned by [`DeviceVpnService`] direct mutation endpoints so
/// `local_http_api.rs` maps them accurately to HTTP 400 / 409 / 500 / 503.
#[derive(Debug, thiserror::Error)]
pub enum DeviceVpnServiceError {
    #[error("{0}")]
    Validation(String),
    #[error("override read failed: {0}")]
    OverrideRead(String),
    #[error("persistence failed: {0}")]
    Persistence(String),
    #[error("vpn runtime unavailable: {0}")]
    Unavailable(String),
    #[error("apply failed: {0}")]
    Apply(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedIdempotencyEntry {
    command_id: String,
    response: DeviceVpnCommandResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedServiceState {
    revision: u64,
    revision_epoch: u64,
    #[serde(default)]
    managed_game_fake_ip_filters: Vec<String>,
    /// Schema version for `managed_game_fake_ip_filters` ownership semantics:
    /// - `0`: legacy pre-upgrade state that recorded the entire preset list including
    ///   pre-existing user entries (conservatively migrated on load so user entries like
    ///   `+.steamcommunity.com` are NEVER deleted, `P1-06`).
    /// - `1`: strict newly-introduced ownership tracking.
    #[serde(default)]
    managed_filter_ownership_version: u8,
    /// Previously owned managed DNS fake-ip filters pending removal from
    /// `vpn-runtime-settings.json` on startup recovery if a crash occurs between
    /// `device-vpn-service.json` commit and `vpn-runtime-settings.json` write (`P1-05`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_remove_game_fake_ip_filters: Vec<String>,
    /// Epoch + revision at which Game Boost managed DNS filter changes were committed in
    /// `device-vpn-service.json` for idempotent startup reconciliation against
    /// `vpn-runtime-settings.json` across corruption-recovery epoch bumps (`P1-05`, `R5 P2-02`).
    #[serde(default)]
    game_boost_filter_sync_epoch: u64,
    #[serde(default)]
    game_boost_filter_sync_rev: u64,
    #[serde(default)]
    idempotency_entries: Vec<PersistedIdempotencyEntry>,
    /// Authoritative crash-consistent snapshot of App Split Tunneling rules committed
    /// atomically alongside `revision` in `device-vpn-service.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_rules: Option<VpnAppRulesPayload>,
    /// Authoritative crash-consistent snapshot of Game Accelerator config committed
    /// atomically alongside `revision` in `device-vpn-service.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    game_boost: Option<GameBoostConfig>,
    /// Authoritative crash-consistent snapshot of Router LAN policy committed
    /// atomically alongside `revision` in `device-vpn-service.json`.
    #[cfg(feature = "vpn-client")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    router_lan_policy: Option<StoredRouterLanPolicy>,
}

impl Default for PersistedServiceState {
    fn default() -> Self {
        Self {
            revision: 0,
            revision_epoch: 1,
            managed_game_fake_ip_filters: Vec::new(),
            managed_filter_ownership_version: 1,
            pending_remove_game_fake_ip_filters: Vec::new(),
            game_boost_filter_sync_epoch: 0,
            game_boost_filter_sync_rev: 0,
            idempotency_entries: Vec::new(),
            app_rules: None,
            game_boost: None,
            #[cfg(feature = "vpn-client")]
            router_lan_policy: None,
        }
    }
}

/// Explicit startup recovery blocker preserved until disk read / quarantine succeeds (`P1-R6-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StartupRecoveryBlock {
    None,
    PrimaryIoReadError(String),
    JournalIoReadError(String),
    QuarantinePending { paths: Vec<PathBuf>, error: String },
}

struct StartupLoadOutcome {
    state: PersistedServiceState,
    needs_epoch_recovery: bool,
    startup_block: StartupRecoveryBlock,
    epoch_marker_durable: bool,
}

struct ServiceInner {
    revision: u64,
    revision_epoch: u64,
    /// Set when a bumped `revision_epoch` (after rollback failure or corrupt-state recovery)
    /// could not be durably committed to disk; normal mutations are refused until
    /// `commit_state_durable` succeeds so a restart can never allow stale CAS tokens.
    needs_epoch_recovery: bool,
    /// Tracks whether the durable recovery-epoch fence marker is safely synced on disk.
    /// When `false` while `needs_epoch_recovery == true`, every recovery attempt retries
    /// writing the durable marker before/after attempting primary state commit.
    epoch_marker_durable: bool,
    /// Explicit startup I/O or quarantine blocker (`P1-R6-02`): while non-`None`, runtime
    /// recovery MUST retry the original startup read/quarantine from disk FIRST and MUST
    /// NEVER commit replacement placeholder state or delete the journal if it still fails.
    startup_block: StartupRecoveryBlock,
    managed_game_fake_ip_filters: Vec<String>,
    pending_remove_game_fake_ip_filters: Vec<String>,
    game_boost_filter_sync_epoch: u64,
    game_boost_filter_sync_rev: u64,
    app_rules: Option<VpnAppRulesPayload>,
    game_boost: Option<GameBoostConfig>,
    #[cfg(feature = "vpn-client")]
    router_lan_policy: Option<StoredRouterLanPolicy>,
    idempotency_order: VecDeque<String>,
    idempotency_cache: HashMap<String, DeviceVpnCommandResponse>,
}

impl ServiceInner {
    fn hydrate_from_persisted(&mut self, persisted: PersistedServiceState) {
        self.revision = persisted.revision;
        self.revision_epoch = persisted.revision_epoch.max(1);
        self.managed_game_fake_ip_filters = persisted.managed_game_fake_ip_filters;
        self.pending_remove_game_fake_ip_filters = persisted.pending_remove_game_fake_ip_filters;
        self.game_boost_filter_sync_epoch = persisted.game_boost_filter_sync_epoch;
        self.game_boost_filter_sync_rev = persisted.game_boost_filter_sync_rev;
        self.app_rules = persisted.app_rules;
        self.game_boost = persisted.game_boost;
        #[cfg(feature = "vpn-client")]
        {
            self.router_lan_policy = persisted.router_lan_policy;
        }
        self.idempotency_order.clear();
        self.idempotency_cache.clear();
        for entry in persisted.idempotency_entries {
            if self.idempotency_cache.contains_key(&entry.command_id) {
                continue;
            }
            if self.idempotency_order.len() >= MAX_IDEMPOTENCY_ENTRIES {
                if let Some(oldest) = self.idempotency_order.pop_front() {
                    self.idempotency_cache.remove(&oldest);
                }
            }
            self.idempotency_order.push_back(entry.command_id.clone());
            self.idempotency_cache
                .insert(entry.command_id, entry.response);
        }
    }

    fn to_persisted(&self) -> PersistedServiceState {
        let mut entries = Vec::with_capacity(self.idempotency_order.len());
        for cmd_id in &self.idempotency_order {
            if let Some(resp) = self.idempotency_cache.get(cmd_id) {
                entries.push(PersistedIdempotencyEntry {
                    command_id: cmd_id.clone(),
                    response: resp.clone(),
                });
            }
        }
        PersistedServiceState {
            revision: self.revision,
            revision_epoch: self.revision_epoch,
            managed_game_fake_ip_filters: self.managed_game_fake_ip_filters.clone(),
            managed_filter_ownership_version: 1,
            pending_remove_game_fake_ip_filters: self.pending_remove_game_fake_ip_filters.clone(),
            game_boost_filter_sync_epoch: self.game_boost_filter_sync_epoch,
            game_boost_filter_sync_rev: self.game_boost_filter_sync_rev,
            idempotency_entries: entries,
            app_rules: self.app_rules.clone(),
            game_boost: self.game_boost.clone(),
            #[cfg(feature = "vpn-client")]
            router_lan_policy: self.router_lan_policy.clone(),
        }
    }
}

/// Persisted Router LAN Policy document (`router-lan-policy.json`).
#[cfg(feature = "vpn-client")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRouterLanPolicy {
    #[serde(default)]
    pub rules: Vec<meshharbor_vpn_core::router_lan_policy::LanClientRule>,
    #[serde(default = "default_router_proxy_group")]
    pub default_proxy_group: String,
    #[serde(default)]
    pub full_cone_supported: bool,
}

#[cfg(feature = "vpn-client")]
impl Default for StoredRouterLanPolicy {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_proxy_group: default_router_proxy_group(),
            full_cone_supported: false,
        }
    }
}

#[cfg(feature = "vpn-client")]
fn default_router_proxy_group() -> String {
    "🚀 节点选择".to_string()
}

/// Authoritative device-side `DeviceVPNService` mediating all local & remote VPN mutations.
pub struct DeviceVpnService {
    device_id: String,
    vpn_data_dir: PathBuf,
    #[cfg(feature = "vpn-client")]
    vpn: Option<Arc<super::VpnRuntimeManager>>,
    inner: Mutex<ServiceInner>,
}

impl DeviceVpnService {
    pub fn new(
        device_id: String,
        vpn_data_dir: PathBuf,
        #[cfg(feature = "vpn-client")] vpn: Option<Arc<super::VpnRuntimeManager>>,
    ) -> Arc<Self> {
        let outcome = load_state_with_recovery_full(&vpn_data_dir);
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut persisted = outcome.state;
        let needs_epoch_recovery = outcome.needs_epoch_recovery;
        let startup_block = outcome.startup_block;
        let epoch_marker_durable = outcome.epoch_marker_durable;
        if startup_block == StartupRecoveryBlock::None {
            reconcile_standalone_projections(&vpn_data_dir, &persisted);
            #[cfg(feature = "vpn-client")]
            if reconcile_runtime_dns_filters_on_startup(&vpn_data_dir, &persisted, vpn.as_ref()) {
                // `vpn-runtime-settings.json` has already applied all removals through
                // `persisted.game_boost_filter_sync_rev`; discard acknowledged removal records
                // so a later preset commit + crash cannot delete newly user-added filters (`R4 P1-04`)!
                persisted.pending_remove_game_fake_ip_filters.clear();
            }
        }
        let mut order = VecDeque::with_capacity(MAX_IDEMPOTENCY_ENTRIES);
        let mut cache = HashMap::with_capacity(MAX_IDEMPOTENCY_ENTRIES);
        for entry in persisted.idempotency_entries {
            if cache.contains_key(&entry.command_id) {
                continue;
            }
            if order.len() >= MAX_IDEMPOTENCY_ENTRIES {
                if let Some(oldest) = order.pop_front() {
                    cache.remove(&oldest);
                }
            }
            order.push_back(entry.command_id.clone());
            cache.insert(entry.command_id, entry.response);
        }
        Arc::new(Self {
            device_id,
            vpn_data_dir,
            #[cfg(feature = "vpn-client")]
            vpn,
            inner: Mutex::new(ServiceInner {
                revision: persisted.revision,
                revision_epoch: persisted.revision_epoch.max(1),
                needs_epoch_recovery,
                epoch_marker_durable,
                startup_block,
                managed_game_fake_ip_filters: persisted.managed_game_fake_ip_filters,
                pending_remove_game_fake_ip_filters: persisted.pending_remove_game_fake_ip_filters,
                game_boost_filter_sync_epoch: persisted.game_boost_filter_sync_epoch,
                game_boost_filter_sync_rev: persisted.game_boost_filter_sync_rev,
                app_rules: persisted.app_rules,
                game_boost: persisted.game_boost,
                #[cfg(feature = "vpn-client")]
                router_lan_policy: persisted.router_lan_policy,
                idempotency_order: order,
                idempotency_cache: cache,
            }),
        })
    }

    pub async fn needs_epoch_recovery(&self) -> bool {
        self.inner.lock().await.needs_epoch_recovery
    }

    pub async fn current_revision(&self) -> (u64, u64) {
        let g = self.inner.lock().await;
        (g.revision, g.revision_epoch)
    }

    pub fn vpn_data_dir(&self) -> &Path {
        &self.vpn_data_dir
    }

    /// Snapshot combining live VPN status, app rules, game boost, and current revision.
    pub async fn snapshot_json(&self) -> serde_json::Value {
        let g = self.inner.lock().await;
        self.snapshot_json_unlocked(
            g.revision,
            g.revision_epoch,
            g.app_rules.as_ref(),
            g.game_boost.as_ref(),
            None,
        )
        .await
    }

    /// Execute one revisioned command with strict CAS, persistent idempotency,
    /// device binding, expiry checks, and single-file atomic durable commit.
    pub async fn execute(&self, env: DeviceVpnCommandEnvelope) -> DeviceVpnCommandResponse {
        self.execute_with_commit(env, commit_state_durable).await
    }

    async fn execute_with_commit<F>(
        &self,
        env: DeviceVpnCommandEnvelope,
        commit_fn: F,
    ) -> DeviceVpnCommandResponse
    where
        F: Fn(&Path, &PersistedServiceState) -> Result<()>,
    {
        let cmd_id = env.command_id.trim().to_string();
        if cmd_id.is_empty() || cmd_id.len() > 128 {
            let g = self.inner.lock().await;
            let (rev, epoch) = (g.revision, g.revision_epoch);
            let snap = self
                .snapshot_json_unlocked(rev, epoch, g.app_rules.as_ref(), g.game_boost.as_ref(), None)
                .await;
            return DeviceVpnCommandResponse {
                ok: false,
                revision: rev,
                revision_epoch: epoch,
                conflict: false,
                error: Some("command_id must be 1..=128 characters".to_string()),
                snapshot: snap,
            };
        }

        // Bind to this device (if both local device_id and envelope device_id are populated).
        if !self.device_id.is_empty()
            && !env.device_id.trim().is_empty()
            && !env.device_id.trim().eq_ignore_ascii_case(&self.device_id)
        {
            let g = self.inner.lock().await;
            let (rev, epoch) = (g.revision, g.revision_epoch);
            let snap = self
                .snapshot_json_unlocked(rev, epoch, g.app_rules.as_ref(), g.game_boost.as_ref(), None)
                .await;
            return DeviceVpnCommandResponse {
                ok: false,
                revision: rev,
                revision_epoch: epoch,
                conflict: false,
                error: Some("device_id mismatch".to_string()),
                snapshot: snap,
            };
        }

        // Reject stale expired envelopes (with bounded clock skew grace).
        if env.expires_at_ms > 0 {
            let now = now_unix_ms();
            if now > env.expires_at_ms.saturating_add(CLOCK_SKEW_GRACE_MS) {
                let g = self.inner.lock().await;
                let (rev, epoch) = (g.revision, g.revision_epoch);
                let snap = self
                    .snapshot_json_unlocked(
                        rev,
                        epoch,
                        g.app_rules.as_ref(),
                        g.game_boost.as_ref(),
                        None,
                    )
                    .await;
                return DeviceVpnCommandResponse {
                    ok: false,
                    revision: rev,
                    revision_epoch: epoch,
                    conflict: false,
                    error: Some("command expired".to_string()),
                    snapshot: snap,
                };
            }
        }

        // Obey deadlock-free lock hierarchy for SetGameBoost:
        // `game_boost_put_lock` -> `DeviceVpnService::inner` -> `game_boost_op_lock` -> `GameAccelRuntime::lifecycle_lock`.
        let _gb_put_guard = if env.operation == DeviceVpnOperation::SetGameBoost {
            Some(
                super::game_boost::game_boost_put_lock(&self.vpn_data_dir)
                    .lock_owned()
                    .await,
            )
        } else {
            None
        };

        let mut g = self.inner.lock().await;

        // 1. Idempotency hit (survives restarts via durable persistence) -> return exact cached response.
        if let Some(cached) = g.idempotency_cache.get(&cmd_id) {
            return cached.clone();
        }

        // 1b. P1-R4-01: If a prior rollback failure or corrupt-state recovery left an unpersisted
        //     bumped `revision_epoch`, retry durable commit first and refuse normal mutations
        //     until the bumped epoch is safely persisted on disk.
        if let Err(rec_err) = ensure_epoch_recovered_locked(
            &self.vpn_data_dir,
            &mut g,
            #[cfg(feature = "vpn-client")]
            self.vpn.as_ref(),
        )
        .await
        {
            let rev = g.revision;
            let epoch = g.revision_epoch;
            let snap = self
                .snapshot_json_unlocked(rev, epoch, g.app_rules.as_ref(), g.game_boost.as_ref(), None)
                .await;
            return DeviceVpnCommandResponse {
                ok: false,
                revision: rev,
                revision_epoch: epoch,
                conflict: false,
                error: Some(rec_err.to_string()),
                snapshot: snap,
            };
        }

        // 2. CAS check (`expected_revision` & `revision_epoch`) -> capture conflict + snapshot
        //    under the SAME mutex boundary so revisions never diverge!
        let epoch_mismatch = env.revision_epoch != 0 && env.revision_epoch != g.revision_epoch;
        if env.expected_revision != g.revision || epoch_mismatch {
            let rev = g.revision;
            let epoch = g.revision_epoch;
            let snap = self
                .snapshot_json_unlocked(rev, epoch, g.app_rules.as_ref(), g.game_boost.as_ref(), None)
                .await;
            return DeviceVpnCommandResponse {
                ok: false,
                revision: rev,
                revision_epoch: epoch,
                conflict: true,
                error: Some(format!(
                    "revision conflict: expected ({}, epoch {}), current ({}, epoch {})",
                    env.expected_revision, env.revision_epoch, rev, epoch
                )),
                snapshot: snap,
            };
        }

        // 3. Dispatch operation atomically while holding the service mutex.
        let prev_rev = g.revision;
        let prev_epoch = g.revision_epoch;
        let prev_managed_filters_for_rb = g.managed_game_fake_ip_filters.clone();
        let prev_game_boost_for_rb = if env.operation == DeviceVpnOperation::SetGameBoost {
            Some(
                g.game_boost
                    .clone()
                    .unwrap_or_else(|| super::game_boost::load_game_boost(&self.vpn_data_dir)),
            )
        } else {
            None
        };

        // For `SetGameBoost`, hold `reconcile_lock` continuously from filter/override staging
        // through `GameAccelRuntime` reconcile, Mihomo activation, and the SINGLE atomic
        // `device-vpn-service.json` commit (obeying lock DAG:
        // `game_boost_put_lock -> inner -> reconcile_lock -> game_boost_op_lock`) so no concurrent
        // recovery/topology/subscription-sync/user-DNS edit can interleave (`P1-02`, `P1-04`).
        #[cfg(feature = "vpn-client")]
        let mut reconcile_guard = if env.operation == DeviceVpnOperation::SetGameBoost {
            match &self.vpn {
                Some(vpn) => Some(vpn.lock_reconcile().await),
                None => None,
            }
        } else {
            None
        };
        #[cfg(feature = "vpn-client")]
        let prev_mihomo_snap = if env.operation == DeviceVpnOperation::SetGameBoost {
            match &self.vpn {
                Some(vpn) => vpn.snapshot_mihomo_runtime_availability().await,
                None => super::MihomoRuntimeSnapshot::default(),
            }
        } else {
            super::MihomoRuntimeSnapshot::default()
        };
        #[cfg(feature = "vpn-client")]
        let intended_daily_override = Some(prev_mihomo_snap.intended_daily_enabled);
        #[cfg(not(feature = "vpn-client"))]
        let intended_daily_override: Option<bool> = None;

        let exec_res = self
            .dispatch_operation_locked(
                &mut g,
                env.operation,
                &env.payload,
                #[cfg(feature = "vpn-client")]
                reconcile_guard.as_ref(),
            )
            .await;

        match exec_res {
            Ok(staged) => {
                // Reconcile standalone Pure-Rust `GameAccelRuntime` for remote `SetGameBoost`
                // BEFORE activating Mihomo and BEFORE the single atomic commit, keeping
                // `game_boost_op_lock` held across GameAccel reconcile/rollback and releasing
                // it before Mihomo sync (strictly obeying `reconcile_lock -> game_boost_op_lock`).
                let mut reconciled_gb_wire: Option<serde_json::Value> = None;
                let mut runtime_reconciled_for_gb = false;
                let mut gb_op_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;
                if let Some(ref staged_gb) = staged.next_game_boost {
                    let gb = &staged_gb.config;
                    let op_lock = super::game_boost::game_boost_op_lock(&self.vpn_data_dir);
                    gb_op_guard = Some(op_lock.lock_owned().await);
                    let gb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                    match super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                        &self.vpn_data_dir,
                        gb,
                        Some(gb_gen),
                        intended_daily_override,
                    )
                    .await
                    {
                        Ok((tel, entries, exits)) => {
                            runtime_reconciled_for_gb = true;
                            reconciled_gb_wire = Some(super::game_boost::to_wire_json(
                                gb, &tel, &entries, &exits,
                            ));
                        }
                        Err(rec_err) => {
                            let mut rb_errors: Vec<String> = Vec::new();
                            if let Some(ref prev_gb) = prev_game_boost_for_rb {
                                let rb_gen =
                                    super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                                if let Err(rt_rb_err) =
                                    super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                                        &self.vpn_data_dir,
                                        prev_gb,
                                        Some(rb_gen),
                                        intended_daily_override,
                                    )
                                    .await
                                {
                                    rb_errors.push(format!("runtime rollback: {rt_rb_err:#}"));
                                }
                            }
                            drop(gb_op_guard.take());
                            if let Some(rb) = staged.rollback
                                && let Err(rb_err) = rb
                                    .rollback(
                                        #[cfg(feature = "vpn-client")]
                                        self.vpn.as_ref(),
                                        #[cfg(feature = "vpn-client")]
                                        reconcile_guard.as_ref(),
                                    )
                                    .await
                            {
                                rb_errors.push(format!("override rollback: {rb_err:#}"));
                            }
                            #[cfg(feature = "vpn-client")]
                            drop(reconcile_guard.take());
                            let mut err_msg =
                                format!("failed to reconcile pure-Rust GameAccelRuntime: {rec_err:#}");
                            if !rb_errors.is_empty() {
                                let (new_epoch, epoch_persisted, marker_persisted) =
                                    handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                                tracing::error!(
                                    reconcile_error = %rec_err,
                                    rollback_errors = %rb_errors.join("; "),
                                    revision_epoch = new_epoch,
                                    epoch_persisted,
                                    marker_persisted,
                                    "remote SetGameBoost runtime reconcile and rollback both failed; bumped revision_epoch"
                                );
                                err_msg = format!(
                                    "{err_msg}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                                    rb_errors.join("; ")
                                );
                            }
                            let err_epoch = g.revision_epoch;
                            let err_snap = self
                                .snapshot_json_unlocked(
                                    prev_rev,
                                    err_epoch,
                                    g.app_rules.as_ref(),
                                    g.game_boost.as_ref(),
                                    None,
                                )
                                .await;
                            return DeviceVpnCommandResponse {
                                ok: false,
                                revision: prev_rev,
                                revision_epoch: err_epoch,
                                conflict: false,
                                error: Some(err_msg),
                                snapshot: err_snap,
                            };
                        }
                    }
                }

                // Activate Mihomo for `SetGameBoost` BEFORE the single atomic durable commit
                // using a scoped in-memory staged config override (`P1-02`, `P1-03`, `P1-07`, `R5 P1-02`).
                #[cfg(feature = "vpn-client")]
                let mut mihomo_synced_for_gb = false;
                #[cfg(feature = "vpn-client")]
                let mut expected_mihomo_outcome =
                    super::MihomoActivationOutcome::IntentionallyAbsent;
                #[cfg(feature = "vpn-client")]
                let mut staged_gb_guard: Option<super::StagedGameBoostGuard<'_>> = None;
                #[cfg(feature = "vpn-client")]
                if let Some(ref staged_gb) = staged.next_game_boost
                    && let Some(vpn) = &self.vpn
                    && let Some(rg) = reconcile_guard.as_ref()
                {
                    let gb = &staged_gb.config;
                    drop(gb_op_guard.take());
                    staged_gb_guard = Some(vpn.stage_game_boost_for_reconcile_locked(rg, gb));
                    match vpn.sync_mihomo_for_game_boost_change_locked(rg).await {
                        Ok(outcome) => {
                            expected_mihomo_outcome = outcome;
                            mihomo_synced_for_gb = true;
                        }
                        Err(sync_err) => {
                            drop(staged_gb_guard.take());
                            let prev_gb = prev_game_boost_for_rb.clone().unwrap_or_default();
                            let mut rb_errors: Vec<String> = Vec::new();
                            {
                                let _rb_op =
                                    super::game_boost::game_boost_op_lock(&self.vpn_data_dir)
                                        .lock_owned()
                                        .await;
                                let rb_gen = super::game_boost::bump_game_boost_config_gen(
                                    &self.vpn_data_dir,
                                );
                                // Restore GameAccel using the INTENDED previous Daily VPN state
                                // rather than transient post-crash `st.running == false` (`P1-07`)!
                                if let Err(re) =
                                    super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                                        &self.vpn_data_dir,
                                        &prev_gb,
                                        Some(rb_gen),
                                        intended_daily_override,
                                    )
                                    .await
                                {
                                    rb_errors.push(format!("runtime rollback: {re:#}"));
                                }
                            }
                            if let Some(rb) = staged.rollback
                                && let Err(rb_err) = rb.rollback(self.vpn.as_ref(), Some(rg)).await
                            {
                                rb_errors.push(format!("{rb_err:#}"));
                            }
                            rollback_mihomo_for_game_boost_locked(
                                vpn,
                                rg,
                                prev_mihomo_snap,
                                &mut rb_errors,
                            )
                            .await;
                            drop(reconcile_guard.take());
                            let mut err_msg =
                                format!("failed to apply Mihomo game-boost runtime: {sync_err:#}");
                            if !rb_errors.is_empty() {
                                let (new_epoch, epoch_persisted, marker_persisted) =
                                    handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                                tracing::error!(
                                    sync_error = %sync_err,
                                    rollback_errors = %rb_errors.join("; "),
                                    revision_epoch = new_epoch,
                                    epoch_persisted,
                                    marker_persisted,
                                    "remote SetGameBoost Mihomo activation and rollback both failed; bumped revision_epoch"
                                );
                                err_msg = format!(
                                    "{err_msg}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                                    rb_errors.join("; ")
                                );
                            }
                            let err_epoch = g.revision_epoch;
                            let err_snap = self
                                .snapshot_json_unlocked(
                                    prev_rev,
                                    err_epoch,
                                    g.app_rules.as_ref(),
                                    g.game_boost.as_ref(),
                                    None,
                                )
                                .await;
                            return DeviceVpnCommandResponse {
                                ok: false,
                                revision: prev_rev,
                                revision_epoch: err_epoch,
                                conflict: false,
                                error: Some(err_msg),
                                snapshot: err_snap,
                            };
                        }
                    }
                }

                let next_rev = prev_rev.saturating_add(1);
                let epoch = g.revision_epoch;
                let snap_app_rules = staged.next_app_rules.as_ref().or(g.app_rules.as_ref());
                let snap_game_boost = staged
                    .next_game_boost
                    .as_ref()
                    .map(|sgb| &sgb.config)
                    .or(g.game_boost.as_ref());
                let snap = self
                    .snapshot_json_unlocked(
                        next_rev,
                        epoch,
                        snap_app_rules,
                        snap_game_boost,
                        reconciled_gb_wire,
                    )
                    .await;

                // R4 P1-03 + R5 P1-02: Revalidate the activated Mihomo child & generation
                // returned directly from publication AFTER `snapshot_json_unlocked()` (whose
                // `local_status()` can detect and evict a dead child!) and STRICTLY BEFORE
                // committing `ok: true` to `device-vpn-service.json`!
                #[cfg(feature = "vpn-client")]
                if mihomo_synced_for_gb
                    && let Some(vpn) = &self.vpn
                    && let Some(rg) = reconcile_guard.as_ref()
                    && let Err(alive_err) = vpn
                        .verify_expected_game_boost_mihomo_alive_locked(
                            rg,
                            &expected_mihomo_outcome,
                        )
                        .await
                {
                    drop(staged_gb_guard.take());
                    let prev_gb = prev_game_boost_for_rb.clone().unwrap_or_default();
                    let mut rb_errors: Vec<String> = Vec::new();
                    {
                        let _rb_op = super::game_boost::game_boost_op_lock(&self.vpn_data_dir)
                            .lock_owned()
                            .await;
                        let rb_gen =
                            super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                        if let Err(re) =
                            super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                                &self.vpn_data_dir,
                                &prev_gb,
                                Some(rb_gen),
                                intended_daily_override,
                            )
                            .await
                        {
                            rb_errors.push(format!("runtime rollback: {re:#}"));
                        }
                    }
                    if let Some(rb) = staged.rollback
                        && let Err(rb_err) = rb.rollback(self.vpn.as_ref(), Some(rg)).await
                    {
                        rb_errors.push(format!("{rb_err:#}"));
                    }
                    rollback_mihomo_for_game_boost_locked(
                        vpn,
                        rg,
                        prev_mihomo_snap,
                        &mut rb_errors,
                    )
                    .await;
                    drop(reconcile_guard.take());
                    let mut err_msg = format!(
                        "Mihomo game-boost runtime exited before commit: {alive_err:#}"
                    );
                    if !rb_errors.is_empty() {
                        let (new_epoch, epoch_persisted, marker_persisted) =
                            handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                        err_msg = format!(
                            "{err_msg}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                            rb_errors.join("; ")
                        );
                    }
                    let err_epoch = g.revision_epoch;
                    let err_snap = self
                        .snapshot_json_unlocked(
                            prev_rev,
                            err_epoch,
                            g.app_rules.as_ref(),
                            g.game_boost.as_ref(),
                            None,
                        )
                        .await;
                    return DeviceVpnCommandResponse {
                        ok: false,
                        revision: prev_rev,
                        revision_epoch: err_epoch,
                        conflict: false,
                        error: Some(err_msg),
                        snapshot: err_snap,
                    };
                }

                let resp = DeviceVpnCommandResponse {
                    ok: true,
                    revision: next_rev,
                    revision_epoch: epoch,
                    conflict: false,
                    error: None,
                    snapshot: snap,
                };

                // P0 + P1-R3-02 + P1-02 + P1-05: Single atomic durable commit containing revision,
                // authoritative config snapshot, managed filter ownership + pending removal log,
                // AND `ok: true` idempotency entry together in `device-vpn-service.json`!
                let mut candidate = g.to_persisted();
                candidate.revision = next_rev;
                if let Some(ref rules) = staged.next_app_rules {
                    candidate.app_rules = Some(rules.clone());
                }
                if let Some(ref sgb) = staged.next_game_boost {
                    prune_acknowledged_pending_removals(&self.vpn_data_dir, &mut g);
                    candidate.game_boost = Some(sgb.config.clone());
                    apply_staged_filters_to_candidate(
                        &mut candidate,
                        &g.pending_remove_game_fake_ip_filters,
                        sgb,
                        next_rev,
                    );
                }
                append_persisted_idempotency(
                    &mut candidate.idempotency_entries,
                    cmd_id.clone(),
                    resp.clone(),
                );

                // Distinguish pre-publication failure (disk unchanged -> roll back runtime) from
                // post-publication durability uncertainty (primary file already renamed on disk ->
                // keep runtime & in-memory state consistent with committed primary file, `P1-04`).
                let commit_err_if_prepublish = match commit_fn(&self.vpn_data_dir, &candidate) {
                    Ok(()) => None,
                    Err(persist_err) => {
                        if disk_state_matches_published(&self.vpn_data_dir, &candidate, Some(&cmd_id))
                        {
                            tracing::warn!(
                                error = %persist_err,
                                revision = next_rev,
                                "VPN state commit returned post-publication error after primary file was already atomically published; keeping committed state consistent"
                            );
                            None
                        } else {
                            Some(persist_err)
                        }
                    }
                };

                if let Some(persist_err) = commit_err_if_prepublish {
                    #[cfg(feature = "vpn-client")]
                    drop(staged_gb_guard.take());
                    let mut err_msg = format!(
                        "failed to persist committed VPN revision state: {persist_err:#}"
                    );
                    g.revision = prev_rev;
                    let mut rb_errors: Vec<String> = Vec::new();
                    if runtime_reconciled_for_gb
                        && let Some(ref prev_gb) = prev_game_boost_for_rb
                    {
                        if gb_op_guard.is_none() {
                            let op_lock =
                                super::game_boost::game_boost_op_lock(&self.vpn_data_dir);
                            gb_op_guard = Some(op_lock.lock_owned().await);
                        }
                        let rb_gen =
                            super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                        if let Err(rt_rb_err) =
                            super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                                &self.vpn_data_dir,
                                prev_gb,
                                Some(rb_gen),
                                intended_daily_override,
                            )
                            .await
                        {
                            rb_errors.push(format!("game-boost runtime rollback: {rt_rb_err:#}"));
                        }
                    }
                    drop(gb_op_guard.take());
                    if let Some(rb) = staged.rollback
                        && let Err(rb_err) = rb
                            .rollback(
                                #[cfg(feature = "vpn-client")]
                                self.vpn.as_ref(),
                                #[cfg(feature = "vpn-client")]
                                reconcile_guard.as_ref(),
                            )
                            .await
                    {
                        rb_errors.push(format!("{rb_err:#}"));
                    }
                    #[cfg(feature = "vpn-client")]
                    if mihomo_synced_for_gb
                        && let Some(vpn) = &self.vpn
                        && let Some(rg) = reconcile_guard.as_ref()
                    {
                        rollback_mihomo_for_game_boost_locked(
                            vpn,
                            rg,
                            prev_mihomo_snap,
                            &mut rb_errors,
                        )
                        .await;
                    }
                    #[cfg(feature = "vpn-client")]
                    drop(reconcile_guard.take());
                    if !rb_errors.is_empty() {
                        let (new_epoch, epoch_persisted, marker_persisted) =
                            handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                        tracing::error!(
                            persist_error = %persist_err,
                            rollback_error = %rb_errors.join("; "),
                            revision_epoch = new_epoch,
                            epoch_persisted,
                            marker_persisted,
                            "VPN command commit and rollback both failed; bumped revision_epoch"
                        );
                        err_msg = format!(
                            "{err_msg}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                            rb_errors.join("; ")
                        );
                    }
                    let err_epoch = g.revision_epoch;
                    let err_snap = self
                        .snapshot_json_unlocked(
                            prev_rev,
                            err_epoch,
                            g.app_rules.as_ref(),
                            g.game_boost.as_ref(),
                            None,
                        )
                        .await;
                    return DeviceVpnCommandResponse {
                        ok: false,
                        revision: prev_rev,
                        revision_epoch: err_epoch,
                        conflict: false,
                        error: Some(err_msg),
                        snapshot: err_snap,
                    };
                }

                g.revision = next_rev;
                if let Some(rules) = staged.next_app_rules {
                    g.app_rules = Some(rules.clone());
                    mirror_app_rules_projection(&self.vpn_data_dir, &rules);
                }
                if let Some(sgb) = staged.next_game_boost {
                    g.managed_game_fake_ip_filters = candidate.managed_game_fake_ip_filters;
                    g.pending_remove_game_fake_ip_filters =
                        candidate.pending_remove_game_fake_ip_filters;
                    g.game_boost_filter_sync_epoch = candidate.game_boost_filter_sync_epoch;
                    g.game_boost_filter_sync_rev = candidate.game_boost_filter_sync_rev;
                    g.game_boost = Some(sgb.config.clone());
                    mirror_game_boost_projection(&self.vpn_data_dir, &sgb.config);
                    // Persist `vpn-runtime-settings.json` ONLY AFTER `device-vpn-service.json`
                    // committed atomically so a pre-commit crash NEVER leaks orphaned filters
                    // or loses ownership (`P1-05`, `R5 P2-02`)!
                    #[cfg(feature = "vpn-client")]
                    if sgb.filters_changed
                        && let Some(vpn) = &self.vpn
                        && let Some(rg) = reconcile_guard.as_ref()
                    {
                        match vpn
                            .persist_dns_fake_ip_filter_with_sync_rev_locked(
                                rg,
                                candidate.game_boost_filter_sync_epoch,
                                next_rev,
                            )
                            .await
                        {
                            Ok(()) => {
                                g.pending_remove_game_fake_ip_filters.clear();
                            }
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    sync_rev = next_rev,
                                    "failed to flush game-boost dns_fake_ip_filter projection to vpn-runtime-settings.json; startup recovery will reconcile"
                                );
                            }
                        }
                    }
                }
                remember_idempotent(&mut g, cmd_id, resp.clone());
                drop(gb_op_guard);
                #[cfg(feature = "vpn-client")]
                {
                    drop(staged_gb_guard);
                    drop(reconcile_guard.take());
                }
                let _ = prev_managed_filters_for_rb;
                resp
            }
            Err(err) => {
                #[cfg(feature = "vpn-client")]
                drop(reconcile_guard.take());
                let cur_epoch = g.revision_epoch;
                let snap = self
                    .snapshot_json_unlocked(
                        prev_rev,
                        cur_epoch,
                        g.app_rules.as_ref(),
                        g.game_boost.as_ref(),
                        None,
                    )
                    .await;
                let resp = DeviceVpnCommandResponse {
                    ok: false,
                    revision: prev_rev,
                    revision_epoch: cur_epoch,
                    conflict: false,
                    error: Some(err.to_string()),
                    snapshot: snap,
                };
                // Keep failed command idempotency only for deterministic non-retryable errors
                // when epoch did not diverge due to a failed partial rollback.
                if cur_epoch == prev_epoch
                    && !matches!(
                        err,
                        DeviceVpnServiceError::Persistence(_)
                            | DeviceVpnServiceError::OverrideRead(_)
                            | DeviceVpnServiceError::Unavailable(_)
                    )
                {
                    let mut candidate = g.to_persisted();
                    append_persisted_idempotency(
                        &mut candidate.idempotency_entries,
                        cmd_id.clone(),
                        resp.clone(),
                    );
                    if commit_fn(&self.vpn_data_dir, &candidate).is_ok() {
                        remember_idempotent(&mut g, cmd_id, resp.clone());
                    }
                }
                resp
            }
        }
    }

    async fn snapshot_json_unlocked(
        &self,
        rev: u64,
        epoch: u64,
        app_rules_opt: Option<&VpnAppRulesPayload>,
        game_boost_opt: Option<&GameBoostConfig>,
        game_boost_wire_override: Option<serde_json::Value>,
    ) -> serde_json::Value {
        self.snapshot_json_unlocked_with_vpn_status(
            rev,
            epoch,
            app_rules_opt,
            game_boost_opt,
            game_boost_wire_override,
            None,
        )
        .await
    }

    async fn snapshot_json_unlocked_with_vpn_status(
        &self,
        rev: u64,
        epoch: u64,
        app_rules_opt: Option<&VpnAppRulesPayload>,
        game_boost_opt: Option<&GameBoostConfig>,
        game_boost_wire_override: Option<serde_json::Value>,
        pre_vpn_status: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let app_rules = app_rules_opt
            .cloned()
            .unwrap_or_else(|| super::app_rules::load_app_rules(&self.vpn_data_dir));
        let game_boost_wire = match game_boost_wire_override {
            Some(v) => v,
            None => {
                let gb = game_boost_opt
                    .cloned()
                    .unwrap_or_else(|| super::game_boost::load_game_boost(&self.vpn_data_dir));
                let tel = super::game_udp::GameAccelRuntime::for_data_dir(&self.vpn_data_dir)
                    .telemetry_snapshot();
                super::game_boost::to_wire_json(&gb, &tel, &[], &[])
            }
        };
        #[cfg(feature = "vpn-client")]
        let vpn_status = match pre_vpn_status {
            Some(v) => v,
            None => {
                if let Some(vpn) = &self.vpn {
                    serde_json::to_value(vpn.local_status().await)
                        .unwrap_or(serde_json::Value::Null)
                } else {
                    serde_json::Value::Null
                }
            }
        };
        #[cfg(not(feature = "vpn-client"))]
        let vpn_status = {
            let _ = pre_vpn_status;
            serde_json::Value::Null
        };

        serde_json::json!({
            "device_id": self.device_id,
            "revision": rev,
            "device_vpn_revision": rev,
            "revision_epoch": epoch,
            "vpn": vpn_status,
            "app_rules": app_rules.rules,
            "game_boost": game_boost_wire,
        })
    }

    /// Direct LocalAPI `PUT /api/local/vpn/app-rules`: routes through the exact same
    /// serialized revisioned mutex + single-file atomic durable commit path as
    /// `execute(SetAppRules)`.
    pub async fn apply_app_rules(
        &self,
        incoming: VpnAppRulesPayload,
    ) -> std::result::Result<VpnAppRulesPayload, DeviceVpnServiceError> {
        let mut g = self.inner.lock().await;
        ensure_epoch_recovered_locked(
            &self.vpn_data_dir,
            &mut g,
            #[cfg(feature = "vpn-client")]
            self.vpn.as_ref(),
        )
        .await?;
        let (normalized, rollback) = self.apply_app_rules_locked(incoming).await?;
        let next_rev = g.revision.saturating_add(1);
        let mut candidate = g.to_persisted();
        candidate.revision = next_rev;
        candidate.app_rules = Some(normalized.clone());
        if let Err(e) = commit_state_durable(&self.vpn_data_dir, &candidate) {
            if let Err(rb_err) = rollback
                .rollback(
                    #[cfg(feature = "vpn-client")]
                    self.vpn.as_ref(),
                    #[cfg(feature = "vpn-client")]
                    None,
                )
                .await
            {
                let (new_epoch, epoch_persisted, marker_persisted) =
                    handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                tracing::error!(
                    persist_error = %e,
                    rollback_error = %rb_err,
                    revision_epoch = new_epoch,
                    epoch_persisted,
                    marker_persisted,
                    "apply_app_rules commit and rollback both failed; bumped revision_epoch"
                );
                return Err(DeviceVpnServiceError::Persistence(format!(
                    "{e:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {rb_err:#}"
                )));
            }
            return Err(DeviceVpnServiceError::Persistence(format!("{e:#}")));
        }
        g.revision = next_rev;
        g.app_rules = Some(normalized.clone());
        mirror_app_rules_projection(&self.vpn_data_dir, &normalized);
        Ok(normalized)
    }

    async fn apply_app_rules_locked(
        &self,
        incoming: VpnAppRulesPayload,
    ) -> std::result::Result<(VpnAppRulesPayload, ConfigRollback), DeviceVpnServiceError> {
        incoming
            .validate()
            .map_err(DeviceVpnServiceError::Validation)?;
        let normalized = incoming.normalize();

        // Stage: compile & apply Mihomo override BEFORE committing `device-vpn-service.json`.
        // Standalone `app-rules.json` is mirrored ONLY AFTER the single atomic state commit succeeds.
        #[cfg(feature = "vpn-client")]
        let prior_override: Option<Option<String>> = if let Some(vpn) = &self.vpn {
            use super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID;
            use tunnel_core::localapi::LocalVpnProfileDocSaveReq;

            let existing_ov = vpn
                .local_global_override_yaml_checked()
                .await
                .map_err(|e| DeviceVpnServiceError::OverrideRead(format!("{e:#}")))?;
            let next_yaml = super::app_rules::merge_app_rules_into_override_yaml(
                existing_ov.as_deref(),
                &normalized,
            );
            let save_res = vpn
                .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    profile_id: Some(GLOBAL_OVERRIDE_PROFILE_ID.to_string()),
                    name: None,
                    raw_yaml: None,
                    override_yaml: Some(next_yaml),
                    activate: false,
                    validate_only: false,
                })
                .await
                .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
            if !save_res.ok {
                return Err(DeviceVpnServiceError::Apply(
                    save_res
                        .error
                        .unwrap_or_else(|| "failed to compile Mihomo app-rules override".into()),
                ));
            }
            Some(existing_ov)
        } else {
            None
        };

        Ok((
            normalized,
            ConfigRollback {
                #[cfg(feature = "vpn-client")]
                prior_override,
                #[cfg(feature = "vpn-client")]
                prior_filters: None,
                #[cfg(feature = "vpn-client")]
                prior_filters_in_memory: None,
                #[cfg(feature = "vpn-client")]
                runtime: None,
            },
        ))
    }

    /// Read Game Accelerator config and run telemetry probes completely OUTSIDE the
    /// global command mutex so network timeouts never block VPN mutations.
    pub async fn get_game_boost(&self) -> GameBoostConfig {
        let mut cfg = {
            let g = self.inner.lock().await;
            g.game_boost
                .clone()
                .unwrap_or_else(|| super::game_boost::load_game_boost(&self.vpn_data_dir))
        };
        // Always serve the current 22-preset authoritative catalog even when upgrading
        // from an older persisted device-vpn-service.json (e.g. 8.5.0 with 8 presets).
        cfg.presets = meshharbor_node_core::vpn_policy::builtin_game_boost_presets();
        #[cfg(feature = "vpn-client")]
        let local_port = if let Some(vpn) = &self.vpn {
            let st = vpn.local_status().await;
            parse_running_listen_port(&st)
        } else {
            None
        };
        #[cfg(not(feature = "vpn-client"))]
        let local_port: Option<u16> = None;

        if cfg.enabled {
            cfg.telemetry = super::game_boost::probe_game_telemetry(&cfg, local_port).await;
        }
        cfg
    }

    /// Direct LocalAPI `PUT /api/local/vpn/game-boost`: routes through the exact same
    /// serialized revisioned mutex + single-file atomic commit path, reconciles the live
    /// Pure-Rust `GameAccelRuntime` + Mihomo coexistence/`GameOnly` runtime (strictly obeying
    /// lock DAG `game_boost_put_lock -> inner -> reconcile_lock -> game_boost_op_lock`), then
    /// collects telemetry OUTSIDE the mutex!
    pub async fn apply_game_boost(
        &self,
        incoming: GameBoostConfig,
    ) -> std::result::Result<GameBoostConfig, DeviceVpnServiceError> {
        let mut normalized = {
            let mut g = self.inner.lock().await;
            ensure_epoch_recovered_locked(
            &self.vpn_data_dir,
            &mut g,
            #[cfg(feature = "vpn-client")]
            self.vpn.as_ref(),
        )
        .await?;
            let prev_gb = g
                .game_boost
                .clone()
                .unwrap_or_else(|| super::game_boost::load_game_boost(&self.vpn_data_dir));
            let prev_filters = g.managed_game_fake_ip_filters.clone();
            let prev_rev = g.revision;

            // Hold `reconcile_lock` continuously across filter/override staging,
            // `GameAccelRuntime` staging, Mihomo activation, and single atomic
            // `device-vpn-service.json` commit (`P1-03`, `P1-04`, lock DAG:
            // `game_boost_put_lock -> inner -> reconcile_lock -> game_boost_op_lock`).
            #[cfg(feature = "vpn-client")]
            let reconcile_guard = match &self.vpn {
                Some(vpn) => Some(vpn.lock_reconcile().await),
                None => None,
            };
            #[cfg(feature = "vpn-client")]
            let prev_mihomo_snap = match &self.vpn {
                Some(vpn) => vpn.snapshot_mihomo_runtime_availability().await,
                None => super::MihomoRuntimeSnapshot::default(),
            };
            #[cfg(feature = "vpn-client")]
            let intended_daily_override = Some(prev_mihomo_snap.intended_daily_enabled);
            #[cfg(not(feature = "vpn-client"))]
            let intended_daily_override: Option<bool> = None;

            let (staged_gb, rollback) = self
                .apply_game_boost_locked(
                    &mut g,
                    incoming,
                    #[cfg(feature = "vpn-client")]
                    reconcile_guard.as_ref(),
                )
                .await?;
            let norm = staged_gb.config.clone();

            // Stage Pure-Rust `GameAccelRuntime` under `game_boost_op_lock` BEFORE activating
            // Mihomo so live loopback port & credentials are ready before Mihomo recompiles!
            {
                let op_lock = super::game_boost::game_boost_op_lock(&self.vpn_data_dir);
                let mut gb_op_guard = Some(op_lock.lock_owned().await);
                let gb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                if let Err(rec_err) =
                    super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                        &self.vpn_data_dir,
                        &norm,
                        Some(gb_gen),
                        intended_daily_override,
                    )
                    .await
                {
                    let mut rb_errors: Vec<String> = Vec::new();
                    let rb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                    if let Err(re) =
                        super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                            &self.vpn_data_dir,
                            &prev_gb,
                            Some(rb_gen),
                            intended_daily_override,
                        )
                        .await
                    {
                        rb_errors.push(format!("runtime rollback: {re:#}"));
                    }
                    drop(gb_op_guard.take());
                    if let Err(rb_err) = rollback
                        .rollback(
                            #[cfg(feature = "vpn-client")]
                            self.vpn.as_ref(),
                            #[cfg(feature = "vpn-client")]
                            reconcile_guard.as_ref(),
                        )
                        .await
                    {
                        rb_errors.push(format!("{rb_err:#}"));
                    }
                    if !rb_errors.is_empty() {
                        let (new_epoch, epoch_persisted, marker_persisted) =
                            handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                        return Err(DeviceVpnServiceError::Apply(format!(
                            "failed to reconcile pure-Rust GameAccelRuntime: {rec_err:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                            rb_errors.join("; ")
                        )));
                    }
                    return Err(DeviceVpnServiceError::Apply(format!(
                        "failed to reconcile pure-Rust GameAccelRuntime: {rec_err:#}"
                    )));
                }
            }

            // Activate Mihomo BEFORE committing `device-vpn-service.json`, verifying rollback
            // success, previous gateway availability, AND previous GameAccel adapter (`P1-03`, `P1-07`, `R5 P1-02`).
            #[cfg(feature = "vpn-client")]
            let mut mihomo_synced = false;
            #[cfg(feature = "vpn-client")]
            let mut staged_gb_guard: Option<super::StagedGameBoostGuard<'_>> = None;
            #[cfg(feature = "vpn-client")]
            if let Some(vpn) = &self.vpn
                && let Some(rg) = reconcile_guard.as_ref()
            {
                staged_gb_guard = Some(vpn.stage_game_boost_for_reconcile_locked(rg, &norm));
                let expected_mihomo_outcome = match vpn
                    .sync_mihomo_for_game_boost_change_locked(rg)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(sync_err) => {
                        drop(staged_gb_guard.take());
                        let mut rb_errors: Vec<String> = Vec::new();
                        {
                            let _rb_op = super::game_boost::game_boost_op_lock(&self.vpn_data_dir)
                                .lock_owned()
                                .await;
                            let rb_gen =
                                super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                            if let Err(re) =
                                super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                                    &self.vpn_data_dir,
                                    &prev_gb,
                                    Some(rb_gen),
                                    intended_daily_override,
                                )
                                .await
                            {
                                rb_errors.push(format!("runtime rollback: {re:#}"));
                            }
                        }
                        if let Err(rb_err) = rollback.rollback(self.vpn.as_ref(), Some(rg)).await {
                            rb_errors.push(format!("{rb_err:#}"));
                        }
                        rollback_mihomo_for_game_boost_locked(
                            vpn,
                            rg,
                            prev_mihomo_snap,
                            &mut rb_errors,
                        )
                        .await;
                        if !rb_errors.is_empty() {
                            let (new_epoch, epoch_persisted, marker_persisted) =
                                handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                            return Err(DeviceVpnServiceError::Apply(format!(
                                "failed to apply Mihomo game-boost runtime: {sync_err:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                                rb_errors.join("; ")
                            )));
                        }
                        return Err(DeviceVpnServiceError::Apply(format!(
                            "failed to apply Mihomo game-boost runtime: {sync_err:#}"
                        )));
                    }
                };
                mihomo_synced = true;
                if let Err(alive_err) = vpn
                    .verify_expected_game_boost_mihomo_alive_locked(rg, &expected_mihomo_outcome)
                    .await
                {
                    drop(staged_gb_guard.take());
                    let mut rb_errors: Vec<String> = Vec::new();
                    {
                        let _rb_op = super::game_boost::game_boost_op_lock(&self.vpn_data_dir)
                            .lock_owned()
                            .await;
                        let rb_gen =
                            super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                        if let Err(re) =
                            super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                                &self.vpn_data_dir,
                                &prev_gb,
                                Some(rb_gen),
                                intended_daily_override,
                            )
                            .await
                        {
                            rb_errors.push(format!("runtime rollback: {re:#}"));
                        }
                    }
                    if let Err(rb_err) = rollback.rollback(self.vpn.as_ref(), Some(rg)).await {
                        rb_errors.push(format!("{rb_err:#}"));
                    }
                    rollback_mihomo_for_game_boost_locked(
                        vpn,
                        rg,
                        prev_mihomo_snap,
                        &mut rb_errors,
                    )
                    .await;
                    if !rb_errors.is_empty() {
                        let (new_epoch, epoch_persisted, marker_persisted) =
                            handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                        return Err(DeviceVpnServiceError::Apply(format!(
                            "Mihomo game-boost runtime exited before commit: {alive_err:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                            rb_errors.join("; ")
                        )));
                    }
                    return Err(DeviceVpnServiceError::Apply(format!(
                        "Mihomo game-boost runtime exited before commit: {alive_err:#}"
                    )));
                }
            }

            let next_rev = prev_rev.saturating_add(1);
            prune_acknowledged_pending_removals(&self.vpn_data_dir, &mut g);
            let mut candidate = g.to_persisted();
            candidate.revision = next_rev;
            candidate.game_boost = Some(norm.clone());
            apply_staged_filters_to_candidate(
                &mut candidate,
                &g.pending_remove_game_fake_ip_filters,
                &staged_gb,
                next_rev,
            );
            let commit_err_if_prepublish = match commit_state_durable(&self.vpn_data_dir, &candidate)
            {
                Ok(()) => None,
                Err(e) => {
                    if disk_state_matches_published(&self.vpn_data_dir, &candidate, None) {
                        tracing::warn!(
                            error = %e,
                            revision = next_rev,
                            "apply_game_boost returned post-publication error after primary file was already atomically published; keeping committed state consistent"
                        );
                        None
                    } else {
                        Some(e)
                    }
                }
            };
            if let Some(e) = commit_err_if_prepublish {
                #[cfg(feature = "vpn-client")]
                drop(staged_gb_guard.take());
                let mut rb_errors: Vec<String> = Vec::new();
                {
                    let _rb_op = super::game_boost::game_boost_op_lock(&self.vpn_data_dir)
                        .lock_owned()
                        .await;
                    let rb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                    if let Err(re) =
                        super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
                            &self.vpn_data_dir,
                            &prev_gb,
                            Some(rb_gen),
                            intended_daily_override,
                        )
                        .await
                    {
                        rb_errors.push(format!("runtime rollback: {re:#}"));
                    }
                }
                if let Err(rb_err) = rollback
                    .rollback(
                        #[cfg(feature = "vpn-client")]
                        self.vpn.as_ref(),
                        #[cfg(feature = "vpn-client")]
                        reconcile_guard.as_ref(),
                    )
                    .await
                {
                    rb_errors.push(format!("{rb_err:#}"));
                }
                #[cfg(feature = "vpn-client")]
                if mihomo_synced
                    && let Some(vpn) = &self.vpn
                    && let Some(rg) = reconcile_guard.as_ref()
                {
                    rollback_mihomo_for_game_boost_locked(
                        vpn,
                        rg,
                        prev_mihomo_snap,
                        &mut rb_errors,
                    )
                    .await;
                }
                if !rb_errors.is_empty() {
                    let (new_epoch, epoch_persisted, marker_persisted) =
                        handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                    tracing::error!(
                        persist_error = %e,
                        rollback_error = %rb_errors.join("; "),
                        revision_epoch = new_epoch,
                        epoch_persisted,
                        marker_persisted,
                        "apply_game_boost commit and rollback both failed; bumped revision_epoch"
                    );
                    return Err(DeviceVpnServiceError::Persistence(format!(
                        "{e:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {}",
                        rb_errors.join("; ")
                    )));
                }
                return Err(DeviceVpnServiceError::Persistence(format!("{e:#}")));
            }
            g.revision = next_rev;
            g.managed_game_fake_ip_filters = candidate.managed_game_fake_ip_filters;
            g.pending_remove_game_fake_ip_filters = candidate.pending_remove_game_fake_ip_filters;
            g.game_boost_filter_sync_epoch = candidate.game_boost_filter_sync_epoch;
            g.game_boost_filter_sync_rev = candidate.game_boost_filter_sync_rev;
            g.game_boost = Some(norm.clone());
            mirror_game_boost_projection(&self.vpn_data_dir, &norm);
            #[cfg(feature = "vpn-client")]
            if staged_gb.filters_changed
                && let Some(vpn) = &self.vpn
                && let Some(rg) = reconcile_guard.as_ref()
            {
                match vpn
                    .persist_dns_fake_ip_filter_with_sync_rev_locked(
                        rg,
                        candidate.game_boost_filter_sync_epoch,
                        next_rev,
                    )
                    .await
                {
                    Ok(()) => {
                        g.pending_remove_game_fake_ip_filters.clear();
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            sync_rev = next_rev,
                            "failed to flush game-boost dns_fake_ip_filter projection to vpn-runtime-settings.json; startup recovery will reconcile"
                        );
                    }
                }
            }
            #[cfg(feature = "vpn-client")]
            drop(staged_gb_guard);
            let _ = prev_filters;

            norm
        };

        // Run network telemetry probes strictly OUTSIDE `self.inner` mutex!
        if normalized.enabled {
            #[cfg(feature = "vpn-client")]
            let local_port = if let Some(vpn) = &self.vpn {
                let st = vpn.local_status().await;
                parse_running_listen_port(&st)
            } else {
                None
            };
            #[cfg(not(feature = "vpn-client"))]
            let local_port: Option<u16> = None;

            normalized.telemetry =
                super::game_boost::probe_game_telemetry(&normalized, local_port).await;
        }
        Ok(normalized)
    }

    async fn apply_game_boost_locked(
        &self,
        g: &mut ServiceInner,
        incoming: GameBoostConfig,
        #[cfg(feature = "vpn-client")] reconcile_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
    ) -> std::result::Result<(StagedGameBoost, ConfigRollback), DeviceVpnServiceError> {
        incoming
            .validate()
            .map_err(DeviceVpnServiceError::Validation)?;
        let normalized = incoming.normalize();
        let desired_managed_filters = normalized.compile_fake_ip_filters();
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut owned_managed_filters: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut removed_managed_filters: Vec<String> = Vec::new();
        #[cfg_attr(not(feature = "vpn-client"), allow(unused_mut))]
        let mut filters_changed = false;

        #[cfg(not(feature = "vpn-client"))]
        let _ = (g, &desired_managed_filters);

        #[cfg(feature = "vpn-client")]
        let mut rollback_ov: Option<Option<String>> = None;
        #[cfg(feature = "vpn-client")]
        let mut rollback_filters_mem: Option<Option<Vec<String>>> = None;

        #[cfg(feature = "vpn-client")]
        if let Some(vpn) = &self.vpn {
            // 1. Runtime Game Boost rules & `__mh_game_accel__` credentials are injected live
            //    at Mihomo render time — NEVER persisted in `__global__.override.yaml`!
            //    Read existing `__global__` override only to strip any legacy persisted
            //    `# BEGIN MESHHARBOR GAME BOOST` marker block on upgrade/migration, using the
            //    staging-only locked helper so we NEVER re-acquire `reconcile_lock` (`P1-01`).
            let existing_ov = vpn
                .local_global_override_yaml_checked()
                .await
                .map_err(|e| DeviceVpnServiceError::OverrideRead(format!("{e:#}")))?;

            if existing_ov
                .as_deref()
                .is_some_and(|raw| raw.contains("BEGIN MESHHARBOR GAME BOOST"))
            {
                let stripped_ov = super::game_boost::strip_legacy_game_boost_override_yaml(
                    existing_ov.as_deref(),
                );
                let save_res = match reconcile_guard {
                    Some(rg) => vpn
                        .stage_global_override_yaml_locked(rg, stripped_ov)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?,
                    None => {
                        let rg = vpn.lock_reconcile().await;
                        vpn.stage_global_override_yaml_locked(&rg, stripped_ov)
                            .await
                            .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?
                    }
                };
                if !save_res.ok {
                    return Err(DeviceVpnServiceError::Apply(
                        save_res.error.unwrap_or_else(|| {
                            "failed to strip legacy Mihomo game-boost override block".into()
                        }),
                    ));
                }
                rollback_ov = Some(existing_ov);
            }

            // 2. Stage `dns.fake-ip-filter` IN MEMORY ONLY under `reconcile_guard` (ZERO disk
            //    write to `vpn-runtime-settings.json` before `device-vpn-service.json` commits,
            //    `P1-05`), recording ownership ONLY for entries newly introduced by Game Boost
            //    so pre-existing user entries like `+.steamcommunity.com` are NEVER deleted (`P1-08`)!
            if !g.managed_game_fake_ip_filters.is_empty() || !desired_managed_filters.is_empty() {
                let old_managed = g.managed_game_fake_ip_filters.clone();
                let desired = desired_managed_filters.clone();
                let update_res = match reconcile_guard {
                    Some(rg) => {
                        vpn.stage_dns_fake_ip_filter_in_memory_locked(rg, |cur_opt| {
                            let (merged, owned) = recompute_managed_fake_ip_filters(
                                cur_opt.unwrap_or(&[]),
                                &old_managed,
                                &desired,
                            );
                            (Some(merged), owned)
                        })
                        .await
                    }
                    None => {
                        let rg = vpn.lock_reconcile().await;
                        vpn.stage_dns_fake_ip_filter_in_memory_locked(&rg, |cur_opt| {
                            let (merged, owned) = recompute_managed_fake_ip_filters(
                                cur_opt.unwrap_or(&[]),
                                &old_managed,
                                &desired,
                            );
                            (Some(merged), owned)
                        })
                        .await
                    }
                };
                let (prev_opt, newly_owned) = match update_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        if let Some(prev_ov) = rollback_ov.take()
                            && let Err(rb_err) =
                                restore_global_override(vpn, prev_ov, reconcile_guard).await
                        {
                            let (new_epoch, epoch_persisted, marker_persisted) =
                                handle_rollback_failure_locked(&self.vpn_data_dir, g);
                            tracing::error!(
                                apply_error = %e,
                                rollback_error = %rb_err,
                                revision_epoch = new_epoch,
                                epoch_persisted,
                                marker_persisted,
                                "game-boost fake-ip-filter stage and override rollback both failed; bumped revision_epoch"
                            );
                            return Err(DeviceVpnServiceError::Apply(format!(
                                "failed to update game fake-ip-filter: {e:#}; override rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {rb_err:#}"
                            )));
                        }
                        return Err(DeviceVpnServiceError::Apply(format!(
                            "failed to update game fake-ip-filter: {e:#}"
                        )));
                    }
                };
                removed_managed_filters = old_managed
                    .into_iter()
                    .filter(|old| !newly_owned.iter().any(|n| n.eq_ignore_ascii_case(old)))
                    .collect();
                owned_managed_filters = newly_owned;
                filters_changed = true;
                rollback_filters_mem = Some(prev_opt);
            }
        }

        // Standalone `game-boost.json` AND `vpn-runtime-settings.json` are persisted ONLY AFTER
        // atomic `device-vpn-service.json` commit succeeds (`P1-05`).
        Ok((
            StagedGameBoost {
                config: normalized,
                owned_managed_filters,
                removed_managed_filters,
                filters_changed,
            },
            ConfigRollback {
                #[cfg(feature = "vpn-client")]
                prior_override: rollback_ov,
                #[cfg(feature = "vpn-client")]
                prior_filters: None,
                #[cfg(feature = "vpn-client")]
                prior_filters_in_memory: rollback_filters_mem,
                #[cfg(feature = "vpn-client")]
                runtime: None,
            },
        ))
    }

    /// Read stored Router LAN per-MAC/IP policy + compiled preview (`GET /api/local/router/lan-policy`).
    #[cfg(feature = "vpn-client")]
    pub async fn get_router_lan_policy(
        &self,
    ) -> std::result::Result<
        (
            StoredRouterLanPolicy,
            meshharbor_vpn_core::router_lan_policy::CompiledLanPolicy,
        ),
        DeviceVpnServiceError,
    > {
        let stored = {
            let g = self.inner.lock().await;
            g.router_lan_policy
                .clone()
                .unwrap_or_else(|| load_router_lan_policy(&self.vpn_data_dir))
        };
        let fw4_cfg = meshharbor_vpn_core::router_lan_policy::Fw4CompileConfig {
            full_cone_supported: stored.full_cone_supported,
            ..Default::default()
        };
        let compiled = meshharbor_vpn_core::router_lan_policy::compile_lan_policy(
            &stored.rules,
            &stored.default_proxy_group,
            &fw4_cfg,
        )
        .map_err(|e| DeviceVpnServiceError::Validation(e.to_string()))?;
        Ok((stored, compiled))
    }

    /// Validate, compile, stage, apply Mihomo `SRC-MAC`/`SRC-IP-CIDR` rules (NEVER touching live
    /// `CrashCore`), and durably commit Router LAN policy (`PUT /api/local/router/lan-policy`).
    #[cfg(feature = "vpn-client")]
    pub async fn apply_router_lan_policy(
        &self,
        incoming: StoredRouterLanPolicy,
    ) -> std::result::Result<
        (
            StoredRouterLanPolicy,
            meshharbor_vpn_core::router_lan_policy::CompiledLanPolicy,
        ),
        DeviceVpnServiceError,
    > {
        let mut g = self.inner.lock().await;
        ensure_epoch_recovered_locked(
            &self.vpn_data_dir,
            &mut g,
            #[cfg(feature = "vpn-client")]
            self.vpn.as_ref(),
        )
        .await?;
        let fw4_cfg = meshharbor_vpn_core::router_lan_policy::Fw4CompileConfig {
            full_cone_supported: incoming.full_cone_supported,
            ..Default::default()
        };
        let compiled = meshharbor_vpn_core::router_lan_policy::compile_lan_policy(
            &incoming.rules,
            &incoming.default_proxy_group,
            &fw4_cfg,
        )
        .map_err(|e| DeviceVpnServiceError::Validation(e.to_string()))?;

        let prior_override = if let Some(vpn) = &self.vpn {
            use super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID;
            use tunnel_core::localapi::LocalVpnProfileDocSaveReq;

            let existing_ov = vpn
                .local_global_override_yaml_checked()
                .await
                .map_err(|e| DeviceVpnServiceError::OverrideRead(format!("{e:#}")))?;
            let next_yaml = super::app_rules::merge_managed_prepend_rules_block(
                existing_ov.as_deref(),
                BEGIN_LAN_POLICY_MARKER,
                END_LAN_POLICY_MARKER,
                &compiled.mihomo_rules,
            );
            let save_res = vpn
                .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                    profile_id: Some(GLOBAL_OVERRIDE_PROFILE_ID.to_string()),
                    name: None,
                    raw_yaml: None,
                    override_yaml: Some(next_yaml),
                    activate: false,
                    validate_only: false,
                })
                .await
                .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
            if !save_res.ok {
                return Err(DeviceVpnServiceError::Apply(
                    save_res
                        .error
                        .unwrap_or_else(|| "failed to compile Mihomo LAN policy override".into()),
                ));
            }
            Some(existing_ov)
        } else {
            None
        };

        let rollback = ConfigRollback {
            prior_override,
            prior_filters: None,
            prior_filters_in_memory: None,
            runtime: None,
        };
        let next_rev = g.revision.saturating_add(1);
        let mut candidate = g.to_persisted();
        candidate.revision = next_rev;
        candidate.router_lan_policy = Some(incoming.clone());
        if let Err(e) = commit_state_durable(&self.vpn_data_dir, &candidate) {
            if let Err(rb_err) = rollback.rollback(self.vpn.as_ref(), None).await {
                let (new_epoch, epoch_persisted, marker_persisted) =
                    handle_rollback_failure_locked(&self.vpn_data_dir, &mut g);
                tracing::error!(
                    persist_error = %e,
                    rollback_error = %rb_err,
                    revision_epoch = new_epoch,
                    epoch_persisted,
                    marker_persisted,
                    "apply_router_lan_policy commit and rollback both failed; bumped revision_epoch"
                );
                return Err(DeviceVpnServiceError::Persistence(format!(
                    "{e:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {rb_err:#}"
                )));
            }
            return Err(DeviceVpnServiceError::Persistence(format!("{e:#}")));
        }
        g.revision = next_rev;
        g.router_lan_policy = Some(incoming.clone());
        mirror_router_lan_policy_projection(&self.vpn_data_dir, &incoming);
        drop(g);
        if let Some(vpn) = &self.vpn {
            vpn.refresh_router_mix_firewall_if_active().await;
        }
        Ok((incoming, compiled))
    }

    async fn dispatch_operation_locked(
        &self,
        g: &mut ServiceInner,
        op: DeviceVpnOperation,
        payload: &serde_json::Value,
        #[cfg(feature = "vpn-client")] reconcile_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
    ) -> std::result::Result<StagedOperation, DeviceVpnServiceError> {
        if op == DeviceVpnOperation::SetAppRules {
            let rules: VpnAppRulesPayload = serde_json::from_value(payload.clone())
                .map_err(|e| DeviceVpnServiceError::Validation(format!("invalid VpnAppRulesPayload: {e}")))?;
            let (normalized, rb) = self.apply_app_rules_locked(rules).await?;
            return Ok(StagedOperation {
                rollback: Some(rb),
                next_app_rules: Some(normalized),
                next_game_boost: None,
            });
        }
        if op == DeviceVpnOperation::SetGameBoost {
            let cfg: GameBoostConfig = serde_json::from_value(payload.clone())
                .map_err(|e| DeviceVpnServiceError::Validation(format!("invalid GameBoostConfig: {e}")))?;
            let (staged_gb, rb) = self
                .apply_game_boost_locked(
                    g,
                    cfg,
                    #[cfg(feature = "vpn-client")]
                    reconcile_guard,
                )
                .await?;
            return Ok(StagedOperation {
                rollback: Some(rb),
                next_app_rules: None,
                next_game_boost: Some(staged_gb),
            });
        }

        #[cfg(not(feature = "vpn-client"))]
        {
            let _ = (g, payload);
            Err(DeviceVpnServiceError::Unavailable(
                "vpn-client feature not compiled in this daemon build".into(),
            ))
        }

        #[cfg(feature = "vpn-client")]
        {
            use tunnel_core::localapi::LocalVpnApplyReq;
            let vpn = self
                .vpn
                .as_ref()
                .ok_or_else(|| DeviceVpnServiceError::Unavailable("VPN runtime unavailable".into()))?;

            match op {
                DeviceVpnOperation::Start => {
                    let prior = vpn.local_status().await;
                    let prior_rb = capture_gateway_rollback(&prior);
                    let mut req = LocalVpnApplyReq::default();
                    req.enabled = Some(true);
                    if let Some(gm) = payload.get("gateway_mode").and_then(|v| v.as_str()) {
                        req.gateway_mode = Some(gm.to_string());
                    }
                    vpn.local_apply(req)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                    return Ok(StagedOperation::with_rollback(ConfigRollback::runtime_only(
                        prior_rb,
                    )));
                }
                DeviceVpnOperation::Stop => {
                    let prior = vpn.local_status().await;
                    let prior_rb = capture_gateway_rollback(&prior);
                    let mut req = LocalVpnApplyReq::default();
                    req.enabled = Some(false);
                    vpn.local_apply(req)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                    return Ok(StagedOperation::with_rollback(ConfigRollback::runtime_only(
                        prior_rb,
                    )));
                }
                DeviceVpnOperation::SetMode => {
                    let mode = payload
                        .get("gateway_mode")
                        .or_else(|| payload.get("mode"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            DeviceVpnServiceError::Validation("missing gateway_mode/mode".into())
                        })?;
                    let prior = vpn.local_status().await;
                    let prior_rb = capture_gateway_rollback(&prior);
                    let mut req = LocalVpnApplyReq::default();
                    req.gateway_mode = Some(mode.to_string());
                    vpn.local_apply(req)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                    return Ok(StagedOperation::with_rollback(ConfigRollback::runtime_only(
                        prior_rb,
                    )));
                }
                DeviceVpnOperation::SetRouteMode => {
                    let mode = payload
                        .get("route_mode")
                        .or_else(|| payload.get("mode"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            DeviceVpnServiceError::Validation("missing route_mode/mode".into())
                        })?;
                    let prior_route_mode = vpn.local_status().await.route_mode;
                    let res = vpn
                        .local_set_mode(mode)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                    check_route_mode_result(res)?;
                    return Ok(StagedOperation::with_rollback(ConfigRollback::runtime_only(
                        RuntimeRollback::RouteMode {
                            route_mode: prior_route_mode,
                        },
                    )));
                }
                DeviceVpnOperation::SelectProxy => {
                    let group = payload
                        .get("group")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| DeviceVpnServiceError::Validation("missing group".into()))?;
                    let member = payload
                        .get("member")
                        .or_else(|| payload.get("proxy"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            DeviceVpnServiceError::Validation("missing member/proxy".into())
                        })?;
                    let prior_status = vpn.local_status().await;
                    let prior_member = extract_selected_group_member(&prior_status.groups, group);
                    let _ = vpn
                        .local_select_member(group, member)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                    return Ok(StagedOperation::with_rollback(ConfigRollback::runtime_only(
                        RuntimeRollback::SelectProxy {
                            group: group.to_string(),
                            prior_member,
                        },
                    )));
                }
                DeviceVpnOperation::SwitchTemplate => {
                    let tpl = payload
                        .get("template_preset")
                        .or_else(|| payload.get("template"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            DeviceVpnServiceError::Validation("missing template_preset".into())
                        })?;
                    let prior_template = vpn.local_status().await.template_preset;
                    let mut req = LocalVpnApplyReq::default();
                    req.template_preset = Some(tpl.to_string());
                    vpn.local_apply(req)
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                    return Ok(StagedOperation::with_rollback(ConfigRollback::runtime_only(
                        RuntimeRollback::TemplatePreset {
                            template_preset: prior_template,
                        },
                    )));
                }
                DeviceVpnOperation::SyncCore => {
                    vpn.local_sync_core()
                        .await
                        .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                }
                DeviceVpnOperation::UpdateGeodata => {
                    let res = vpn.local_update_geodata().await;
                    if !res.ok {
                        return Err(DeviceVpnServiceError::Apply(
                            res.detail.unwrap_or(res.status),
                        ));
                    }
                }
                DeviceVpnOperation::FlushFakeIp => {
                    let res = vpn.local_flush_fakeip().await;
                    if !res.ok {
                        return Err(DeviceVpnServiceError::Apply(
                            res.detail.unwrap_or(res.status),
                        ));
                    }
                }
                DeviceVpnOperation::SetAppRules | DeviceVpnOperation::SetGameBoost => {}
            }
            Ok(StagedOperation::none())
        }
    }
}

/// Remove ONLY `previous_managed` entries (entries previously introduced by Game Boost)
/// from `existing`, append only the entries from `next_desired` that are NOT already present
/// as user-owned entries (case-insensitively), and return `(merged_filters, newly_owned_managed)`.
///
/// Pre-existing user entries that overlap a preset (e.g. user already configured
/// `+.steamcommunity.com` before enabling CS2) are NEVER placed into `newly_owned_managed`
/// and therefore are NEVER removed when Game Boost switches presets or disables (`P1-08`).
#[cfg_attr(not(any(test, feature = "vpn-client")), allow(dead_code))]
pub(crate) fn recompute_managed_fake_ip_filters(
    existing: &[String],
    previous_managed: &[String],
    next_desired: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut out: Vec<String> = existing
        .iter()
        .filter(|item| {
            !previous_managed
                .iter()
                .any(|old| old.eq_ignore_ascii_case(item))
        })
        .cloned()
        .collect();
    let mut owned_managed: Vec<String> = Vec::new();
    for f in next_desired {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(f)) {
            out.push(f.clone());
            owned_managed.push(f.clone());
        }
    }
    (out, owned_managed)
}

fn bump_revision_epoch_monotonic(g: &mut ServiceInner) -> u64 {
    let next = g.revision_epoch.saturating_add(1).max(now_unix_ms()).max(2);
    g.revision_epoch = next;
    next
}

fn epoch_recovery_marker_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(EPOCH_RECOVERY_MARKER_FILE)
}

fn epoch_recovery_backup_marker_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(EPOCH_RECOVERY_BACKUP_MARKER_FILE)
}

/// Synchronize the parent directory entry of `path` to stable storage (P1-R6-01).
/// - On Unix: opens the parent directory and calls `sync_all()`.
/// - On Windows: opens the parent directory with `FILE_FLAG_BACKUP_SEMANTICS` and
///   `GENERIC_WRITE` and calls `sync_all()` (`FlushFileBuffers`), failing closed with `Err`
///   if the filesystem or permissions reject directory synchronization (NEVER a silent no-op).
/// - On any other target: fails closed with `Err` rather than claiming durability.
fn fsync_parent_dir(path: &Path) -> Result<()> {
    let dir_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(dir_path)
            .with_context(|| format!("open parent dir for fsync {}", dir_path.display()))?;
        dir.sync_all()
            .with_context(|| format!("fsync parent dir {}", dir_path.display()))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir_path)
            .with_context(|| {
                format!(
                    "open parent dir with FILE_FLAG_BACKUP_SEMANTICS for FlushFileBuffers {}",
                    dir_path.display()
                )
            })?;
        dir.sync_all()
            .with_context(|| format!("FlushFileBuffers parent dir {}", dir_path.display()))?;
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        anyhow::bail!(
            "parent-directory durability fsync is unsupported on this platform for {}",
            dir_path.display()
        )
    }
}

/// Durably write `payload` to `path` with explicit file `sync_all()` AND parent-directory
/// `sync_all()` (`dir_sync`) so power loss or crash cannot silently drop a recovery-epoch fence.
fn write_marker_durable_with<F>(path: &Path, payload: &[u8], dir_sync: F) -> Result<()>
where
    F: Fn(&Path) -> Result<()>,
{
    if write_atomic_0600_serialized(path, payload).is_ok() {
        dir_sync(path)?;
        return Ok(());
    }
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("open durable marker {}", path.display()))?;
    f.write_all(payload)
        .with_context(|| format!("write durable marker {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("fsync durable marker {}", path.display()))?;
    drop(f);
    dir_sync(path)?;
    Ok(())
}

/// P1-R5-01 / P1-R6-01: Write the recovery-epoch fence marker durably (file + parent dir fsync),
/// falling back to a secondary backup fence file if the primary marker path is obstructed.
/// Returns `Err` if BOTH durable marker paths fail (including parent-dir durability failure!)
/// so callers keep `epoch_marker_durable = false` and retry on every recovery attempt.
fn write_epoch_recovery_marker(vpn_data_dir: &Path, epoch: u64) -> Result<()> {
    write_epoch_recovery_marker_with(vpn_data_dir, epoch, fsync_parent_dir)
}

fn write_epoch_recovery_marker_with<F>(
    vpn_data_dir: &Path,
    epoch: u64,
    dir_sync: F,
) -> Result<()>
where
    F: Fn(&Path) -> Result<()>,
{
    let payload = epoch.to_string();
    let primary = epoch_recovery_marker_path(vpn_data_dir);
    match write_marker_durable_with(&primary, payload.as_bytes(), &dir_sync) {
        Ok(()) => Ok(()),
        Err(primary_err) => {
            let backup = epoch_recovery_backup_marker_path(vpn_data_dir);
            match write_marker_durable_with(&backup, payload.as_bytes(), &dir_sync) {
                Ok(()) => {
                    tracing::warn!(
                        primary = %primary.display(),
                        backup = %backup.display(),
                        primary_error = %primary_err,
                        epoch,
                        "primary VPN epoch recovery marker failed; persisted durable backup fence"
                    );
                    Ok(())
                }
                Err(backup_err) => {
                    tracing::error!(
                        primary = %primary.display(),
                        backup = %backup.display(),
                        primary_error = %primary_err,
                        backup_error = %backup_err,
                        epoch,
                        "failed to persist durable VPN epoch recovery fence (primary and backup)"
                    );
                    anyhow::bail!(
                        "primary marker failed ({primary_err:#}); backup fence failed ({backup_err:#})"
                    )
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum EpochMarkerRead {
    Absent,
    Present(u64),
    ReadError {
        max_epoch: Option<u64>,
        error: String,
    },
}

fn read_single_epoch_marker(path: &Path) -> EpochMarkerRead {
    match std::fs::read_to_string(path) {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(ep) => EpochMarkerRead::Present(ep.max(2)),
            Err(e) => EpochMarkerRead::ReadError {
                max_epoch: None,
                error: format!("invalid epoch recovery marker {}: {e}", path.display()),
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => EpochMarkerRead::Absent,
        Err(e) => EpochMarkerRead::ReadError {
            max_epoch: None,
            error: format!(
                "I/O error reading epoch recovery marker {} ({:?}): {e}",
                path.display(),
                e.kind()
            ),
        },
    }
}

/// P1-R5-01: Read BOTH primary and backup recovery-epoch fence markers, treating ANY
/// non-`NotFound` read/parse error as fail-closed [`EpochMarkerRead::ReadError`] (NEVER as absence).
fn read_epoch_recovery_marker(vpn_data_dir: &Path) -> EpochMarkerRead {
    let primary = read_single_epoch_marker(&epoch_recovery_marker_path(vpn_data_dir));
    let backup = read_single_epoch_marker(&epoch_recovery_backup_marker_path(vpn_data_dir));
    match (primary, backup) {
        (EpochMarkerRead::Absent, EpochMarkerRead::Absent) => EpochMarkerRead::Absent,
        (EpochMarkerRead::Present(a), EpochMarkerRead::Absent)
        | (EpochMarkerRead::Absent, EpochMarkerRead::Present(a)) => EpochMarkerRead::Present(a),
        (EpochMarkerRead::Present(a), EpochMarkerRead::Present(b)) => {
            EpochMarkerRead::Present(a.max(b))
        }
        (
            EpochMarkerRead::ReadError { max_epoch: m1, error: e1 },
            EpochMarkerRead::ReadError { max_epoch: m2, error: e2 },
        ) => EpochMarkerRead::ReadError {
            max_epoch: match (m1, m2) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            error: format!("{e1}; {e2}"),
        },
        (EpochMarkerRead::ReadError { max_epoch, error }, EpochMarkerRead::Present(ep))
        | (EpochMarkerRead::Present(ep), EpochMarkerRead::ReadError { max_epoch, error }) => {
            EpochMarkerRead::ReadError {
                max_epoch: Some(max_epoch.map_or(ep, |m| m.max(ep))),
                error,
            }
        }
        (EpochMarkerRead::ReadError { max_epoch, error }, EpochMarkerRead::Absent)
        | (EpochMarkerRead::Absent, EpochMarkerRead::ReadError { max_epoch, error }) => {
            EpochMarkerRead::ReadError { max_epoch, error }
        }
    }
}

fn clear_epoch_recovery_marker(vpn_data_dir: &Path) -> Result<()> {
    let mut removed_any = false;
    let mut errors = Vec::new();
    for mpath in [
        epoch_recovery_marker_path(vpn_data_dir),
        epoch_recovery_backup_marker_path(vpn_data_dir),
    ] {
        match std::fs::remove_file(&mpath) {
            Ok(()) => removed_any = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(
                    path = %mpath.display(),
                    error = %e,
                    "failed to remove VPN epoch recovery marker after durable commit"
                );
                errors.push(format!("{}: {e}", mpath.display()));
            }
        }
    }
    if removed_any {
        if let Err(e) = fsync_parent_dir(&epoch_recovery_marker_path(vpn_data_dir)) {
            errors.push(format!("parent dir fsync: {e:#}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("{}", errors.join("; "))
    }
}

/// P1-R4-01 / P1-R5-01: Bump `revision_epoch` after a failed rollback and immediately attempt to
/// persist the bumped epoch to `device-vpn-service.json`. If persisting the bumped epoch ALSO fails,
/// mark `g.needs_epoch_recovery = true` and durably persist the recovery fence (primary + backup).
/// Returns `(new_epoch, state_persisted, marker_persisted)`.
fn handle_rollback_failure_locked(vpn_data_dir: &Path, g: &mut ServiceInner) -> (u64, bool, bool) {
    let new_epoch = bump_revision_epoch_monotonic(g);
    let epoch_state = g.to_persisted();
    match commit_state_durable(vpn_data_dir, &epoch_state) {
        Ok(()) => match clear_epoch_recovery_marker(vpn_data_dir) {
            Ok(()) => {
                g.needs_epoch_recovery = false;
                g.epoch_marker_durable = false;
                (new_epoch, true, true)
            }
            Err(clr_err) => {
                g.needs_epoch_recovery = true;
                g.epoch_marker_durable = false;
                tracing::error!(
                    revision_epoch = new_epoch,
                    error = %clr_err,
                    "committed bumped revision_epoch but failed to clear recovery marker; keeping service fenced"
                );
                (new_epoch, true, false)
            }
        },
        Err(ep_err) => {
            g.needs_epoch_recovery = true;
            let marker_persisted = write_epoch_recovery_marker(vpn_data_dir, new_epoch).is_ok();
            g.epoch_marker_durable = marker_persisted;
            tracing::error!(
                revision_epoch = new_epoch,
                marker_persisted,
                error = %ep_err,
                "failed to persist bumped revision_epoch after rollback failure; fencing mutations until recovery succeeds"
            );
            (new_epoch, false, marker_persisted)
        }
    }
}

/// Retry persisting a pending bumped `revision_epoch` (and FIRST re-attempt any blocked startup
/// read or corrupt-file quarantine per P1-R6-02) before permitting normal mutations.
///
/// Serializes delayed startup DNS reconciliation under `vpn.lock_reconcile().await` and
/// synchronously updates in-memory runtime settings so a concurrent LocalAPI user edit can
/// never be overwritten (`R6 P1-08`).
async fn ensure_epoch_recovered_locked(
    vpn_data_dir: &Path,
    g: &mut ServiceInner,
    #[cfg(feature = "vpn-client")] vpn: Option<&Arc<super::VpnRuntimeManager>>,
) -> std::result::Result<(), DeviceVpnServiceError> {
    ensure_epoch_recovered_with_hooks(
        vpn_data_dir,
        g,
        #[cfg(feature = "vpn-client")]
        vpn,
        commit_state_durable,
        copy_corrupt_regular_file_for_quarantine,
    )
    .await
}

async fn ensure_epoch_recovered_with_hooks<F, Q>(
    vpn_data_dir: &Path,
    g: &mut ServiceInner,
    #[cfg(feature = "vpn-client")] vpn: Option<&Arc<super::VpnRuntimeManager>>,
    commit_fn: F,
    quarantine_fn: Q,
) -> std::result::Result<(), DeviceVpnServiceError>
where
    F: Fn(&Path, &PersistedServiceState) -> Result<()>,
    Q: Fn(&Path, u64) -> Result<PathBuf>,
{
    if !g.needs_epoch_recovery && g.startup_block == StartupRecoveryBlock::None {
        return Ok(());
    }
    // P1-R6-02: If startup failed due to an OS I/O read error or failed quarantine backup,
    // NEVER commit placeholder replacement state or remove the journal! Re-run the full
    // startup read + mandatory quarantine from disk FIRST.
    if g.startup_block != StartupRecoveryBlock::None {
        let outcome = load_state_with_recovery_full_with_hooks(
            vpn_data_dir,
            Some(g.revision_epoch),
            &commit_fn,
            &quarantine_fn,
        );
        if outcome.startup_block != StartupRecoveryBlock::None {
            g.revision_epoch = g.revision_epoch.max(outcome.state.revision_epoch);
            g.needs_epoch_recovery = true;
            g.epoch_marker_durable = outcome.epoch_marker_durable;
            g.startup_block = outcome.startup_block.clone();
            return Err(DeviceVpnServiceError::Persistence(format!(
                "startup state recovery still blocked ({:?}); refusing mutation and preserving state/journal untouched",
                outcome.startup_block
            )));
        }
        // Original read + any required quarantine succeeded! Run startup DNS reconciliation
        // serialized under `vpn.lock_reconcile().await` with a synchronous in-memory update
        // BEFORE bumping epoch and hydrating `ServiceInner` (`R5 P1-08`, `R6 P1-08`).
        let floor = g.revision_epoch;
        let mut recovered = outcome.state;
        #[cfg(feature = "vpn-client")]
        {
            let reconciled_ok = match vpn {
                Some(vpn_mgr) => {
                    let rg = vpn_mgr.lock_reconcile().await;
                    reconcile_runtime_dns_filters_on_startup_locked(
                        vpn_data_dir,
                        &recovered,
                        Some((vpn_mgr, &rg)),
                    )
                    .await
                }
                None => reconcile_runtime_dns_filters_on_startup(vpn_data_dir, &recovered, None),
            };
            if reconciled_ok {
                recovered.pending_remove_game_fake_ip_filters.clear();
            }
        }
        if recovered.revision_epoch < floor {
            recovered.revision_epoch = floor;
        }
        g.hydrate_from_persisted(recovered);
        g.startup_block = StartupRecoveryBlock::None;
        g.needs_epoch_recovery = outcome.needs_epoch_recovery;
        g.epoch_marker_durable = outcome.epoch_marker_durable;
        let snapshot = g.to_persisted();
        reconcile_standalone_projections(vpn_data_dir, &snapshot);
        if !g.needs_epoch_recovery {
            return Ok(());
        }
    }

    if !g.epoch_marker_durable {
        g.epoch_marker_durable = write_epoch_recovery_marker(vpn_data_dir, g.revision_epoch).is_ok();
    }
    let state = g.to_persisted();
    match commit_fn(vpn_data_dir, &state) {
        Ok(()) => match clear_epoch_recovery_marker(vpn_data_dir) {
            Ok(()) => {
                g.needs_epoch_recovery = false;
                g.epoch_marker_durable = false;
                Ok(())
            }
            Err(clr_err) => {
                g.needs_epoch_recovery = true;
                g.epoch_marker_durable = false;
                Err(DeviceVpnServiceError::Persistence(format!(
                    "epoch recovery pending; persisted revision_epoch {} but failed to clear recovery fence marker: {clr_err:#}",
                    g.revision_epoch
                )))
            }
        },
        Err(e) => {
            let marker_res = write_epoch_recovery_marker(vpn_data_dir, g.revision_epoch);
            g.epoch_marker_durable = marker_res.is_ok();
            let marker_note = match marker_res {
                Ok(()) => "durable recovery fence active".to_string(),
                Err(me) => format!("durable recovery fence write also failed: {me:#}"),
            };
            Err(DeviceVpnServiceError::Persistence(format!(
                "epoch recovery pending; refusing mutation until bumped revision_epoch {} is durably persisted ({marker_note}): {e:#}",
                g.revision_epoch
            )))
        }
    }
}

fn mirror_app_rules_projection(vpn_data_dir: &Path, rules: &VpnAppRulesPayload) {
    if let Err(e) = super::app_rules::save_app_rules_atomic(vpn_data_dir, rules) {
        tracing::warn!(
            dir = %vpn_data_dir.display(),
            error = %e,
            "failed to mirror authoritative app_rules projection to app-rules.json"
        );
    }
}

fn mirror_game_boost_projection(vpn_data_dir: &Path, cfg: &GameBoostConfig) {
    if let Err(e) = super::game_boost::save_game_boost_atomic(vpn_data_dir, cfg) {
        tracing::warn!(
            dir = %vpn_data_dir.display(),
            error = %e,
            "failed to mirror authoritative game_boost projection to game-boost.json"
        );
    }
}

#[cfg(feature = "vpn-client")]
fn mirror_router_lan_policy_projection(vpn_data_dir: &Path, policy: &StoredRouterLanPolicy) {
    if let Err(e) = save_router_lan_policy_atomic(vpn_data_dir, policy) {
        tracing::warn!(
            dir = %vpn_data_dir.display(),
            error = %e,
            "failed to mirror authoritative router_lan_policy projection to router-lan-policy.json"
        );
    }
}

/// Strict core logic for reconciling `vpn-runtime-settings.json` against a committed
/// `PersistedServiceState` (`R7 P1-08`, `R7 P1-09`):
/// - Strictly validates the merged `dns_fake_ip_filter` list via `normalize_fake_ip_filters_strict`
///   BEFORE touching disk or advancing `(game_boost_filter_sync_epoch, game_boost_filter_sync_rev)`
///   so an over-limit merge (e.g. 128 valid user filters + 1 managed filter) NEVER silently wipes
///   the user's filters via `.ok()` sanitization (`R7 P1-09`).
#[cfg(feature = "vpn-client")]
enum ReconcileDnsProjectionErr {
    IoOrCorrupt(String),
    Validation(String),
}

#[cfg(feature = "vpn-client")]
fn reconcile_runtime_dns_filters_disk_strict(
    vpn_data_dir: &Path,
    state: &PersistedServiceState,
    allow_stamp_only_on_validation_err: bool,
) -> std::result::Result<
    Option<super::runtime_settings::AdvancedVpnSettings>,
    ReconcileDnsProjectionErr,
> {
    if state.game_boost_filter_sync_rev == 0 {
        return Ok(None);
    }
    let state_epoch = if state.game_boost_filter_sync_epoch > 0 {
        state.game_boost_filter_sync_epoch
    } else {
        state.revision_epoch.max(1)
    };
    let mut adv = match super::runtime_settings::AdvancedVpnSettings::load_checked(vpn_data_dir) {
        super::runtime_settings::LoadRuntimeSettingsOutcome::Loaded(cfg) => *cfg,
        super::runtime_settings::LoadRuntimeSettingsOutcome::Absent => {
            super::runtime_settings::AdvancedVpnSettings::default()
        }
        super::runtime_settings::LoadRuntimeSettingsOutcome::Error(err) => {
            return Err(ReconcileDnsProjectionErr::IoOrCorrupt(err));
        }
    };
    let adv_rev = adv.game_boost_filter_sync_rev.unwrap_or(0);
    let adv_epoch = match adv.game_boost_filter_sync_epoch {
        Some(ep) if ep > 0 => ep,
        _ if adv_rev > 0 => 1,
        _ => 0,
    };
    if (adv_epoch, adv_rev) >= (state_epoch, state.game_boost_filter_sync_rev) {
        return Ok(None);
    }
    let mut out: Vec<String> = adv
        .dns_fake_ip_filter
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|item| {
            !state
                .pending_remove_game_fake_ip_filters
                .iter()
                .any(|rem| rem.eq_ignore_ascii_case(item))
        })
        .collect();
    for owned in &state.managed_game_fake_ip_filters {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(owned)) {
            out.push(owned.clone());
        }
    }
    let validated = match super::runtime_settings::normalize_fake_ip_filters_strict(&out) {
        Ok(v) => v,
        Err(e) => {
            if allow_stamp_only_on_validation_err {
                // Caller is explicitly replacing the full filter list with a pre-validated
                // user list (`<= MAX_CUSTOM_FAKE_IP_FILTERS`); advance the in-memory sync stamp
                // so the caller's atomic save acknowledges prior pending removals without
                // locking the user out of shrinking a 128-entry filter list!
                adv.game_boost_filter_sync_epoch = Some(state_epoch);
                adv.game_boost_filter_sync_rev = Some(state.game_boost_filter_sync_rev);
                return Ok(Some(adv));
            }
            return Err(ReconcileDnsProjectionErr::Validation(format!("{e:#}")));
        }
    };
    adv.dns_fake_ip_filter = Some(validated);
    adv.game_boost_filter_sync_epoch = Some(state_epoch);
    adv.game_boost_filter_sync_rev = Some(state.game_boost_filter_sync_rev);
    adv.save_atomic_0600(vpn_data_dir)
        .map_err(|e| ReconcileDnsProjectionErr::IoOrCorrupt(format!("{e:#}")))?;
    Ok(Some(adv))
}

/// Shared core logic for reconciling `vpn-runtime-settings.json` against a committed
/// `PersistedServiceState`. Returns `(caught_up_or_saved, reconciled_settings_if_written)`.
#[cfg(feature = "vpn-client")]
fn reconcile_runtime_dns_filters_disk(
    vpn_data_dir: &Path,
    state: &PersistedServiceState,
) -> (bool, Option<super::runtime_settings::AdvancedVpnSettings>) {
    match reconcile_runtime_dns_filters_disk_strict(vpn_data_dir, state, false) {
        Ok(reconciled) => (true, reconciled),
        Err(ReconcileDnsProjectionErr::IoOrCorrupt(err)) => {
            tracing::warn!(
                dir = %vpn_data_dir.display(),
                error = %err,
                "refusing to overwrite unreadable/corrupt vpn-runtime-settings.json during game-boost DNS startup repair; preserving existing file and pending recovery"
            );
            (false, None)
        }
        Err(ReconcileDnsProjectionErr::Validation(err)) => {
            tracing::warn!(
                dir = %vpn_data_dir.display(),
                error = %err,
                "refusing to overwrite vpn-runtime-settings.json during game-boost DNS startup repair because merged dns_fake_ip_filter fails strict validation; preserving original file and pending recovery (R7 P1-09)"
            );
            (false, None)
        }
    }
}

/// Resolve any outstanding un-projected Game Boost DNS filter revision committed in
/// `device-vpn-service.json` BEFORE accepting a subsequent LocalAPI settings mutation
/// (`R7 P1-08`). Must be invoked while holding `VpnRuntimeManager::reconcile_lock`.
#[cfg(feature = "vpn-client")]
pub(crate) fn resolve_outstanding_game_boost_dns_projection(
    vpn_data_dir: &Path,
    user_replacing_filters: bool,
) -> anyhow::Result<Option<super::runtime_settings::AdvancedVpnSettings>> {
    if journal_path(vpn_data_dir).exists() {
        anyhow::bail!(
            "un-replayed commit journal {} is still present; refusing to resolve game-boost DNS projection until journal recovery completes (R8 P2-02)",
            journal_path(vpn_data_dir).display()
        );
    }
    let path = state_path(vpn_data_dir);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            anyhow::bail!(
                "cannot read {} to resolve outstanding game-boost DNS projection: {e}",
                path.display()
            );
        }
    };
    let state: PersistedServiceState = serde_json::from_str(&raw).map_err(|e| {
        anyhow::anyhow!(
            "cannot parse {} to resolve outstanding game-boost DNS projection: {e}",
            path.display()
        )
    })?;
    match reconcile_runtime_dns_filters_disk_strict(vpn_data_dir, &state, user_replacing_filters) {
        Ok(adv_opt) => Ok(adv_opt),
        Err(ReconcileDnsProjectionErr::IoOrCorrupt(err)) => anyhow::bail!(
            "cannot resolve outstanding game-boost DNS filter projection before settings edit: {err}"
        ),
        Err(ReconcileDnsProjectionErr::Validation(err)) => anyhow::bail!(
            "outstanding game-boost DNS filter projection failed strict validation: {err}"
        ),
    }
}

#[cfg(feature = "vpn-client")]
fn reconcile_runtime_dns_filters_on_startup(
    vpn_data_dir: &Path,
    state: &PersistedServiceState,
    vpn: Option<&Arc<super::VpnRuntimeManager>>,
) -> bool {
    let (saved_ok, reconciled_adv) = reconcile_runtime_dns_filters_disk(vpn_data_dir, state);
    if let (Some(vpn), Some(adv)) = (vpn, reconciled_adv) {
        vpn.sync_dns_fake_ip_filter_from_startup_reconcile(
            adv.dns_fake_ip_filter,
            adv.game_boost_filter_sync_epoch,
            adv.game_boost_filter_sync_rev,
        );
    }
    saved_ok
}

/// Async serialized variant invoked under `reconcile_lock` during delayed startup recovery
/// (`R6 P1-08`): completes in-memory settings synchronization synchronously under the same
/// lock boundary with zero background spawn.
#[cfg(feature = "vpn-client")]
async fn reconcile_runtime_dns_filters_on_startup_locked(
    vpn_data_dir: &Path,
    state: &PersistedServiceState,
    vpn_and_rg: Option<(&Arc<super::VpnRuntimeManager>, &tokio::sync::MutexGuard<'_, ()>)>,
) -> bool {
    let (saved_ok, reconciled_adv) = reconcile_runtime_dns_filters_disk(vpn_data_dir, state);
    if let (Some((vpn, rg)), Some(adv)) = (vpn_and_rg, reconciled_adv) {
        vpn.sync_dns_fake_ip_filter_from_startup_reconcile_locked(rg, adv)
            .await;
    }
    saved_ok
}

/// Reconcile `g.pending_remove_game_fake_ip_filters` against the durable settings stamp on
/// disk BEFORE carrying pending removals into a new committed revision (`R6 P1-09`).
fn prune_acknowledged_pending_removals(vpn_data_dir: &Path, g: &mut ServiceInner) {
    if g.pending_remove_game_fake_ip_filters.is_empty() || g.game_boost_filter_sync_rev == 0 {
        return;
    }
    #[cfg(feature = "vpn-client")]
    {
        let state_epoch = if g.game_boost_filter_sync_epoch > 0 {
            g.game_boost_filter_sync_epoch
        } else {
            g.revision_epoch.max(1)
        };
        if let super::runtime_settings::LoadRuntimeSettingsOutcome::Loaded(disk_adv) =
            super::runtime_settings::AdvancedVpnSettings::load_checked(vpn_data_dir)
        {
            let adv_rev = disk_adv.game_boost_filter_sync_rev.unwrap_or(0);
            let adv_epoch = match disk_adv.game_boost_filter_sync_epoch {
                Some(ep) if ep > 0 => ep,
                _ if adv_rev > 0 => 1,
                _ => 0,
            };
            if (adv_epoch, adv_rev) >= (state_epoch, g.game_boost_filter_sync_rev) {
                g.pending_remove_game_fake_ip_filters.clear();
            }
        }
    }
    #[cfg(not(feature = "vpn-client"))]
    let _ = vpn_data_dir;
}

fn apply_staged_filters_to_candidate(
    candidate: &mut PersistedServiceState,
    prev_pending_removes: &[String],
    sgb: &StagedGameBoost,
    next_rev: u64,
) {
    candidate.managed_filter_ownership_version = 1;
    candidate.managed_game_fake_ip_filters = sgb.owned_managed_filters.clone();
    if sgb.filters_changed {
        let mut pending_rem = prev_pending_removes.to_vec();
        for r in &sgb.removed_managed_filters {
            if !pending_rem.iter().any(|x| x.eq_ignore_ascii_case(r)) {
                pending_rem.push(r.clone());
            }
        }
        pending_rem.retain(|x| {
            !sgb.owned_managed_filters
                .iter()
                .any(|owned| owned.eq_ignore_ascii_case(x))
        });
        candidate.pending_remove_game_fake_ip_filters = pending_rem;
        candidate.game_boost_filter_sync_epoch = candidate.revision_epoch.max(1);
        candidate.game_boost_filter_sync_rev = next_rev;
    }
}

/// Returns `true` when `device-vpn-service.json` on disk ALREADY contains the atomically
/// published `candidate` revision/epoch (and command idempotency entry, if any), proving a
/// commit error occurred post-publication rather than pre-rename (`P1-04`).
fn disk_state_matches_published(
    vpn_data_dir: &Path,
    candidate: &PersistedServiceState,
    cmd_id: Option<&str>,
) -> bool {
    let Ok(raw) = std::fs::read_to_string(state_path(vpn_data_dir)) else {
        return false;
    };
    let Ok(on_disk) = serde_json::from_str::<PersistedServiceState>(&raw) else {
        return false;
    };
    if on_disk.revision != candidate.revision || on_disk.revision_epoch != candidate.revision_epoch
    {
        return false;
    }
    match cmd_id {
        Some(id) => on_disk.idempotency_entries.iter().any(|e| e.command_id == id),
        None => true,
    }
}

fn reconcile_standalone_projections(vpn_data_dir: &Path, state: &PersistedServiceState) {
    if let Some(ref rules) = state.app_rules {
        mirror_app_rules_projection(vpn_data_dir, rules);
    }
    if let Some(ref cfg) = state.game_boost {
        mirror_game_boost_projection(vpn_data_dir, cfg);
    }
    #[cfg(feature = "vpn-client")]
    if let Some(ref policy) = state.router_lan_policy {
        mirror_router_lan_policy_projection(vpn_data_dir, policy);
    }
}

#[cfg(feature = "vpn-client")]
fn capture_gateway_rollback(prior: &tunnel_core::localapi::LocalVpnStatus) -> RuntimeRollback {
    // P1-R4-02: Capture configured gateway enablement (`gateway_mode != "off"`) rather than
    // transient `prior.running` so an enabled gateway undergoing Mihomo core restart is NEVER
    // rolled back to `enabled = false`.
    let trimmed_mode = prior.gateway_mode.trim();
    let prior_configured_enabled = if trimmed_mode.is_empty() {
        prior.running
    } else {
        !trimmed_mode.eq_ignore_ascii_case("off")
    };
    let prior_mode = if trimmed_mode.is_empty() {
        if prior_configured_enabled {
            "proxy".to_string()
        } else {
            "off".to_string()
        }
    } else {
        trimmed_mode.to_string()
    };
    RuntimeRollback::ApplyGateway {
        enabled: prior_configured_enabled,
        gateway_mode: prior_mode,
        restore_system_proxy: prior.running.then_some(prior.system_proxy_enabled),
    }
}

#[cfg(feature = "vpn-client")]
fn extract_selected_group_member(groups: &serde_json::Value, group: &str) -> Option<String> {
    groups
        .get("groups")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter().find(|entry| {
                entry
                    .get("name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|n| n == group)
            })
        })
        .and_then(|entry| {
            entry
                .get("selected")
                .or_else(|| entry.get("now"))
                .and_then(|s| s.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(feature = "vpn-client")]
fn check_route_mode_result(
    res: tunnel_core::localapi::LocalVpnModeResult,
) -> std::result::Result<(), DeviceVpnServiceError> {
    if !res.ok {
        return Err(DeviceVpnServiceError::Apply(
            res.error.unwrap_or_else(|| "set route mode failed".into()),
        ));
    }
    Ok(())
}

#[cfg(feature = "vpn-client")]
fn check_override_restore_result(
    save_res: tunnel_core::localapi::LocalVpnProfileDocSaveResult,
) -> Result<()> {
    if !save_res.ok {
        anyhow::bail!(
            "{}",
            save_res
                .error
                .unwrap_or_else(|| "Mihomo rejected __global__ override restore".into())
        );
    }
    Ok(())
}

#[cfg(feature = "vpn-client")]
async fn rollback_runtime_state(
    vpn: &super::VpnRuntimeManager,
    rt: RuntimeRollback,
) -> Result<()> {
    use tunnel_core::localapi::LocalVpnApplyReq;
    match rt {
        RuntimeRollback::ApplyGateway {
            enabled,
            gateway_mode,
            restore_system_proxy,
        } => {
            let mut req = LocalVpnApplyReq::default();
            req.enabled = Some(enabled);
            if !gateway_mode.trim().is_empty() {
                req.gateway_mode = Some(gateway_mode.clone());
            }
            req.system_proxy = restore_system_proxy;
            vpn.local_apply(req).await.with_context(|| {
                format!(
                    "restore prior gateway state (enabled={enabled}, gateway_mode={gateway_mode:?})"
                )
            })?;
            Ok(())
        }
        RuntimeRollback::RouteMode { route_mode } => {
            let res = vpn
                .local_set_mode(&route_mode)
                .await
                .with_context(|| format!("restore prior route_mode {route_mode:?}"))?;
            if !res.ok {
                anyhow::bail!(
                    "restore prior route_mode {route_mode:?} rejected: {}",
                    res.error.unwrap_or_else(|| "unknown error".into())
                );
            }
            Ok(())
        }
        RuntimeRollback::SelectProxy {
            group,
            prior_member,
        } => {
            let Some(prev) = prior_member else {
                anyhow::bail!(
                    "cannot restore prior proxy selection for group {group:?}: prior selection unknown"
                );
            };
            vpn.local_select_member(&group, &prev)
                .await
                .with_context(|| format!("restore prior proxy selection {group:?} -> {prev:?}"))?;
            Ok(())
        }
        RuntimeRollback::TemplatePreset { template_preset } => {
            if template_preset.trim().is_empty() {
                anyhow::bail!("cannot restore prior template_preset: prior preset unknown");
            }
            let mut req = LocalVpnApplyReq::default();
            req.template_preset = Some(template_preset.clone());
            vpn.local_apply(req)
                .await
                .with_context(|| format!("restore prior template_preset {template_preset:?}"))?;
            Ok(())
        }
    }
}

#[cfg(feature = "vpn-client")]
async fn rollback_mihomo_for_game_boost_locked(
    vpn: &super::VpnRuntimeManager,
    rg: &tokio::sync::MutexGuard<'_, ()>,
    prev_snap: super::MihomoRuntimeSnapshot,
    rb_errors: &mut Vec<String>,
) {
    if let Err(rb_sync_err) = vpn.sync_mihomo_for_game_boost_change_locked(rg).await {
        rb_errors.push(format!("mihomo rollback: {rb_sync_err:#}"));
        return;
    }
    let now_snap = vpn.snapshot_mihomo_runtime_availability().await;
    if prev_snap.active && !now_snap.active {
        rb_errors.push(
            "mihomo rollback left previously active gateway runtime offline".to_string(),
        );
    }
    if prev_snap.game_accel_adapter_active && !now_snap.game_accel_adapter_active {
        rb_errors.push(
            "mihomo rollback restored gateway child but lost previously active GameAccel UDP loopback adapter".to_string(),
        );
    }
}

#[cfg(feature = "vpn-client")]
async fn restore_global_override(
    vpn: &super::VpnRuntimeManager,
    prev: Option<String>,
    reconcile_guard: Option<&tokio::sync::MutexGuard<'_, ()>>,
) -> Result<()> {
    use super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID;
    use tunnel_core::localapi::LocalVpnProfileDocSaveReq;
    let save_res = match reconcile_guard {
        Some(rg) => vpn
            .stage_global_override_yaml_locked(rg, prev.unwrap_or_default())
            .await
            .context("restore __global__ Mihomo override (locked)")?,
        None => vpn
            .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                profile_id: Some(GLOBAL_OVERRIDE_PROFILE_ID.to_string()),
                name: None,
                raw_yaml: None,
                override_yaml: Some(prev.unwrap_or_default()),
                activate: false,
                validate_only: false,
            })
            .await
            .context("restore __global__ Mihomo override")?,
    };
    check_override_restore_result(save_res)
}

#[cfg(feature = "vpn-client")]
pub(crate) fn load_router_lan_policy(vpn_data_dir: &Path) -> StoredRouterLanPolicy {
    let path = vpn_data_dir.join(ROUTER_LAN_POLICY_FILE);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return StoredRouterLanPolicy::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

#[cfg(feature = "vpn-client")]
fn save_router_lan_policy_atomic(
    vpn_data_dir: &Path,
    policy: &StoredRouterLanPolicy,
) -> Result<()> {
    let path = vpn_data_dir.join(ROUTER_LAN_POLICY_FILE);
    let bytes = serde_json::to_vec_pretty(policy).context("serialize router-lan-policy.json")?;
    write_atomic_0600_serialized(&path, &bytes)
}

fn append_persisted_idempotency(
    entries: &mut Vec<PersistedIdempotencyEntry>,
    cmd_id: String,
    resp: DeviceVpnCommandResponse,
) {
    if entries.iter().any(|e| e.command_id == cmd_id) {
        return;
    }
    while entries.len() >= MAX_IDEMPOTENCY_ENTRIES {
        entries.remove(0);
    }
    entries.push(PersistedIdempotencyEntry {
        command_id: cmd_id,
        response: resp,
    });
}

fn remember_idempotent(
    inner: &mut ServiceInner,
    cmd_id: String,
    resp: DeviceVpnCommandResponse,
) {
    if inner.idempotency_cache.contains_key(&cmd_id) {
        return;
    }
    if inner.idempotency_order.len() >= MAX_IDEMPOTENCY_ENTRIES {
        if let Some(oldest) = inner.idempotency_order.pop_front() {
            inner.idempotency_cache.remove(&oldest);
        }
    }
    inner.idempotency_order.push_back(cmd_id.clone());
    inner.idempotency_cache.insert(cmd_id, resp);
}

#[cfg(feature = "vpn-client")]
fn parse_running_listen_port(st: &tunnel_core::localapi::LocalVpnStatus) -> Option<u16> {
    if !st.running {
        return None;
    }
    st.listen_addr
        .as_deref()
        .and_then(|addr| addr.rsplit_once(':'))
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .filter(|&p| p > 0)
}

fn state_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(STATE_FILE)
}

fn journal_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(JOURNAL_FILE)
}

enum StateFileLoad {
    Loaded(PersistedServiceState),
    Absent,
    /// File was read cleanly from disk, but its bytes are not valid `PersistedServiceState` JSON.
    Corrupt(String),
    /// Non-`NotFound` OS/filesystem I/O error (`PermissionDenied`, `IsADirectory`, `EIO`, etc.).
    /// NEVER classified as corruption and NEVER wiped/overwritten automatically (P1-R5-02).
    IoError(String),
}

fn read_persisted_state_file(path: &Path) -> StateFileLoad {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<PersistedServiceState>(&bytes) {
            Ok(mut state) => {
                state.revision_epoch = state.revision_epoch.max(1);
                StateFileLoad::Loaded(state)
            }
            Err(e) => StateFileLoad::Corrupt(format!("JSON decode error: {e}")),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => StateFileLoad::Absent,
        Err(e) => StateFileLoad::IoError(format!("I/O read error ({:?}): {e}", e.kind())),
    }
}

/// P1-R5-02: Durably copy a corrupt regular file to `<name>.corrupt.<ts>` with `0600` mode,
/// file `sync_all()`, AND parent-directory `sync_all()`. Returns `Ok(quarantined_path)` ONLY
/// when the preserved copy is durably synced on disk; callers MUST fail closed on `Err` and
/// NEVER overwrite or delete the original file without a preserved copy.
fn copy_corrupt_regular_file_for_quarantine(path: &Path, unix_ms: u64) -> Result<PathBuf> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat corrupt file {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!(
            "refusing to quarantine non-regular state path {}",
            path.display()
        );
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("state file has invalid filename: {}", path.display()))?;
    let bytes = std::fs::read(path)
        .with_context(|| format!("read corrupt file for quarantine {}", path.display()))?;

    use std::io::Write;
    let mut chosen: Option<(PathBuf, std::fs::File)> = None;
    for suffix in 0..32u32 {
        let candidate_name = if suffix == 0 {
            format!("{name}.corrupt.{unix_ms}")
        } else {
            format!("{name}.corrupt.{unix_ms}.{suffix}")
        };
        let candidate = path.with_file_name(candidate_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                chosen = Some((candidate, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("create quarantine backup {}", candidate.display())
                });
            }
        }
    }
    let Some((quarantined, mut file)) = chosen else {
        anyhow::bail!("exhausted quarantine filename attempts for {}", path.display());
    };
    let res: Result<()> = (|| {
        file.write_all(&bytes)
            .with_context(|| format!("write quarantine backup {}", quarantined.display()))?;
        file.sync_all()
            .with_context(|| format!("fsync quarantine backup {}", quarantined.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = res {
        let _ = std::fs::remove_file(&quarantined);
        return Err(e);
    }
    if let Err(e) = fsync_parent_dir(&quarantined) {
        let _ = std::fs::remove_file(&quarantined);
        return Err(e);
    }
    tracing::error!(
        path = %path.display(),
        quarantined = %quarantined.display(),
        "durably copied corrupt VPN state file to quarantine backup before replacement"
    );
    Ok(quarantined)
}

fn promote_recovery_journal(
    spath: &Path,
    jpath: &Path,
    j: PersistedServiceState,
) -> (PersistedServiceState, bool) {
    match serde_json::to_vec_pretty(&j)
        .map_err(anyhow::Error::from)
        .and_then(|bytes| {
            write_atomic_0600_serialized(spath, &bytes)?;
            fsync_parent_dir(spath)?;
            Ok(())
        })
    {
        Ok(()) => {
            if std::fs::remove_file(jpath).is_ok() {
                let _ = fsync_parent_dir(jpath);
            }
            (j, true)
        }
        Err(e) => {
            // P1-01: NEVER delete the recovery journal when promoting it to the
            // primary state file failed — retain it for the next restart!
            tracing::warn!(
                error = %e,
                journal = %jpath.display(),
                "failed to restore primary VPN state from journal; retaining journal"
            );
            (j, false)
        }
    }
}

fn load_state_with_recovery_full(vpn_data_dir: &Path) -> StartupLoadOutcome {
    load_state_with_recovery_full_with_hooks(
        vpn_data_dir,
        None,
        commit_state_durable,
        copy_corrupt_regular_file_for_quarantine,
    )
}

#[cfg(test)]
fn load_state_with_recovery(vpn_data_dir: &Path) -> (PersistedServiceState, bool) {
    let out = load_state_with_recovery_full(vpn_data_dir);
    (out.state, out.needs_epoch_recovery)
}

#[cfg(test)]
fn load_state_with_recovery_using<F>(
    vpn_data_dir: &Path,
    commit_fn: F,
) -> (PersistedServiceState, bool)
where
    F: Fn(&Path, &PersistedServiceState) -> Result<()>,
{
    let out = load_state_with_recovery_full_with_hooks(
        vpn_data_dir,
        None,
        commit_fn,
        copy_corrupt_regular_file_for_quarantine,
    );
    (out.state, out.needs_epoch_recovery)
}

#[cfg(test)]
fn load_state_with_recovery_with_hooks<F, Q>(
    vpn_data_dir: &Path,
    commit_fn: F,
    quarantine_fn: Q,
) -> (PersistedServiceState, bool)
where
    F: Fn(&Path, &PersistedServiceState) -> Result<()>,
    Q: Fn(&Path, u64) -> Result<PathBuf>,
{
    let out = load_state_with_recovery_full_with_hooks(vpn_data_dir, None, commit_fn, quarantine_fn);
    (out.state, out.needs_epoch_recovery)
}

fn load_state_with_recovery_full_with_hooks<F, Q>(
    vpn_data_dir: &Path,
    min_epoch: Option<u64>,
    commit_fn: F,
    quarantine_fn: Q,
) -> StartupLoadOutcome
where
    F: Fn(&Path, &PersistedServiceState) -> Result<()>,
    Q: Fn(&Path, u64) -> Result<PathBuf>,
{
    let spath = state_path(vpn_data_dir);
    let jpath = journal_path(vpn_data_dir);
    let main_state = read_persisted_state_file(&spath);
    let journal_state = read_persisted_state_file(&jpath);

    let (mut state, mut needs_epoch_recovery, startup_block, mut marker_write_ok) =
        match (main_state, journal_state) {
            (StateFileLoad::Loaded(m), StateFileLoad::Loaded(j)) => {
                let journal_newer = (j.revision_epoch, j.revision) >= (m.revision_epoch, m.revision);
                if journal_newer {
                    let (st, ok) = promote_recovery_journal(&spath, &jpath, j);
                    let mk_ok = if !ok {
                        write_epoch_recovery_marker(vpn_data_dir, st.revision_epoch.max(2)).is_ok()
                    } else {
                        false
                    };
                    (st, !ok, StartupRecoveryBlock::None, mk_ok)
                } else {
                    if std::fs::remove_file(&jpath).is_ok() {
                        let _ = fsync_parent_dir(&jpath);
                    }
                    (m, false, StartupRecoveryBlock::None, false)
                }
            }
            (StateFileLoad::Absent, StateFileLoad::Loaded(j)) => {
                let (st, ok) = promote_recovery_journal(&spath, &jpath, j);
                let mk_ok = if !ok {
                    write_epoch_recovery_marker(vpn_data_dir, st.revision_epoch.max(2)).is_ok()
                } else {
                    false
                };
                (st, !ok, StartupRecoveryBlock::None, mk_ok)
            }
            (StateFileLoad::Corrupt(err), StateFileLoad::Loaded(mut j)) => {
                // P1-R5-02 / P1-R6-02: Quarantine corrupt primary to `.corrupt.<ts>` (and REQUIRE
                // success!) BEFORE promoting the journal over it.
                let ts = now_unix_ms().max(2);
                tracing::warn!(
                    path = %spath.display(),
                    journal = %jpath.display(),
                    error = %err,
                    "primary VPN state corrupt; quarantining primary before recovering from valid journal"
                );
                match quarantine_fn(&spath, ts) {
                    Ok(_) => {
                        let (st, ok) = promote_recovery_journal(&spath, &jpath, j);
                        let mk_ok = if !ok {
                            write_epoch_recovery_marker(vpn_data_dir, st.revision_epoch.max(2))
                                .is_ok()
                        } else {
                            false
                        };
                        (st, !ok, StartupRecoveryBlock::None, mk_ok)
                    }
                    Err(qerr) => {
                        j.revision_epoch = j.revision_epoch.saturating_add(1).max(ts).max(2);
                        tracing::error!(
                            path = %spath.display(),
                            journal = %jpath.display(),
                            quarantine_error = %qerr,
                            "refusing to promote journal over corrupt primary because quarantine backup failed; fencing mutations"
                        );
                        let mk_ok =
                            write_epoch_recovery_marker(vpn_data_dir, j.revision_epoch).is_ok();
                        (
                            j,
                            true,
                            StartupRecoveryBlock::QuarantinePending {
                                paths: vec![spath.clone()],
                                error: format!("{qerr:#}"),
                            },
                            mk_ok,
                        )
                    }
                }
            }
            (StateFileLoad::Loaded(m), StateFileLoad::Absent) => {
                (m, false, StartupRecoveryBlock::None, false)
            }
            (StateFileLoad::Loaded(mut m), StateFileLoad::Corrupt(jerr)) => {
                let ts = now_unix_ms().max(2);
                tracing::warn!(
                    journal = %jpath.display(),
                    error = %jerr,
                    "corrupt legacy recovery journal detected while valid primary VPN state is intact; quarantining journal"
                );
                match quarantine_fn(&jpath, ts) {
                    Ok(_) => {
                        if std::fs::remove_file(&jpath).is_ok() {
                            let _ = fsync_parent_dir(&jpath);
                        }
                        (m, false, StartupRecoveryBlock::None, false)
                    }
                    Err(qerr) => {
                        m.revision_epoch = m.revision_epoch.saturating_add(1).max(ts).max(2);
                        tracing::error!(
                            journal = %jpath.display(),
                            quarantine_error = %qerr,
                            "failed to quarantine corrupt journal; retaining original journal and fencing mutations"
                        );
                        let mk_ok =
                            write_epoch_recovery_marker(vpn_data_dir, m.revision_epoch).is_ok();
                        (
                            m,
                            true,
                            StartupRecoveryBlock::QuarantinePending {
                                paths: vec![jpath.clone()],
                                error: format!("{qerr:#}"),
                            },
                            mk_ok,
                        )
                    }
                }
            }
            (StateFileLoad::Corrupt(err), StateFileLoad::Absent) => {
                // P1-R4-03 / P1-R5-02 / P1-R6-02: Require durable `.corrupt.<ts>` quarantine copy
                // to SUCCEED BEFORE atomically replacing `device-vpn-service.json`.
                let fresh_epoch = now_unix_ms().max(2);
                tracing::error!(
                    path = %spath.display(),
                    error = %err,
                    fresh_epoch,
                    "primary VPN state corrupt with no recovery journal; quarantining before advancing revision_epoch"
                );
                let fresh = PersistedServiceState {
                    revision: 0,
                    revision_epoch: fresh_epoch,
                    ..Default::default()
                };
                if let Err(qerr) = quarantine_fn(&spath, fresh_epoch) {
                    tracing::error!(
                        path = %spath.display(),
                        quarantine_error = %qerr,
                        fresh_epoch,
                        "quarantine backup of corrupt primary state failed; preserving original file and fencing mutations"
                    );
                    let mk_ok = write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                    (
                        fresh,
                        true,
                        StartupRecoveryBlock::QuarantinePending {
                            paths: vec![spath.clone()],
                            error: format!("{qerr:#}"),
                        },
                        mk_ok,
                    )
                } else {
                    match commit_fn(vpn_data_dir, &fresh) {
                        Ok(()) => (fresh, false, StartupRecoveryBlock::None, false),
                        Err(commit_err) => {
                            tracing::error!(
                                path = %spath.display(),
                                error = %commit_err,
                                fresh_epoch,
                                "failed to commit fresh bumped-epoch VPN state; retaining corrupt file on disk and fencing mutations"
                            );
                            let mk_ok =
                                write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                            (fresh, true, StartupRecoveryBlock::None, mk_ok)
                        }
                    }
                }
            }
            (StateFileLoad::Corrupt(err), StateFileLoad::Corrupt(jerr)) => {
                let fresh_epoch = now_unix_ms().max(2);
                tracing::error!(
                    path = %spath.display(),
                    journal = %jpath.display(),
                    primary_error = %err,
                    journal_error = %jerr,
                    fresh_epoch,
                    "both primary VPN state and recovery journal are corrupt; quarantining both before advancing revision_epoch"
                );
                let fresh = PersistedServiceState {
                    revision: 0,
                    revision_epoch: fresh_epoch,
                    ..Default::default()
                };
                let q1 = quarantine_fn(&spath, fresh_epoch);
                let q2 = quarantine_fn(&jpath, fresh_epoch);
                if q1.is_err() || q2.is_err() {
                    let mut pending = Vec::new();
                    let mut errs = Vec::new();
                    if let Err(e) = &q1 {
                        pending.push(spath.clone());
                        errs.push(format!("primary: {e:#}"));
                    }
                    if let Err(e) = &q2 {
                        pending.push(jpath.clone());
                        errs.push(format!("journal: {e:#}"));
                    }
                    tracing::error!(
                        path = %spath.display(),
                        journal = %jpath.display(),
                        primary_quarantine_ok = q1.is_ok(),
                        journal_quarantine_ok = q2.is_ok(),
                        fresh_epoch,
                        "quarantine backup failed; preserving corrupt files untouched and fencing mutations"
                    );
                    let mk_ok = write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                    (
                        fresh,
                        true,
                        StartupRecoveryBlock::QuarantinePending {
                            paths: pending,
                            error: errs.join("; "),
                        },
                        mk_ok,
                    )
                } else {
                    match commit_fn(vpn_data_dir, &fresh) {
                        Ok(()) => (fresh, false, StartupRecoveryBlock::None, false),
                        Err(commit_err) => {
                            tracing::error!(
                                path = %spath.display(),
                                error = %commit_err,
                                fresh_epoch,
                                "failed to commit fresh bumped-epoch VPN state; retaining corrupt files on disk and fencing mutations"
                            );
                            let mk_ok =
                                write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                            (fresh, true, StartupRecoveryBlock::None, mk_ok)
                        }
                    }
                }
            }
            (StateFileLoad::Absent, StateFileLoad::Corrupt(jerr)) => {
                let fresh_epoch = now_unix_ms().max(2);
                tracing::error!(
                    journal = %jpath.display(),
                    error = %jerr,
                    fresh_epoch,
                    "recovery journal corrupt while primary VPN state is absent; quarantining before advancing revision_epoch"
                );
                let fresh = PersistedServiceState {
                    revision: 0,
                    revision_epoch: fresh_epoch,
                    ..Default::default()
                };
                if let Err(qerr) = quarantine_fn(&jpath, fresh_epoch) {
                    tracing::error!(
                        journal = %jpath.display(),
                        quarantine_error = %qerr,
                        fresh_epoch,
                        "quarantine backup of corrupt journal failed; preserving original file and fencing mutations"
                    );
                    let mk_ok = write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                    (
                        fresh,
                        true,
                        StartupRecoveryBlock::QuarantinePending {
                            paths: vec![jpath.clone()],
                            error: format!("{qerr:#}"),
                        },
                        mk_ok,
                    )
                } else {
                    match commit_fn(vpn_data_dir, &fresh) {
                        Ok(()) => (fresh, false, StartupRecoveryBlock::None, false),
                        Err(commit_err) => {
                            tracing::error!(
                                journal = %jpath.display(),
                                error = %commit_err,
                                fresh_epoch,
                                "failed to commit fresh bumped-epoch VPN state; retaining corrupt journal on disk and fencing mutations"
                            );
                            let mk_ok =
                                write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                            (fresh, true, StartupRecoveryBlock::None, mk_ok)
                        }
                    }
                }
            }
            // P1-R5-02 / P1-R6-02: Non-NotFound I/O errors are NEVER classified as JSON corruption
            // and NEVER trigger quarantine/overwrite/deletion of the original state files!
            (StateFileLoad::IoError(err), StateFileLoad::Loaded(mut j)) => {
                let ts = now_unix_ms().max(2);
                j.revision_epoch = j.revision_epoch.saturating_add(1).max(ts).max(2);
                tracing::error!(
                    path = %spath.display(),
                    journal = %jpath.display(),
                    error = %err,
                    "I/O error reading primary VPN state; NOT classifying as corruption, retaining journal and fencing mutations"
                );
                let mk_ok = write_epoch_recovery_marker(vpn_data_dir, j.revision_epoch).is_ok();
                (
                    j,
                    true,
                    StartupRecoveryBlock::PrimaryIoReadError(err),
                    mk_ok,
                )
            }
            (StateFileLoad::Loaded(mut m), StateFileLoad::IoError(jerr)) => {
                let ts = now_unix_ms().max(2);
                m.revision_epoch = m.revision_epoch.saturating_add(1).max(ts).max(2);
                tracing::error!(
                    journal = %jpath.display(),
                    error = %jerr,
                    "I/O error reading VPN recovery journal; NOT classifying as corruption, retaining files and fencing mutations"
                );
                let mk_ok = write_epoch_recovery_marker(vpn_data_dir, m.revision_epoch).is_ok();
                (
                    m,
                    true,
                    StartupRecoveryBlock::JournalIoReadError(jerr),
                    mk_ok,
                )
            }
            (StateFileLoad::IoError(err), _) => {
                let fresh_epoch = now_unix_ms().max(2);
                tracing::error!(
                    path = %spath.display(),
                    journal = %jpath.display(),
                    error = %err,
                    fresh_epoch,
                    "I/O error reading primary VPN state; NOT classifying as corruption, leaving files untouched and fencing mutations"
                );
                let fresh = PersistedServiceState {
                    revision: 0,
                    revision_epoch: fresh_epoch,
                    ..Default::default()
                };
                let mk_ok = write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                (
                    fresh,
                    true,
                    StartupRecoveryBlock::PrimaryIoReadError(err),
                    mk_ok,
                )
            }
            (_, StateFileLoad::IoError(jerr)) => {
                let fresh_epoch = now_unix_ms().max(2);
                tracing::error!(
                    path = %spath.display(),
                    journal = %jpath.display(),
                    error = %jerr,
                    fresh_epoch,
                    "I/O error reading VPN recovery journal; NOT classifying as corruption, leaving files untouched and fencing mutations"
                );
                let fresh = PersistedServiceState {
                    revision: 0,
                    revision_epoch: fresh_epoch,
                    ..Default::default()
                };
                let mk_ok = write_epoch_recovery_marker(vpn_data_dir, fresh_epoch).is_ok();
                (
                    fresh,
                    true,
                    StartupRecoveryBlock::JournalIoReadError(jerr),
                    mk_ok,
                )
            }
            (StateFileLoad::Absent, StateFileLoad::Absent) => (
                PersistedServiceState::default(),
                false,
                StartupRecoveryBlock::None,
                false,
            ),
        };

    let blocked_by_io_or_quarantine = startup_block != StartupRecoveryBlock::None;

    // P1-R4-01 / P1-R5-01 / P1-R6-02: Honor any pending epoch-recovery marker AND treat any
    // non-NotFound marker read/parse error strictly as fail-closed `needs_epoch_recovery = true`!
    match read_epoch_recovery_marker(vpn_data_dir) {
        EpochMarkerRead::Absent => {
            if !blocked_by_io_or_quarantine
                && let Some(floor) = min_epoch
                && (needs_epoch_recovery || state.revision_epoch < floor)
            {
                state.revision_epoch = state
                    .revision_epoch
                    .saturating_add(1)
                    .max(floor)
                    .max(now_unix_ms())
                    .max(2);
                match commit_fn(vpn_data_dir, &state) {
                    Ok(()) => {
                        needs_epoch_recovery = false;
                        marker_write_ok = false;
                    }
                    Err(_) => {
                        marker_write_ok =
                            write_epoch_recovery_marker(vpn_data_dir, state.revision_epoch).is_ok();
                        needs_epoch_recovery = true;
                    }
                }
            }
        }
        EpochMarkerRead::ReadError { max_epoch, error } => {
            tracing::error!(
                error = %error,
                "failed to read VPN epoch recovery marker; failing closed into needs_epoch_recovery = true"
            );
            state.revision_epoch = state
                .revision_epoch
                .saturating_add(1)
                .max(max_epoch.unwrap_or(0))
                .max(min_epoch.unwrap_or(0))
                .max(now_unix_ms())
                .max(2);
            needs_epoch_recovery = true;
            marker_write_ok =
                write_epoch_recovery_marker(vpn_data_dir, state.revision_epoch).is_ok();
        }
        EpochMarkerRead::Present(marker_epoch) => {
            if !needs_epoch_recovery
                && !blocked_by_io_or_quarantine
                && state.revision_epoch >= marker_epoch.max(min_epoch.unwrap_or(0))
            {
                if clear_epoch_recovery_marker(vpn_data_dir).is_ok() {
                    marker_write_ok = false;
                } else {
                    needs_epoch_recovery = true;
                }
            } else if blocked_by_io_or_quarantine {
                state.revision_epoch = state
                    .revision_epoch
                    .max(marker_epoch)
                    .max(min_epoch.unwrap_or(0))
                    .max(2);
                needs_epoch_recovery = true;
            } else {
                state.revision_epoch = state
                    .revision_epoch
                    .saturating_add(1)
                    .max(marker_epoch)
                    .max(min_epoch.unwrap_or(0))
                    .max(now_unix_ms())
                    .max(2);
                match commit_fn(vpn_data_dir, &state) {
                    Ok(()) => {
                        if clear_epoch_recovery_marker(vpn_data_dir).is_ok() {
                            needs_epoch_recovery = false;
                            marker_write_ok = false;
                        } else {
                            needs_epoch_recovery = true;
                        }
                    }
                    Err(_) => {
                        marker_write_ok =
                            write_epoch_recovery_marker(vpn_data_dir, state.revision_epoch).is_ok();
                        needs_epoch_recovery = true;
                    }
                }
            }
        }
    }

    // Conservative migration for legacy HEAD installations (`managed_filter_ownership_version == 0`):
    // HEAD blindly recorded the entire preset filter list as managed, including pre-existing user
    // entries such as `+.steamcommunity.com`. Do not trust ambiguous legacy ownership for destructive
    // deletion on first disable/switch after upgrading (`P1-06`).
    if state.managed_filter_ownership_version == 0 {
        if !state.managed_game_fake_ip_filters.is_empty() {
            tracing::info!(
                count = state.managed_game_fake_ip_filters.len(),
                "migrating legacy managed_game_fake_ip_filters conservatively to preserve user-owned DNS entries"
            );
            state.managed_game_fake_ip_filters.clear();
        }
        state.managed_filter_ownership_version = 1;
    }

    StartupLoadOutcome {
        state,
        needs_epoch_recovery,
        startup_block,
        epoch_marker_durable: needs_epoch_recovery && marker_write_ok,
    }
}

/// Single-file atomic durable state commit:
/// Writes temp file -> fsync -> chmod 0600 -> atomic rename -> best-effort parent-dir fsync
/// directly to `device-vpn-service.json`, eliminating any two-phase journal-ahead window and
/// NEVER returning a false failure after atomic rename has already published `spath` (`P1-04`).
fn commit_state_durable(vpn_data_dir: &Path, state: &PersistedServiceState) -> Result<()> {
    commit_state_durable_with_post_sync(vpn_data_dir, state, fsync_parent_dir)
}

fn commit_state_durable_with_post_sync<P>(
    vpn_data_dir: &Path,
    state: &PersistedServiceState,
    post_sync_fn: P,
) -> Result<()>
where
    P: FnOnce(&Path) -> Result<()>,
{
    let bytes = serde_json::to_vec_pretty(state).context("serialize PersistedServiceState")?;
    let spath = state_path(vpn_data_dir);
    write_atomic_0600_serialized(&spath, &bytes)
        .with_context(|| format!("commit state {}", spath.display()))?;
    // Post-rename parent directory fsync is strictly warning-only: `spath` is ALREADY atomically
    // published on disk, so returning `Err` here would make callers roll back runtime state into
    // contradiction with the already-committed primary JSON (`P1-04`).
    if let Err(e) = post_sync_fn(&spath) {
        tracing::warn!(
            path = %spath.display(),
            error = %e,
            "post-rename parent directory fsync failed after atomic state publication; keeping committed state consistent"
        );
    }
    let jpath = journal_path(vpn_data_dir);
    match std::fs::remove_file(&jpath) {
        Ok(()) => {
            let _ = fsync_parent_dir(&jpath);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(
                error = %e,
                journal = %jpath.display(),
                "failed to remove legacy journal after primary commit"
            );
        }
    }
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_cas_conflict_and_persistent_command_idempotency_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );

        let cmd1 = DeviceVpnCommandEnvelope {
            command_id: "cmd-001".into(),
            device_id: "507f1f77bcf86cd799439011".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetAppRules,
            expected_revision: 0,
            revision_epoch: 1,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::json!({
                "rules": [{
                    "id": "r1",
                    "process_name": "WeChat.exe",
                    "display_name": "WeChat",
                    "action": "DIRECT",
                    "enabled": true
                }]
            }),
        };

        let r1 = svc.execute(cmd1.clone()).await;
        assert!(r1.ok);
        assert!(!r1.conflict);
        assert_eq!(r1.revision, 1);

        // Retrying exact command_id is idempotent (returns rev=1, no conflict, no double increment).
        let r1_dup = svc.execute(cmd1.clone()).await;
        assert!(r1_dup.ok);
        assert!(!r1_dup.conflict);
        assert_eq!(r1_dup.revision, 1);

        // Simulate daemon restart: reloaded service MUST remember rev=1 AND command_id="cmd-001"!
        drop(svc);
        let svc2 = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert_eq!(svc2.current_revision().await, (1, 1));
        let r1_after_restart = svc2.execute(cmd1).await;
        assert!(r1_after_restart.ok);
        assert!(!r1_after_restart.conflict);
        assert_eq!(r1_after_restart.revision, 1);

        // Direct PUT (`apply_app_rules`) MUST advance revision through the same serialized path!
        let _ = svc2
            .apply_app_rules(VpnAppRulesPayload::default())
            .await
            .unwrap();
        assert_eq!(svc2.current_revision().await, (2, 1));

        // Stale expected_revision with new command_id returns typed conflict with matching snapshot revision.
        let stale = DeviceVpnCommandEnvelope {
            command_id: "cmd-002".into(),
            device_id: "507f1f77bcf86cd799439011".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetAppRules,
            expected_revision: 1,
            revision_epoch: 1,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::json!({ "rules": [] }),
        };
        let r_stale = svc2.execute(stale).await;
        assert!(!r_stale.ok);
        assert!(r_stale.conflict);
        assert_eq!(r_stale.revision, 2);
        assert_eq!(r_stale.snapshot["revision"], serde_json::json!(2));
    }

    #[tokio::test]
    async fn propagates_persistence_failure_and_never_returns_ok_true() {
        let dir = tempfile::tempdir().unwrap();
        // Plant a regular file at the vpn_data_dir path so creating state files inside fails!
        let bad_dir = dir.path().join("not-a-dir");
        std::fs::write(&bad_dir, b"file").unwrap();

        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            bad_dir,
            #[cfg(feature = "vpn-client")]
            None,
        );
        let (cur_rev, cur_epoch) = svc.current_revision().await;
        assert_eq!(cur_rev, 0);
        // Unreadable parent path triggers corrupt-state monotonic epoch bump (never resets to 1).
        assert!(cur_epoch >= 2);
        let cmd = DeviceVpnCommandEnvelope {
            command_id: "cmd-fail-persist".into(),
            device_id: "507f1f77bcf86cd799439011".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetAppRules,
            expected_revision: cur_rev,
            revision_epoch: cur_epoch,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::json!({ "rules": [] }),
        };
        let resp = svc.execute(cmd).await;
        assert!(!resp.ok, "persistence failure must never return ok: true");
        assert!(!resp.conflict, "matching epoch must exercise persistence failure");
        assert_eq!(resp.revision, 0, "revision must not advance on persistence failure");
        assert!(resp.error.is_some());
    }

    #[test]
    fn recomputes_managed_game_fake_ip_filters_cleanly_on_preset_switch_and_disable() {
        let user_plus_cs2 = vec![
            "+.corp.internal".to_string(),
            "+.steamcommunity.com".to_string(),
            "+.steampowered.com".to_string(),
            "+.steamserver.net".to_string(),
        ];
        // Suppose user ALREADY owned `+.steamcommunity.com` before CS2 was enabled, so CS2 only
        // owned `+.steampowered.com` and `+.steamserver.net` (`P1-08`).
        let prev_cs2_owned = vec![
            "+.steampowered.com".to_string(),
            "+.steamserver.net".to_string(),
        ];
        let next_val = vec![
            "+.steamcommunity.com".to_string(),
            "+.riotgames.com".to_string(),
            "+.pvp.net".to_string(),
        ];

        // Switch CS2 -> Valorant removes ONLY CS2-owned filters and preserves user's
        // `+.corp.internal` AND `+.steamcommunity.com` without claiming ownership of either!
        let (switched, val_owned) =
            recompute_managed_fake_ip_filters(&user_plus_cs2, &prev_cs2_owned, &next_val);
        assert_eq!(
            switched,
            vec![
                "+.corp.internal".to_string(),
                "+.steamcommunity.com".to_string(),
                "+.riotgames.com".to_string(),
                "+.pvp.net".to_string(),
            ]
        );
        assert_eq!(
            val_owned,
            vec!["+.riotgames.com".to_string(), "+.pvp.net".to_string()],
            "pre-existing user entry `+.steamcommunity.com` must NOT be claimed as Game Boost managed"
        );

        // Disable Game Boost removes ONLY Valorant-owned filters and preserves BOTH user entries!
        let (disabled, off_owned) = recompute_managed_fake_ip_filters(&switched, &val_owned, &[]);
        assert_eq!(
            disabled,
            vec![
                "+.corp.internal".to_string(),
                "+.steamcommunity.com".to_string(),
            ]
        );
        assert!(off_owned.is_empty());
    }

    #[tokio::test]
    async fn recovery_retains_journal_when_primary_restore_fails_and_rolls_back_config_on_commit_error() {
        let dir = tempfile::tempdir().unwrap();
        // P1-01: Plant a directory at `device-vpn-service.json` so atomic rename over primary fails,
        // while a valid recovery journal exists -> journal must NOT be deleted!
        std::fs::create_dir(state_path(dir.path())).unwrap();
        let recovered = PersistedServiceState {
            revision: 7,
            revision_epoch: 2,
            managed_game_fake_ip_filters: vec![],
            idempotency_entries: vec![],
            ..Default::default()
        };
        std::fs::write(
            journal_path(dir.path()),
            serde_json::to_vec_pretty(&recovered).unwrap(),
        )
        .unwrap();

        let (loaded, _needs_rec) = load_state_with_recovery(dir.path());
        assert_eq!(loaded.revision, 7);
        assert!(
            journal_path(dir.path()).exists(),
            "recovery must retain journal when primary restore fails"
        );

        // P1-02 + P1-R3-02: With primary state blocked by directory, apply_app_rules must fail,
        // NEVER write or clobber app-rules.json, and NEVER create an uncommitted journal!
        std::fs::remove_file(journal_path(dir.path())).unwrap();
        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        let err = svc
            .apply_app_rules(VpnAppRulesPayload::default())
            .await
            .expect_err("commit to blocked primary state must fail");
        assert!(matches!(err, DeviceVpnServiceError::Persistence(_)));
        assert!(
            !super::super::app_rules::app_rules_path(dir.path()).exists(),
            "app-rules.json must not be created when revision commit fails"
        );
        assert!(
            !journal_path(dir.path()).exists(),
            "failed commit must not leave an uncommitted journal behind"
        );
    }

    #[tokio::test]
    async fn single_file_commit_reconciles_stale_standalone_projections_on_startup() {
        use meshharbor_node_core::vpn_policy::VpnAppRule;

        let dir = tempfile::tempdir().unwrap();
        // Seed stale standalone `app-rules.json` + `game-boost.json` (simulating a crash right
        // after atomic `device-vpn-service.json` commit and before projection mirroring).
        super::super::app_rules::save_app_rules_atomic(
            dir.path(),
            &VpnAppRulesPayload { rules: vec![] },
        )
        .unwrap();
        super::super::game_boost::save_game_boost_atomic(dir.path(), &GameBoostConfig::default())
            .unwrap();

        let committed_rules = VpnAppRulesPayload {
            rules: vec![VpnAppRule {
                id: "r-crash-1".into(),
                process_name: "steam.exe".into(),
                display_name: "Steam".into(),
                action: "DIRECT".into(),
                enabled: true,
            }],
        };
        let committed_gb = GameBoostConfig {
            enabled: false,
            active_preset_id: "cs2".into(),
            region: "jp".into(),
            ..Default::default()
        }
        .normalize();

        let authoritative = PersistedServiceState {
            revision: 4,
            revision_epoch: 9,
            app_rules: Some(committed_rules.clone()),
            game_boost: Some(committed_gb.clone()),
            ..Default::default()
        };
        commit_state_durable(dir.path(), &authoritative).unwrap();

        // Startup MUST reconcile both standalone projection files from `device-vpn-service.json`.
        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert_eq!(svc.current_revision().await, (4, 9));
        let disk_rules = super::super::app_rules::load_app_rules(dir.path());
        assert_eq!(disk_rules.rules.len(), 1);
        assert_eq!(disk_rules.rules[0].process_name, "steam.exe");
        let disk_gb = super::super::game_boost::load_game_boost(dir.path());
        assert_eq!(disk_gb.active_preset_id, "cs2");
        assert_eq!(disk_gb.region, "jp");
        let snap = svc.snapshot_json().await;
        assert_eq!(snap["revision"], serde_json::json!(4));
        assert_eq!(snap["app_rules"][0]["process_name"], serde_json::json!("steam.exe"));
    }

    #[tokio::test]
    async fn corrupt_primary_state_quarantines_and_bumps_monotonic_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let corrupt_payload = b"{not-valid-json";
        std::fs::write(state_path(dir.path()), corrupt_payload).unwrap();

        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        let (rev, epoch) = svc.current_revision().await;
        assert_eq!(rev, 0);
        assert!(
            epoch >= 2,
            "corrupt primary state must advance revision_epoch >= 2, got {epoch}"
        );

        // Quarantined `.corrupt.<ts>` file preserves the original corrupt bytes.
        let quarantined: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("device-vpn-service.json.corrupt.")
            })
            .collect();
        assert_eq!(quarantined.len(), 1, "corrupt state file must be quarantined");
        assert_eq!(std::fs::read(quarantined[0].path()).unwrap(), corrupt_payload);

        // Stale client holding `(expected_revision=0, revision_epoch=1)` MUST receive CAS conflict.
        let stale = DeviceVpnCommandEnvelope {
            command_id: "cmd-stale-epoch".into(),
            device_id: "507f1f77bcf86cd799439011".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetAppRules,
            expected_revision: 0,
            revision_epoch: 1,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::json!({ "rules": [] }),
        };
        let resp = svc.execute(stale).await;
        assert!(!resp.ok);
        assert!(resp.conflict);
        assert_eq!(resp.revision_epoch, epoch);

        // Immediate restart before any mutation MUST preserve the bumped epoch (never reset to 1).
        drop(svc);
        let svc2 = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert_eq!(svc2.current_revision().await, (0, epoch));
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn rollback_checks_override_and_route_mode_results_and_reverts_runtime_on_commit_failure() {
        // P1-R3-03: restore_global_override MUST reject `ok: false`.
        let err = check_override_restore_result(
            tunnel_core::localapi::LocalVpnProfileDocSaveResult {
                ok: false,
                error: Some("mihomo validation rejected override".into()),
                ..Default::default()
            },
        )
        .expect_err("ok: false override restore must return Err");
        assert!(err.to_string().contains("mihomo validation rejected override"));

        // P1-R3-05: local_set_mode `ok: false` MUST fail instead of committing `ok: true`.
        let mode_err = check_route_mode_result(tunnel_core::localapi::LocalVpnModeResult {
            ok: false,
            mode: "global".into(),
            applied: false,
            error: Some("mihomo exited".into()),
        })
        .expect_err("ok: false local_set_mode must return Err");
        assert!(matches!(mode_err, DeviceVpnServiceError::Apply(msg) if msg.contains("mihomo exited")));

        // P1-R3-03: ConfigRollback::rollback MUST surface failure when runtime is unavailable.
        let rb_missing_vpn = ConfigRollback {
            prior_override: Some(Some("prepend-rules:\n  - \"DOMAIN,a.test,DIRECT\"\n".into())),
            prior_filters: None,
            prior_filters_in_memory: None,
            runtime: None,
        };
        assert!(rb_missing_vpn.rollback(None, None).await.is_err());

        // P1-R3-04: Runtime-changing command (`SetRouteMode`) rolls back live `VpnRuntimeManager`
        // when `commit_state_durable` fails!
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::test_fixture();
        let (_tx, rx) = tokio::sync::watch::channel(tunnel_core::localapi::OverlayView::default());
        let config_path = dir.path().join("agent.toml");
        let write_lock: crate::config::WriteLock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let mgr = crate::vpn::VpnRuntimeManager::new(&cfg, rx, Some((config_path, write_lock)));
        assert_eq!(mgr.local_status().await.route_mode, "rule");

        // Block `device-vpn-service.json` with a directory so durable commit fails after runtime mutation.
        let svc_dir = dir.path().join("vpn-svc");
        std::fs::create_dir_all(&svc_dir).unwrap();
        std::fs::create_dir(state_path(&svc_dir)).unwrap();
        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            svc_dir,
            Some(Arc::clone(&mgr)),
        );
        let (cur_rev, cur_epoch) = svc.current_revision().await;
        let cmd = DeviceVpnCommandEnvelope {
            command_id: "cmd-route-mode-rollback".into(),
            device_id: "507f1f77bcf86cd799439011".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetRouteMode,
            expected_revision: cur_rev,
            revision_epoch: cur_epoch,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::json!({ "route_mode": "global" }),
        };
        let resp = svc.execute(cmd).await;
        assert!(!resp.ok, "commit failure must return ok: false");
        assert_eq!(resp.revision, cur_rev);
        assert_eq!(
            mgr.local_status().await.route_mode,
            "rule",
            "failed revision commit must roll back live route_mode to prior value"
        );

        // P1-R3-03: Also verify SelectProxy rollback with unknown prior member returns Err
        // (triggering epoch bump when commit fails).
        let rb_unknown_member = ConfigRollback::runtime_only(RuntimeRollback::SelectProxy {
            group: "Proxy".into(),
            prior_member: None,
        });
        assert!(rb_unknown_member.rollback(Some(&mgr), None).await.is_err());

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn p1_r4_01_fences_mutations_until_bumped_epoch_commits_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        // Seed initial committed state `(rev=1, epoch=1)`.
        commit_state_durable(
            dir.path(),
            &PersistedServiceState {
                revision: 1,
                revision_epoch: 1,
                ..Default::default()
            },
        )
        .unwrap();

        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert!(!svc.needs_epoch_recovery().await);

        // Block `device-vpn-service.json` with a directory so persisting the bumped epoch fails.
        std::fs::remove_file(state_path(dir.path())).unwrap();
        std::fs::create_dir(state_path(dir.path())).unwrap();

        let bumped_epoch = {
            let mut g = svc.inner.lock().await;
            let (ep, persisted, marker_persisted) =
                handle_rollback_failure_locked(dir.path(), &mut g);
            assert!(!persisted, "commit over directory must fail");
            assert!(marker_persisted, "durable recovery marker must succeed");
            assert!(g.needs_epoch_recovery);
            ep
        };
        assert!(bumped_epoch >= 2);
        assert!(svc.needs_epoch_recovery().await);
        assert!(
            epoch_recovery_marker_path(dir.path()).exists(),
            "durable epoch recovery marker must be written when primary commit fails"
        );

        // Normal mutations MUST be refused while `needs_epoch_recovery == true` and primary is blocked.
        let blocked_err = svc
            .apply_app_rules(VpnAppRulesPayload::default())
            .await
            .expect_err("mutations must be refused while epoch recovery is pending");
        assert!(
            matches!(blocked_err, DeviceVpnServiceError::Persistence(ref m) if m.contains("epoch recovery pending")),
            "unexpected error: {blocked_err}"
        );

        // Simulate daemon restart while primary state is still blocked -> startup MUST honor the
        // marker and remain fenced with monotonic epoch >= bumped_epoch (never reverting to epoch 1)!
        let svc_restarted_blocked = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert!(svc_restarted_blocked.needs_epoch_recovery().await);
        assert!(svc_restarted_blocked.current_revision().await.1 >= bumped_epoch);

        // Unblock `device-vpn-service.json` -> next mutation persists the bumped epoch first,
        // clears `needs_epoch_recovery`, removes the marker, and succeeds!
        std::fs::remove_dir(state_path(dir.path())).unwrap();
        let ok = svc
            .apply_app_rules(VpnAppRulesPayload::default())
            .await
            .expect("mutation should succeed once primary state is writable again");
        assert!(ok.rules.is_empty());
        assert!(!svc.needs_epoch_recovery().await);
        assert!(!epoch_recovery_marker_path(dir.path()).exists());
        assert_eq!(svc.current_revision().await, (2, bumped_epoch));

        // Restart after recovery MUST reject stale CAS tokens with `(rev=1, epoch=1)`.
        let svc_after = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert_eq!(svc_after.current_revision().await, (2, bumped_epoch));
        let stale = DeviceVpnCommandEnvelope {
            command_id: "cmd-stale-post-recovery".into(),
            device_id: "507f1f77bcf86cd799439011".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetAppRules,
            expected_revision: 1,
            revision_epoch: 1,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::json!({ "rules": [] }),
        };
        let resp = svc_after.execute(stale).await;
        assert!(!resp.ok && resp.conflict);
    }

    #[cfg(feature = "vpn-client")]
    #[test]
    fn p1_r4_02_capture_gateway_rollback_uses_configured_mode_not_transient_running() {
        // Enabled TUN gateway transiently stopped during core restart (`running == false`)
        // MUST capture `enabled = true, gateway_mode = "tun"` — NEVER `enabled = false`!
        let restarting_tun = tunnel_core::localapi::LocalVpnStatus {
            running: false,
            gateway_mode: "tun".into(),
            system_proxy_enabled: false,
            ..Default::default()
        };
        match capture_gateway_rollback(&restarting_tun) {
            RuntimeRollback::ApplyGateway {
                enabled,
                gateway_mode,
                restore_system_proxy,
            } => {
                assert!(enabled, "enabled gateway undergoing restart must not roll back to enabled=false");
                assert_eq!(gateway_mode, "tun");
                assert_eq!(restore_system_proxy, None);
            }
            other => panic!("unexpected rollback variant: {other:?}"),
        }

        // Explicitly disabled gateway (`gateway_mode == "off"`) captures `enabled = false`.
        let disabled = tunnel_core::localapi::LocalVpnStatus {
            running: false,
            gateway_mode: "off".into(),
            system_proxy_enabled: false,
            ..Default::default()
        };
        match capture_gateway_rollback(&disabled) {
            RuntimeRollback::ApplyGateway {
                enabled,
                gateway_mode,
                restore_system_proxy,
            } => {
                assert!(!enabled);
                assert_eq!(gateway_mode, "off");
                assert_eq!(restore_system_proxy, None);
            }
            other => panic!("unexpected rollback variant: {other:?}"),
        }

        // Live running proxy gateway preserves configured mode and system_proxy_enabled.
        let live_proxy = tunnel_core::localapi::LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            system_proxy_enabled: true,
            ..Default::default()
        };
        match capture_gateway_rollback(&live_proxy) {
            RuntimeRollback::ApplyGateway {
                enabled,
                gateway_mode,
                restore_system_proxy,
            } => {
                assert!(enabled);
                assert_eq!(gateway_mode, "proxy");
                assert_eq!(restore_system_proxy, Some(true));
            }
            other => panic!("unexpected rollback variant: {other:?}"),
        }
    }

    #[test]
    fn p1_r4_03_failed_corrupt_replacement_retains_corrupt_file_and_never_reverts_to_epoch_1() {
        let dir = tempfile::tempdir().unwrap();
        let corrupt_payload = b"{corrupt-state-must-survive-failed-commit";
        std::fs::write(state_path(dir.path()), corrupt_payload).unwrap();

        // Simulate failed durable replacement write on startup recovery.
        let (st1, needs_rec1) = load_state_with_recovery_using(dir.path(), |_dir, _state| {
            anyhow::bail!("simulated disk full during replacement commit")
        });
        assert_eq!(st1.revision, 0);
        assert!(st1.revision_epoch >= 2);
        assert!(needs_rec1, "failed replacement commit must fence mutations");
        assert_eq!(
            std::fs::read(state_path(dir.path())).unwrap(),
            corrupt_payload,
            "corrupt primary state file must NEVER be deleted/renamed away before commit_state_durable succeeds"
        );

        // Remove the epoch recovery marker to prove the retained corrupt file ALONE prevents
        // reverting to `(rev=0, epoch=1)` on the subsequent restart!
        let _ = clear_epoch_recovery_marker(dir.path());
        let (st2, needs_rec2) = load_state_with_recovery_using(dir.path(), |_dir, _state| {
            anyhow::bail!("still disk full")
        });
        assert_eq!(st2.revision, 0);
        assert!(
            st2.revision_epoch >= 2,
            "subsequent restart must still observe corrupt file and never revert to (0, 1)"
        );
        assert!(needs_rec2);
        assert_eq!(
            std::fs::read(state_path(dir.path())).unwrap(),
            corrupt_payload
        );

        // Once disk becomes writable, real recovery atomically replaces the corrupt file!
        let (st3, needs_rec3) = load_state_with_recovery(dir.path());
        assert_eq!(st3.revision, 0);
        assert!(st3.revision_epoch >= 2);
        assert!(!needs_rec3);
        let parsed: PersistedServiceState =
            serde_json::from_slice(&std::fs::read(state_path(dir.path())).unwrap()).unwrap();
        assert_eq!(parsed.revision_epoch, st3.revision_epoch);
    }

    /// P1-R5-01: Marker read I/O errors (anything other than `NotFound`) MUST fail closed into
    /// `needs_epoch_recovery = true`, backup fence must activate when primary marker path is
    /// obstructed, and failed marker writes must stay strictly fenced and retry on every recovery.
    #[tokio::test]
    async fn p1_r5_01_marker_read_io_error_fails_closed_and_backup_fence_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        // Seed valid primary state `(rev=3, epoch=5)`.
        commit_state_durable(
            dir.path(),
            &PersistedServiceState {
                revision: 3,
                revision_epoch: 5,
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Obstruct primary marker path with a directory -> read returns `IsADirectory` (non-NotFound)!
        std::fs::create_dir(epoch_recovery_marker_path(dir.path())).unwrap();
        assert!(matches!(
            read_epoch_recovery_marker(dir.path()),
            EpochMarkerRead::ReadError { .. }
        ));

        // Startup MUST treat marker read I/O error as fail-closed `needs_epoch_recovery = true`
        // (NEVER as marker absence!) AND write the durable backup fence!
        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert!(
            svc.needs_epoch_recovery().await,
            "marker read I/O error must fail closed into needs_epoch_recovery=true"
        );
        assert!(
            svc.current_revision().await.1 > 5,
            "marker read I/O error must advance revision_epoch monotonically"
        );
        assert!(
            epoch_recovery_backup_marker_path(dir.path()).exists(),
            "obstructed primary marker must fall back to durable backup fence"
        );

        // Mutations remain strictly fenced while primary marker obstacle prevents clearing fence.
        let blocked = svc.apply_app_rules(VpnAppRulesPayload::default()).await;
        assert!(matches!(blocked, Err(DeviceVpnServiceError::Persistence(_))));
        assert!(svc.needs_epoch_recovery().await);

        // 2. Also obstruct BOTH primary and backup marker paths -> `handle_rollback_failure_locked`
        //    reports `marker_persisted=false`, keeps service fenced, and retries durability on every
        //    recovery attempt!
        let _ = std::fs::remove_file(epoch_recovery_backup_marker_path(dir.path()));
        std::fs::create_dir(epoch_recovery_backup_marker_path(dir.path())).unwrap();
        std::fs::remove_file(state_path(dir.path())).unwrap();
        std::fs::create_dir(state_path(dir.path())).unwrap();
        {
            let mut g = svc.inner.lock().await;
            let (_ep, st_ok, mk_ok) = handle_rollback_failure_locked(dir.path(), &mut g);
            assert!(!st_ok);
            assert!(!mk_ok);
            assert!(g.needs_epoch_recovery);
            assert!(!g.epoch_marker_durable);
        }
        // Unblock ONLY backup fence -> next recovery attempt retries marker durability and persists backup fence!
        std::fs::remove_dir(epoch_recovery_backup_marker_path(dir.path())).unwrap();
        let still_fenced = svc.apply_app_rules(VpnAppRulesPayload::default()).await;
        assert!(matches!(still_fenced, Err(DeviceVpnServiceError::Persistence(_))));
        assert!(
            epoch_recovery_backup_marker_path(dir.path()).exists(),
            "recovery retry must persist backup fence once writable"
        );

        // Unblock primary state and obstructed primary marker -> recovery clears fences and commits!
        std::fs::remove_dir(state_path(dir.path())).unwrap();
        std::fs::remove_dir(epoch_recovery_marker_path(dir.path())).unwrap();
        let ok = svc.apply_app_rules(VpnAppRulesPayload::default()).await.unwrap();
        assert!(ok.rules.is_empty());
        assert!(!svc.needs_epoch_recovery().await);
        assert!(!epoch_recovery_marker_path(dir.path()).exists());
        assert!(!epoch_recovery_backup_marker_path(dir.path()).exists());
    }

    /// P1-R5-02:
    /// (a) Non-NotFound I/O read errors are NEVER classified as JSON corruption or wiped/replaced.
    /// (b) Quarantine copy failure fails closed into `needs_epoch_recovery = true` WITHOUT
    ///     replacing the original corrupt state file.
    /// (c) Valid-journal recovery over a corrupt primary MUST quarantine the corrupt primary to
    ///     `.corrupt.<ts>` BEFORE promoting the journal (and fail closed if quarantine fails).
    #[test]
    fn p1_r5_02_io_errors_vs_corruption_and_mandatory_quarantine_before_replacement() {
        // (a) I/O error (`IsADirectory` on state path) must be classified `IoError`, NOT `Corrupt`,
        //     and must NEVER create a `.corrupt.*` file or overwrite the path!
        let dir_io = tempfile::tempdir().unwrap();
        std::fs::create_dir(state_path(dir_io.path())).unwrap();
        assert!(matches!(
            read_persisted_state_file(&state_path(dir_io.path())),
            StateFileLoad::IoError(_)
        ));
        let (st_io, rec_io) = load_state_with_recovery(dir_io.path());
        assert!(rec_io, "I/O read error must fail closed into needs_epoch_recovery=true");
        assert!(st_io.revision_epoch >= 2);
        assert!(state_path(dir_io.path()).is_dir(), "I/O error path must remain untouched");
        let any_corrupt = std::fs::read_dir(dir_io.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt."));
        assert!(!any_corrupt, "I/O read error must NEVER quarantine/classify as corruption");

        // (b) Corrupt primary with quarantine copy failure MUST fail closed and NEVER overwrite original!
        let dir_qfail = tempfile::tempdir().unwrap();
        let corrupt_bytes = b"{broken-json-must-not-be-wiped";
        std::fs::write(state_path(dir_qfail.path()), corrupt_bytes).unwrap();
        let commit_called = std::sync::atomic::AtomicBool::new(false);
        let (st_qf, rec_qf) = load_state_with_recovery_with_hooks(
            dir_qfail.path(),
            |_d, _s| {
                commit_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            |_p, _ts| anyhow::bail!("simulated ENOSPC during quarantine copy"),
        );
        assert!(rec_qf, "quarantine failure must fail closed into needs_epoch_recovery=true");
        assert!(st_qf.revision_epoch >= 2);
        assert!(
            !commit_called.load(std::sync::atomic::Ordering::SeqCst),
            "must NEVER overwrite corrupt primary when quarantine copy failed"
        );
        assert_eq!(std::fs::read(state_path(dir_qfail.path())).unwrap(), corrupt_bytes);

        // (c) Corrupt primary + valid journal: quarantine failure blocks journal promotion;
        //     quarantine success preserves corrupt primary in `.corrupt.<ts>` BEFORE promoting journal!
        let dir_j = tempfile::tempdir().unwrap();
        let corrupt_primary = b"{corrupt-primary-before-journal-promote";
        let valid_journal = PersistedServiceState {
            revision: 11,
            revision_epoch: 4,
            ..Default::default()
        };
        std::fs::write(state_path(dir_j.path()), corrupt_primary).unwrap();
        std::fs::write(
            journal_path(dir_j.path()),
            serde_json::to_vec_pretty(&valid_journal).unwrap(),
        )
        .unwrap();

        let (st_jqf, rec_jqf) = load_state_with_recovery_with_hooks(
            dir_j.path(),
            commit_state_durable,
            |_p, _ts| anyhow::bail!("simulated quarantine failure before journal promotion"),
        );
        assert!(rec_jqf);
        assert_eq!(st_jqf.revision, 11);
        assert_eq!(
            std::fs::read(state_path(dir_j.path())).unwrap(),
            corrupt_primary,
            "corrupt primary must NOT be overwritten by journal when quarantine fails"
        );
        assert!(journal_path(dir_j.path()).exists());

        // Clear marker from failed attempt and run real recovery -> primary MUST be quarantined first,
        // THEN journal promoted cleanly!
        let _ = clear_epoch_recovery_marker(dir_j.path());
        let (st_jok, rec_jok) = load_state_with_recovery(dir_j.path());
        assert!(!rec_jok);
        assert_eq!(st_jok.revision, 11);
        assert_eq!(st_jok.revision_epoch, 4);
        assert!(!journal_path(dir_j.path()).exists());
        let quarantined: Vec<_> = std::fs::read_dir(dir_j.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("device-vpn-service.json.corrupt.")
            })
            .collect();
        assert_eq!(
            quarantined.len(),
            1,
            "valid-journal recovery MUST quarantine corrupt primary before promoting journal"
        );
        assert_eq!(std::fs::read(quarantined[0].path()).unwrap(), corrupt_primary);
        let promoted: PersistedServiceState =
            serde_json::from_slice(&std::fs::read(state_path(dir_j.path())).unwrap()).unwrap();
        assert_eq!(promoted.revision, 11);
    }

    /// P1-R6-01: Parent-directory durability failure MUST fail closed in `write_marker_durable`
    /// and `write_epoch_recovery_marker` so `epoch_marker_durable` NEVER becomes `true` when
    /// parent-dir sync failed (including Windows `FlushFileBuffers` / `FILE_FLAG_BACKUP_SEMANTICS`).
    #[test]
    fn p1_r6_01_marker_durability_fails_closed_when_parent_dir_fsync_fails() {
        let dir = tempfile::tempdir().unwrap();
        let marker = epoch_recovery_marker_path(dir.path());
        let err = write_marker_durable_with(&marker, b"42", |_p| {
            anyhow::bail!("simulated FlushFileBuffers / parent-dir fsync failure")
        });
        assert!(
            err.is_err(),
            "write_marker_durable must fail closed when parent-dir fsync fails"
        );
        let err_both = write_epoch_recovery_marker_with(dir.path(), 42, |_p| {
            anyhow::bail!("simulated parent-dir fsync unsupported")
        });
        assert!(
            err_both.is_err(),
            "write_epoch_recovery_marker must return Err when parent-dir sync fails on both primary and backup"
        );
        // Real `fsync_parent_dir` succeeds on a valid directory and fails closed on nonexistent dir.
        fsync_parent_dir(&marker).unwrap();
        assert!(fsync_parent_dir(&dir.path().join("missing-subdir/file.fence")).is_err());
    }

    /// P1-R6-02:
    /// (a) Startup `IoError` retains its blocking reason across runtime recovery; mutations while
    ///     the read error persists MUST fail closed WITHOUT committing placeholder state or
    ///     removing the journal; once the I/O blocker clears, runtime recovery re-reads the real
    ///     persisted state (preserving revision & rules) before permitting mutations.
    /// (b) Startup `QuarantinePending` retains its blocking reason across runtime recovery;
    ///     mutations while quarantine fails MUST fail closed WITHOUT overwriting corrupt primary
    ///     or deleting the journal; once quarantine succeeds, `.corrupt.<ts>` is durably preserved
    ///     BEFORE the valid journal is promoted!
    #[tokio::test]
    async fn p1_r6_02_runtime_recovery_retries_blocked_io_read_and_quarantine_before_commit() {
        // (a) Journal IoError (`IsADirectory` on journal path) alongside real primary state (`rev=7`).
        let dir_io = tempfile::tempdir().unwrap();
        let real_primary = PersistedServiceState {
            revision: 7,
            revision_epoch: 3,
            app_rules: Some(VpnAppRulesPayload {
                rules: vec![meshharbor_node_core::vpn_policy::VpnAppRule {
                    id: "keep-me".into(),
                    process_name: "KeepMe.exe".into(),
                    display_name: "KeepMe".into(),
                    action: "DIRECT".into(),
                    enabled: true,
                }],
            }),
            ..Default::default()
        };
        commit_state_durable(dir_io.path(), &real_primary).unwrap();
        // Obstruct journal path with a directory -> `StateFileLoad::IoError`!
        std::fs::create_dir(journal_path(dir_io.path())).unwrap();

        let svc_io = DeviceVpnService::new(
            "507f1f77bcf86cd799439011".into(),
            dir_io.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        assert!(svc_io.needs_epoch_recovery().await);
        {
            let g = svc_io.inner.lock().await;
            assert!(
                matches!(g.startup_block, StartupRecoveryBlock::JournalIoReadError(_)),
                "expected JournalIoReadError startup block, got {:?}",
                g.startup_block
            );
        }

        // Attempt a runtime mutation while journal I/O error persists -> MUST stay blocked and
        // MUST NOT commit replacement state or remove journal!
        let blocked = svc_io.apply_app_rules(VpnAppRulesPayload::default()).await;
        assert!(matches!(blocked, Err(DeviceVpnServiceError::Persistence(_))));
        assert!(journal_path(dir_io.path()).is_dir());
        let on_disk_still: PersistedServiceState =
            serde_json::from_slice(&std::fs::read(state_path(dir_io.path())).unwrap()).unwrap();
        assert_eq!(on_disk_still.revision, 7);
        assert_eq!(on_disk_still.revision_epoch, 3);

        // Clear the journal I/O obstacle -> runtime recovery re-reads primary (`rev=7`), advances
        // epoch monotonically, clears blocker, and lets subsequent mutation proceed cleanly!
        std::fs::remove_dir(journal_path(dir_io.path())).unwrap();
        {
            let mut g = svc_io.inner.lock().await;
            ensure_epoch_recovered_locked(
                dir_io.path(),
                &mut g,
                #[cfg(feature = "vpn-client")]
                None,
            )
            .await
            .unwrap();
            assert_eq!(g.startup_block, StartupRecoveryBlock::None);
            assert!(!g.needs_epoch_recovery);
            assert_eq!(g.revision, 7);
            assert!(g.revision_epoch > 3);
            assert_eq!(
                g.app_rules.as_ref().map(|r| r.rules.len()),
                Some(1),
                "real primary app_rules must be preserved across IoError recovery"
            );
        }

        // (b) Corrupt primary + valid journal (`rev=12`) with quarantine failing at startup AND on
        //     first runtime retry -> MUST NEVER commit replacement or delete journal until
        //     quarantine actually succeeds!
        let dir_q = tempfile::tempdir().unwrap();
        let corrupt_primary = b"{corrupt-primary-p1-r6-02";
        let valid_journal = PersistedServiceState {
            revision: 12,
            revision_epoch: 5,
            ..Default::default()
        };
        std::fs::write(state_path(dir_q.path()), corrupt_primary).unwrap();
        std::fs::write(
            journal_path(dir_q.path()),
            serde_json::to_vec_pretty(&valid_journal).unwrap(),
        )
        .unwrap();

        let startup = load_state_with_recovery_full_with_hooks(
            dir_q.path(),
            None,
            commit_state_durable,
            |_p, _ts| anyhow::bail!("simulated ENOSPC on startup quarantine"),
        );
        assert!(startup.needs_epoch_recovery);
        assert!(matches!(
            startup.startup_block,
            StartupRecoveryBlock::QuarantinePending { .. }
        ));

        let mut inner = ServiceInner {
            revision: startup.state.revision,
            revision_epoch: startup.state.revision_epoch,
            needs_epoch_recovery: startup.needs_epoch_recovery,
            epoch_marker_durable: startup.epoch_marker_durable,
            startup_block: startup.startup_block,
            managed_game_fake_ip_filters: Vec::new(),
            pending_remove_game_fake_ip_filters: Vec::new(),
            game_boost_filter_sync_epoch: 0,
            game_boost_filter_sync_rev: 0,
            app_rules: None,
            game_boost: None,
            #[cfg(feature = "vpn-client")]
            router_lan_policy: None,
            idempotency_order: VecDeque::new(),
            idempotency_cache: HashMap::new(),
        };

        // First runtime recovery retry while quarantine STILL fails -> MUST fail closed and NEVER
        // call commit_fn or delete journal or overwrite corrupt primary!
        let commit_called = std::sync::atomic::AtomicBool::new(false);
        let retry_fail = ensure_epoch_recovered_with_hooks(
            dir_q.path(),
            &mut inner,
            #[cfg(feature = "vpn-client")]
            None,
            |_d, _s| {
                commit_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            |_p, _ts| anyhow::bail!("quarantine still ENOSPC"),
        )
        .await;
        assert!(matches!(retry_fail, Err(DeviceVpnServiceError::Persistence(_))));
        assert!(
            !commit_called.load(std::sync::atomic::Ordering::SeqCst),
            "runtime recovery MUST NOT commit while quarantine still fails"
        );
        assert_eq!(std::fs::read(state_path(dir_q.path())).unwrap(), corrupt_primary);
        assert!(journal_path(dir_q.path()).exists());
        assert!(matches!(
            inner.startup_block,
            StartupRecoveryBlock::QuarantinePending { .. }
        ));

        // Second runtime recovery retry with real quarantine -> quarantines corrupt primary FIRST,
        // THEN promotes valid journal (`rev=12`), removes journal, clears marker & blocker!
        ensure_epoch_recovered_locked(
            dir_q.path(),
            &mut inner,
            #[cfg(feature = "vpn-client")]
            None,
        )
        .await
        .unwrap();
        assert_eq!(inner.startup_block, StartupRecoveryBlock::None);
        assert!(!inner.needs_epoch_recovery);
        assert_eq!(inner.revision, 12);
        assert!(!journal_path(dir_q.path()).exists());
        let quarantined: Vec<_> = std::fs::read_dir(dir_q.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("device-vpn-service.json.corrupt.")
            })
            .collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(std::fs::read(quarantined[0].path()).unwrap(), corrupt_primary);
        let final_disk: PersistedServiceState =
            serde_json::from_slice(&std::fs::read(state_path(dir_q.path())).unwrap()).unwrap();
        assert_eq!(final_disk.revision, 12);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remote_set_game_boost_reconciles_runtime_and_returns_inline_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let svc = DeviceVpnService::new(
            "dev-remote-gb".to_string(),
            dir.path().to_path_buf(),
            #[cfg(feature = "vpn-client")]
            None,
        );
        let (_, init_epoch) = svc.current_revision().await;
        let payload = serde_json::json!({
            "enabled": true,
            "exit_region": "jp",
            "fec_policy": "rs_parity",
            "rs_k": 6,
            "rs_r": 3,
            "active_preset_id": "cs2"
        });
        let resp = svc
            .execute(DeviceVpnCommandEnvelope {
                command_id: "cmd-remote-gb-1".to_string(),
                device_id: "dev-remote-gb".to_string(),
                actor_id: "test-admin".to_string(),
                expected_revision: 0,
                revision_epoch: init_epoch,
                operation: DeviceVpnOperation::SetGameBoost,
                payload,
                expires_at_ms: 0,
            })
            .await;
        assert!(resp.ok, "remote SetGameBoost must succeed: {:?}", resp.error);
        assert_eq!(resp.revision, 1);
        assert_eq!(resp.snapshot["device_vpn_revision"].as_u64(), Some(1));
        assert_eq!(resp.snapshot["game_boost"]["enabled"].as_bool(), Some(true));
        assert_eq!(resp.snapshot["game_boost"]["rs_k"].as_u64(), Some(6));
        assert_eq!(resp.snapshot["game_boost"]["rs_r"].as_u64(), Some(3));
        assert_eq!(
            resp.snapshot["game_boost"]["engine_mode"].as_str(),
            Some("pure_rust_native")
        );

        let rt = super::super::game_udp::GameAccelRuntime::for_data_dir(dir.path());
        assert!(
            rt.adapter_info().await.is_some(),
            "remote SetGameBoost must live-start pure-Rust GameAccelRuntime"
        );

        // (a) Commit failure on remote disable MUST roll back GameAccelRuntime cleanly to enabled!
        let fail_disable = svc
            .execute_with_commit(
                DeviceVpnCommandEnvelope {
                    command_id: "cmd-remote-gb-fail-commit".to_string(),
                    device_id: "dev-remote-gb".to_string(),
                    actor_id: "test-admin".to_string(),
                    expected_revision: 1,
                    revision_epoch: init_epoch,
                    operation: DeviceVpnOperation::SetGameBoost,
                    payload: serde_json::json!({
                        "enabled": false,
                        "exit_region": "auto"
                    }),
                    expires_at_ms: 0,
                },
                |_d, _s| anyhow::bail!("simulated ENOSPC on remote SetGameBoost commit"),
            )
            .await;
        assert!(
            !fail_disable.ok,
            "commit failure must return ok=false, never commit revision"
        );
        assert_eq!(fail_disable.revision, 1);
        assert_eq!(svc.current_revision().await, (1, init_epoch));
        assert!(
            rt.adapter_info().await.is_some(),
            "commit failure must roll back GameAccelRuntime back to enabled"
        );
        assert_eq!(rt.telemetry_snapshot().engine_mode, "pure_rust_native");

        // (b) Concurrent gateway transition (`reconcile_game_accel_from_disk`) triggered RIGHT
        //     between runtime stop and `commit_state_durable` MUST block on `game_boost_op_lock`,
        //     read the committed disabled config from `device-vpn-service.json`, and NEVER
        //     resurrect the enabled runtime (`P1-04`)!
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = std::sync::Mutex::new(Some(entered_tx));
        let gw_completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gw_completed_during_commit =
            Arc::new(std::sync::atomic::AtomicBool::new(false));

        let vpn_dir_gw = dir.path().to_path_buf();
        let gw_completed_bg = Arc::clone(&gw_completed);
        let gw_task = tokio::spawn(async move {
            let _ = entered_rx.await;
            // Exact same sequence as `VpnRuntimeManager::reconcile_game_accel_from_disk`:
            let op_lock = super::super::game_boost::game_boost_op_lock(&vpn_dir_gw);
            let _op_guard = op_lock.lock().await;
            let cfg_gen = super::super::game_boost::current_game_boost_config_gen(&vpn_dir_gw);
            let cfg = super::super::game_boost::load_game_boost(&vpn_dir_gw);
            let gw_rt = super::super::game_udp::GameAccelRuntime::for_data_dir(&vpn_dir_gw);
            let _ = gw_rt
                .reconcile_at_config_gen(
                    Some(cfg_gen),
                    super::super::game_boost::to_runtime_config(&cfg),
                    true,
                    &[],
                    &[],
                )
                .await;
            gw_completed_bg.store(true, std::sync::atomic::Ordering::Release);
            cfg
        });

        let gw_completed_check = Arc::clone(&gw_completed);
        let gw_flag_out = Arc::clone(&gw_completed_during_commit);
        let resp2 = svc
            .execute_with_commit(
                DeviceVpnCommandEnvelope {
                    command_id: "cmd-remote-gb-2".to_string(),
                    device_id: "dev-remote-gb".to_string(),
                    actor_id: "test-admin".to_string(),
                    expected_revision: 1,
                    revision_epoch: init_epoch,
                    operation: DeviceVpnOperation::SetGameBoost,
                    payload: serde_json::json!({
                        "enabled": false,
                        "exit_region": "auto"
                    }),
                    expires_at_ms: 0,
                },
                move |d, s| {
                    if let Some(tx) = entered_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    // Give the concurrent gateway reconcile task time to contend on `game_boost_op_lock`.
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    if gw_completed_check.load(std::sync::atomic::Ordering::Acquire) {
                        gw_flag_out.store(true, std::sync::atomic::Ordering::Release);
                    }
                    commit_state_durable(d, s)
                },
            )
            .await;

        let gw_loaded_cfg = gw_task.await.unwrap();
        assert!(
            !gw_completed_during_commit.load(std::sync::atomic::Ordering::Acquire),
            "gateway transition MUST stay serialized behind op_guard until durable commit finishes"
        );
        assert!(
            !gw_loaded_cfg.enabled,
            "gateway transition MUST read committed disabled state after remote disable"
        );
        assert!(resp2.ok, "remote disable must succeed: {:?}", resp2.error);
        assert_eq!(resp2.revision, 2);
        assert_eq!(resp2.snapshot["game_boost"]["enabled"].as_bool(), Some(false));
        assert_eq!(
            resp2.snapshot["game_boost"]["engine_mode"].as_str(),
            Some("stopped")
        );
        assert!(
            rt.adapter_info().await.is_none(),
            "remote disable must keep GameAccelRuntime stopped even under concurrent gateway transition"
        );
        assert_eq!(rt.telemetry_snapshot().engine_mode, "stopped");
        rt.shutdown().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn game_boost_strips_legacy_override_never_persists_hidden_proxy_creds_and_coexists_with_app_rules() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let vpn_dir = dir.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir).unwrap();

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = String::new();
        cfg.agent_token = String::new();
        cfg.vpn_enabled = false;
        cfg.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) = tokio::sync::watch::channel(tunnel_core::localapi::OverlayView::default());
        let vpn = super::super::VpnRuntimeManager::new(
            &cfg,
            ov_rx,
            Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc = DeviceVpnService::new("dev-gb-clean".into(), vpn_dir.clone(), Some(Arc::clone(&vpn)));

        // Seed legacy `# BEGIN MESHHARBOR GAME BOOST` + user prepend-rule in `__global__` override!
        let legacy_ov = "\
prepend-rules:
  # BEGIN MESHHARBOR GAME BOOST
  - 'PROCESS-NAME,cs2.exe,PROXY'
  # END MESHHARBOR GAME BOOST
  - 'DOMAIN,custom-user.example,DIRECT'
";
        let seed_res = vpn
            .local_profile_doc_save(tunnel_core::localapi::LocalVpnProfileDocSaveReq {
                profile_id: Some(super::super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID.into()),
                name: None,
                raw_yaml: None,
                override_yaml: Some(legacy_ov.into()),
                activate: false,
                validate_only: false,
            })
            .await
            .unwrap();
        assert!(seed_res.ok, "seed global override failed: {:?}", seed_res.error);

        // Apply App Rules, then enable Game Boost -> legacy Game Boost marker MUST be stripped,
        // `__mh_game_accel__` credentials MUST NEVER be persisted in `__global__.override.yaml`,
        // while App Rules & user rules remain intact and GameAccelRuntime runs live!
        let mut app_rules = VpnAppRulesPayload::default();
        app_rules.rules.push(meshharbor_node_core::vpn_policy::VpnAppRule {
            id: "r-app-1".into(),
            process_name: "chrome.exe".into(),
            display_name: "Chrome".into(),
            action: "DIRECT".into(),
            enabled: true,
        });
        svc.apply_app_rules(app_rules).await.unwrap();

        let gb = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            active_preset_id: "cs2".into(),
            exit_region: "jp".into(),
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        };
        let saved = svc.apply_game_boost(gb).await.unwrap();
        assert!(saved.enabled);

        let ov_after = vpn
            .local_global_override_yaml_checked()
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(
            !ov_after.contains("BEGIN MESHHARBOR GAME BOOST"),
            "legacy GAME BOOST marker must be stripped from __global__.override.yaml:\n{ov_after}"
        );
        assert!(
            !ov_after.contains("__mh_game_accel__") && !ov_after.contains("mhg-"),
            "hidden game outbound & ephemeral credentials must NEVER be persisted on disk:\n{ov_after}"
        );
        assert!(ov_after.contains("BEGIN MESHHARBOR APP RULES"));
        assert!(ov_after.contains("PROCESS-NAME,chrome.exe,DIRECT"));
        assert!(ov_after.contains("DOMAIN,custom-user.example,DIRECT"));

        let adapter = vpn
            .game_accel()
            .adapter_info()
            .await
            .expect("apply_game_boost must start live pure-Rust GameAccelRuntime");
        assert!(!ov_after.contains(&adapter.password));

        vpn.shutdown().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn disabling_game_boost_updates_fake_ip_filter_without_premature_gateway_reconcile() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let vpn_dir = dir.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir).unwrap();

        let mut cfg = crate::config::test_fixture();
        cfg.machine_id = "pc-disable-order-01".into();
        cfg.server_url = String::new();
        cfg.agent_token = String::new();
        cfg.vpn_enabled = false;
        cfg.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path, &cfg).unwrap();
        let (_tx, rx) =
            tokio::sync::watch::channel(tunnel_core::localapi::OverlayView::default());
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let vpn = super::super::VpnRuntimeManager::new(&cfg, rx, Some((cfg_path, write_lock)));

        // Seed a user-managed custom fake-ip filter to ensure Game Boost preserves it across enable/disable.
        vpn.set_dns_fake_ip_filter_staged(Some(vec!["+.corp.internal".into()]))
            .await
            .unwrap();

        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir.clone(),
            Some(Arc::clone(&vpn)),
        );

        // 1. Enable Game Boost (Dota 2, bypass_fake_ip=true) while Daily VPN is OFF.
        vpn.test_reset_reconcile_counters();
        let enabled_cfg = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            bypass_fake_ip: true,
            active_preset_id: "dota2".into(),
            ..Default::default()
        };
        let saved = svc.apply_game_boost(enabled_cfg.clone()).await.unwrap();
        assert!(saved.enabled);
        assert_eq!(
            vpn.test_reconcile_gateway_locked_calls(),
            0,
            "apply_game_boost(enable) must stage dns_fake_ip_filter without calling local_apply/reconcile_gateway_locked prematurely"
        );
        assert_eq!(
            vpn.test_game_boost_mihomo_sync_calls(),
            1,
            "apply_game_boost(enable) must reconcile Mihomo once via sync_mihomo_for_game_boost_change() after durable commit"
        );
        let filters_on = vpn.local_status().await.dns_fake_ip_filter.unwrap_or_default();
        assert!(filters_on.contains(&"+.corp.internal".to_string()));
        assert!(filters_on.contains(&"+.dota2.com".to_string()));
        assert!(filters_on.contains(&"+.steampowered.com".to_string()));

        // 2. Disable Game Boost (true -> false) via local apply_game_boost:
        //    MUST stage filter removal WITHOUT premature `reconcile_gateway_locked` (zero spurious
        //    Wintun spawn while `enabled: true` is still on disk!), persist `enabled: false`,
        //    and run `sync_mihomo_for_game_boost_change()` once AFTER `wants_standalone_game_only_mihomo()` is false!
        vpn.test_reset_reconcile_counters();
        let mut disabled_cfg = enabled_cfg.clone();
        disabled_cfg.enabled = false;
        let saved_off = svc.apply_game_boost(disabled_cfg).await.unwrap();
        assert!(!saved_off.enabled);
        assert_eq!(
            vpn.test_reconcile_gateway_locked_calls(),
            0,
            "disabling Game Boost MUST NOT trigger premature local_apply/reconcile_gateway_locked"
        );
        assert_eq!(
            vpn.test_game_boost_mihomo_sync_calls(),
            1,
            "disabling Game Boost must call sync_mihomo_for_game_boost_change() once after commit"
        );
        assert!(
            !vpn.test_wants_standalone_game_only_mihomo().await,
            "wants_standalone_game_only_mihomo() must be false after disable"
        );
        assert!(
            !super::super::game_boost::load_game_boost(&vpn_dir).enabled,
            "persisted GameBoostConfig must be enabled=false"
        );
        let filters_off = vpn.local_status().await.dns_fake_ip_filter.unwrap_or_default();
        assert_eq!(filters_off, vec!["+.corp.internal".to_string()]);

        // 3. Re-enable and disable via remote `SetGameBoost` command to verify identical zero-spawn ordering!
        let _ = svc.apply_game_boost(enabled_cfg.clone()).await.unwrap();
        vpn.test_reset_reconcile_counters();
        let (cur_rev, cur_epoch) = {
            let g = svc.inner.lock().await;
            (g.revision, g.revision_epoch)
        };
        let mut remote_off = enabled_cfg;
        remote_off.enabled = false;
        let cmd = DeviceVpnCommandEnvelope {
            command_id: "cmd-disable-game-boost-clean".into(),
            device_id: "507f1f77bcf86cd799439099".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetGameBoost,
            expected_revision: cur_rev,
            revision_epoch: cur_epoch,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::to_value(&remote_off).unwrap(),
        };
        let resp = svc.execute(cmd).await;
        assert!(resp.ok, "remote SetGameBoost disable failed: {:?}", resp.error);
        assert_eq!(
            vpn.test_reconcile_gateway_locked_calls(),
            0,
            "remote SetGameBoost disable MUST NOT trigger premature local_apply/reconcile_gateway_locked"
        );
        assert_eq!(vpn.test_game_boost_mihomo_sync_calls(), 1);
        assert!(!vpn.test_wants_standalone_game_only_mihomo().await);
        assert!(!super::super::game_boost::load_game_boost(&vpn_dir).enabled);

        // 4. Remote `SetGameBoost` Mihomo activation failure (`P1-09`):
        //    MUST roll back durable state + dns_fake_ip_filter AND MUST NOT cache an `ok: true`
        //    idempotent response! Retrying the exact same `command_id` once activation recovers
        //    MUST succeed cleanly and THEN hit the durable idempotency cache on replay!
        let (rev_before_fail, epoch_before_fail) = svc.current_revision().await;
        vpn.test_set_force_game_boost_sync_error(Some("simulated mihomo activation failure".into()));
        let mut remote_on = remote_off.clone();
        remote_on.enabled = true;
        let fail_cmd = DeviceVpnCommandEnvelope {
            command_id: "cmd-gb-activation-fail-retry".into(),
            device_id: "507f1f77bcf86cd799439099".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetGameBoost,
            expected_revision: rev_before_fail,
            revision_epoch: epoch_before_fail,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::to_value(&remote_on).unwrap(),
        };
        let fail_resp = svc.execute(fail_cmd.clone()).await;
        assert!(!fail_resp.ok, "failed Mihomo activation must return ok=false");
        assert!(
            fail_resp
                .error
                .as_deref()
                .is_some_and(|e| e.contains("simulated mihomo activation failure"))
        );
        assert_eq!(fail_resp.revision, rev_before_fail);
        assert_eq!(svc.current_revision().await.0, rev_before_fail);
        assert!(
            !super::super::game_boost::load_game_boost(&vpn_dir).enabled,
            "failed remote SetGameBoost activation must roll back persisted GameBoostConfig"
        );
        assert_eq!(
            vpn.local_status().await.dns_fake_ip_filter.unwrap_or_default(),
            vec!["+.corp.internal".to_string()],
            "failed remote SetGameBoost activation must roll back dns_fake_ip_filter"
        );

        // Clear fault and resend the EXACT same command_id -> must NOT replay cached failure/success;
        // must execute cleanly and advance revision!
        vpn.test_set_force_game_boost_sync_error(None);
        let retry_resp = svc.execute(fail_cmd.clone()).await;
        assert!(
            retry_resp.ok,
            "retry with same command_id after clearing activation fault must succeed: {:?}",
            retry_resp.error
        );
        assert_eq!(retry_resp.revision, rev_before_fail + 1);
        assert!(super::super::game_boost::load_game_boost(&vpn_dir).enabled);

        // Third replay with same command_id on a RECONSTRUCTED `DeviceVpnService::new` (simulating
        // daemon restart!) hits durable `ok: true` idempotency cache with zero conflict and zero sync (`P1-02`)!
        let svc_restarted = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir.clone(),
            Some(Arc::clone(&vpn)),
        );
        vpn.test_reset_reconcile_counters();
        let replay_resp = svc_restarted.execute(fail_cmd).await;
        assert!(replay_resp.ok);
        assert_eq!(replay_resp.revision, rev_before_fail + 1);
        assert_eq!(
            vpn.test_game_boost_mihomo_sync_calls(),
            0,
            "idempotent replay across restart must not re-run Mihomo sync"
        );

        // 5. Commit-boundary persistence failure AFTER Mihomo activation (`P1-02`):
        //    MUST propagate `ok: false`, roll back Mihomo + filters cleanly, leave revision unchanged,
        //    and a reconstructed `DeviceVpnService::new` replaying the SAME command_id succeeds cleanly!
        let (rev_pre_commit_fail, epoch_pre_commit_fail) = svc_restarted.current_revision().await;
        let mut commit_fail_gb = remote_on.clone();
        commit_fail_gb.enabled = false;
        let commit_fail_cmd = DeviceVpnCommandEnvelope {
            command_id: "cmd-gb-commit-fail-boundary".into(),
            device_id: "507f1f77bcf86cd799439099".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetGameBoost,
            expected_revision: rev_pre_commit_fail,
            revision_epoch: epoch_pre_commit_fail,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::to_value(&commit_fail_gb).unwrap(),
        };
        let commit_fail_resp = svc_restarted
            .execute_with_commit(commit_fail_cmd.clone(), |_dir, _st| {
                anyhow::bail!("simulated disk full at commit boundary")
            })
            .await;
        assert!(!commit_fail_resp.ok, "commit failure must return ok=false");
        assert_eq!(commit_fail_resp.revision, rev_pre_commit_fail);
        assert!(super::super::game_boost::load_game_boost(&vpn_dir).enabled);

        let svc_after_commit_fail = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir.clone(),
            Some(Arc::clone(&vpn)),
        );
        let commit_retry_resp = svc_after_commit_fail.execute(commit_fail_cmd).await;
        assert!(
            commit_retry_resp.ok,
            "reconstructed service replay after commit failure must succeed: {:?}",
            commit_retry_resp.error
        );
        assert!(!super::super::game_boost::load_game_boost(&vpn_dir).enabled);

        // 6. P1-08: Pre-existing user-owned filter overlapping a preset (`+.steamcommunity.com`)
        //    MUST NEVER be deleted when enabling & then disabling CS2!
        vpn.set_dns_fake_ip_filter_staged(Some(vec![
            "+.corp.internal".into(),
            "+.steamcommunity.com".into(),
        ]))
        .await
        .unwrap();
        let cs2_on = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            bypass_fake_ip: true,
            active_preset_id: "cs2".into(),
            ..Default::default()
        };
        svc_after_commit_fail.apply_game_boost(cs2_on.clone()).await.unwrap();
        let filters_during_cs2 = vpn.local_status().await.dns_fake_ip_filter.unwrap_or_default();
        assert!(filters_during_cs2.contains(&"+.steamcommunity.com".to_string()));
        assert!(filters_during_cs2.contains(&"+.steampowered.com".to_string()));
        assert!(filters_during_cs2.contains(&"+.steamserver.net".to_string()));
        let mut cs2_off = cs2_on;
        cs2_off.enabled = false;
        svc_after_commit_fail.apply_game_boost(cs2_off).await.unwrap();
        let filters_after_cs2_off = vpn.local_status().await.dns_fake_ip_filter.unwrap_or_default();
        assert_eq!(
            filters_after_cs2_off,
            vec![
                "+.corp.internal".to_string(),
                "+.steamcommunity.com".to_string(),
            ],
            "disabling CS2 MUST preserve pre-existing user-owned `+.steamcommunity.com` filter (P1-08)"
        );

        // 7. P1-03: Sequential Mihomo activation failure + Mihomo rollback failure MUST surface
        //    the rollback error AND bump `revision_epoch` (for both local and remote paths)!
        let epoch_before_rb_fail = svc_after_commit_fail.current_revision().await.1;
        vpn.test_install_fake_live_mihomo(super::super::MihomoPurpose::GameOnly)
            .await;
        vpn.test_set_force_game_boost_sync_error(None);
        vpn.test_push_force_game_boost_sync_result(Some("activate boom".into()));
        vpn.test_push_force_game_boost_sync_result(Some("rollback boom".into()));
        let rb_err = svc_after_commit_fail
            .apply_game_boost(GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                bypass_fake_ip: true,
                active_preset_id: "dota2".into(),
                ..Default::default()
            })
            .await
            .expect_err("sequential activation + rollback failure must return Err");
        let rb_err_s = rb_err.to_string();
        assert!(
            rb_err_s.contains("activate boom") && rb_err_s.contains("rollback boom"),
            "error must report both activation and Mihomo rollback failures: {rb_err_s}"
        );
        assert!(
            svc_after_commit_fail.current_revision().await.1 > epoch_before_rb_fail,
            "failed Mihomo rollback must bump revision_epoch (P1-03)"
        );
        vpn.test_clear_live_mihomo().await;

        vpn.shutdown().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn legacy_game_boost_migration_does_not_deadlock_when_daily_vpn_is_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let vpn_dir = dir.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir).unwrap();

        let mut cfg = crate::config::test_fixture();
        cfg.machine_id = "pc-legacy-mig-daily-on".into();
        cfg.server_url = String::new();
        cfg.agent_token = String::new();
        cfg.vpn_enabled = true;
        cfg.vpn_gateway_mode = "proxy".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) =
            tokio::sync::watch::channel(tunnel_core::localapi::OverlayView::default());
        let vpn = super::super::VpnRuntimeManager::new(
            &cfg,
            ov_rx,
            Some((cfg_path, Arc::new(tokio::sync::Mutex::new(())))),
        );
        // Seed legacy `# BEGIN MESHHARBOR GAME BOOST` directly in `__global__.override.yaml`.
        let legacy_ov = "\
prepend-rules:
  # BEGIN MESHHARBOR GAME BOOST
  - 'PROCESS-NAME,dota2.exe,PROXY'
  # END MESHHARBOR GAME BOOST
  - 'DOMAIN,keep-me.example,DIRECT'
";
        let rg = vpn.lock_reconcile().await;
        let seed = vpn
            .stage_global_override_yaml_locked(&rg, legacy_ov.into())
            .await
            .unwrap();
        assert!(seed.ok, "seed legacy override failed: {:?}", seed.error);
        drop(rg);

        let svc = DeviceVpnService::new(
            "507f1f77bcf86cd799439088".into(),
            vpn_dir.clone(),
            Some(Arc::clone(&vpn)),
        );

        // Both local `apply_game_boost` AND remote `SetGameBoost` MUST complete promptly under
        // a strict 5s timeout with Daily VPN enabled (`P1-01`: zero `reconcile_lock` deadlock!).
        let gb_local = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: false,
            active_preset_id: "dota2".into(),
            ..Default::default()
        };
        let local_res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            svc.apply_game_boost(gb_local.clone()),
        )
        .await
        .expect("apply_game_boost deadlocked on legacy migration with Daily VPN enabled (P1-01)")
        .expect("apply_game_boost failed");
        assert!(local_res.enabled);
        let ov_after_local = vpn
            .local_global_override_yaml_checked()
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(!ov_after_local.contains("BEGIN MESHHARBOR GAME BOOST"));
        assert!(ov_after_local.contains("DOMAIN,keep-me.example,DIRECT"));

        // Re-seed legacy marker and verify remote `SetGameBoost` ALSO completes without deadlock!
        let rg2 = vpn.lock_reconcile().await;
        vpn.stage_global_override_yaml_locked(&rg2, legacy_ov.into())
            .await
            .unwrap();
        drop(rg2);
        let (rev, epoch) = svc.current_revision().await;
        let remote_cmd = DeviceVpnCommandEnvelope {
            command_id: "cmd-legacy-mig-daily-on".into(),
            device_id: "507f1f77bcf86cd799439088".into(),
            actor_id: "507f1f77bcf86cd799439012".into(),
            operation: DeviceVpnOperation::SetGameBoost,
            expected_revision: rev,
            revision_epoch: epoch,
            expires_at_ms: now_unix_ms() + 60_000,
            payload: serde_json::to_value(&gb_local).unwrap(),
        };
        let remote_res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            svc.execute(remote_cmd),
        )
        .await
        .expect("remote SetGameBoost deadlocked on legacy migration with Daily VPN enabled (P1-01)");
        assert!(remote_res.ok, "remote SetGameBoost failed: {:?}", remote_res.error);
        let ov_after_remote = vpn
            .local_global_override_yaml_checked()
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(!ov_after_remote.contains("BEGIN MESHHARBOR GAME BOOST"));
        assert!(ov_after_remote.contains("DOMAIN,keep-me.example,DIRECT"));

        vpn.shutdown().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3_post_publish_exit_post_rename_sync_crash_filter_ownership_legacy_migration_and_adapter_rollback()
    {
        use super::super::runtime_settings::AdvancedVpnSettings;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let vpn_dir = dir.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir).unwrap();

        // Install valid cached core metadata + stub binary for real `try_reconcile_mihomo_locked`.
        let fake_cores_dir = vpn_dir.join("cores");
        std::fs::create_dir_all(&fake_cores_dir).unwrap();
        let fake_bin_name = if cfg!(windows) {
            "mihomo-itachi-test.exe"
        } else {
            "mihomo-itachi-test"
        };
        let fake_bin = fake_cores_dir.join(fake_bin_name);
        let stub_bytes = b"stub-core-bytes-ds-r3";
        std::fs::write(&fake_bin, stub_bytes).unwrap();
        let stub_sha = {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            h.update(stub_bytes);
            hex::encode(h.finalize())
        };
        let fake_meta = super::super::mihomo_core::InstalledCoreMeta {
            engine: "mihomo-itachi".into(),
            edition: "itachi-tls-fallback".into(),
            version: "v1.19.32-test".into(),
            platform: super::super::mihomo_core::platform_token().unwrap().into(),
            binary_filename: fake_bin_name.into(),
            binary_sha256: stub_sha,
            installed_at_ms: 0,
        };
        std::fs::write(
            super::super::mihomo_core::core_meta_path(&vpn_dir),
            serde_json::to_vec_pretty(&fake_meta).unwrap(),
        )
        .unwrap();

        // ── Part 1 (P1-06): Legacy HEAD upgrade fixture preserves overlapping user filter ──
        let legacy_adv = AdvancedVpnSettings {
            dns_fake_ip_filter: Some(vec![
                "+.steamcommunity.com".into(),
                "+.steampowered.com".into(),
                "+.dota2.com".into(),
                "+.corp.internal".into(),
            ]),
            ..Default::default()
        };
        legacy_adv.save_atomic_0600(&vpn_dir).unwrap();
        let legacy_gb = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            bypass_fake_ip: true,
            active_preset_id: "dota2".into(),
            ..Default::default()
        };
        // Exact HEAD JSON schema (NO `managed_filter_ownership_version` field!).
        let legacy_state_json = serde_json::json!({
            "revision": 4,
            "revision_epoch": 1,
            "managed_game_fake_ip_filters": ["+.steamcommunity.com", "+.steampowered.com", "+.dota2.com"],
            "idempotency_entries": [],
            "game_boost": legacy_gb,
        });
        std::fs::write(
            state_path(&vpn_dir),
            serde_json::to_vec_pretty(&legacy_state_json).unwrap(),
        )
        .unwrap();

        let mut cfg = crate::config::test_fixture();
        cfg.machine_id = "pc-ds-r3-all".into();
        cfg.server_url = String::new();
        cfg.agent_token = String::new();
        cfg.vpn_enabled = false;
        cfg.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) =
            tokio::sync::watch::channel(tunnel_core::localapi::OverlayView::default());
        let vpn = super::super::VpnRuntimeManager::new(
            &cfg,
            ov_rx.clone(),
            Some((cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc_migrated = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir.clone(),
            Some(Arc::clone(&vpn)),
        );
        // First disable after upgrading from HEAD MUST preserve ambiguous legacy entries (`P1-06`)!
        let mut gb_off = legacy_gb.clone();
        gb_off.enabled = false;
        svc_migrated.apply_game_boost(gb_off.clone()).await.unwrap();
        let filters_after_legacy_disable = AdvancedVpnSettings::load_or_default(&vpn_dir)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert!(
            filters_after_legacy_disable
                .iter()
                .any(|f| f.eq_ignore_ascii_case("+.steamcommunity.com"))
                && filters_after_legacy_disable
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case("+.corp.internal")),
            "legacy HEAD upgrade disable must preserve ambiguous user-owned filters (P1-06): {:?}",
            filters_after_legacy_disable
        );
        vpn.shutdown().await;

        // ── Part 2 (P1-04 + P1-05): Crash-consistent filter ownership & post-rename sync ──
        let dir2 = tempfile::tempdir().unwrap();
        let cfg_path2 = dir2.path().join("config.toml");
        let vpn_dir2 = dir2.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir2).unwrap();
        std::fs::create_dir_all(vpn_dir2.join("cores")).unwrap();
        std::fs::write(vpn_dir2.join("cores").join(fake_bin_name), stub_bytes).unwrap();
        std::fs::write(
            super::super::mihomo_core::core_meta_path(&vpn_dir2),
            serde_json::to_vec_pretty(&fake_meta).unwrap(),
        )
        .unwrap();
        crate::config::save(&cfg_path2, &cfg).unwrap();

        let user_adv = AdvancedVpnSettings {
            dns_fake_ip_filter: Some(vec!["+.corp.internal".into()]),
            ..Default::default()
        };
        user_adv.save_atomic_0600(&vpn_dir2).unwrap();

        let vpn2 = super::super::VpnRuntimeManager::new(
            &cfg,
            ov_rx.clone(),
            Some((cfg_path2.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        // Seed topology so `GameAccelRuntime` starts a real loopback adapter!
        let mut topo = super::super::test_sample_topology();
        topo.user_vpn_token = hex::encode([0x5Au8; 32]);
        topo.credential_rev = 3;
        vpn2.handle_topology(topo.clone()).await.unwrap();

        let svc2 = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir2.clone(),
            Some(Arc::clone(&vpn2)),
        );

        // 2a. P1-03 end-to-end: post-publication child exit in shared
        //     `finalize_and_publish_mihomo_activation_locked` MUST prevent `DeviceVpnService`
        //     from committing revision or `ok: true` idempotency!
        vpn2.test_set_mihomo_launch_hook(Some(Arc::new(|_go, _rendered| {
            let h = Arc::new(
                super::super::mihomo_api::MihomoRuntimeHandle::test_live_handle_for_controller(
                    19961,
                ),
            );
            Ok(super::super::TestMihomoLaunchPlan {
                handle: h,
                reused_existing_child: false,
                pre_publish_exit_reason: None,
                post_publish_exit_reason: Some("immediate crash after spawn".into()),
                post_publish_record_crash: None,
            })
        })));
        let gb_dota = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            bypass_fake_ip: true,
            active_preset_id: "dota2".into(),
            ..Default::default()
        }
        .normalize();
        let exit_cmd_resp = svc2
            .execute(DeviceVpnCommandEnvelope {
                command_id: "cmd-r3-post-publish-exit".into(),
                device_id: "507f1f77bcf86cd799439099".into(),
                actor_id: "507f1f77bcf86cd799439012".into(),
                operation: DeviceVpnOperation::SetGameBoost,
                expected_revision: 0,
                revision_epoch: 1,
                expires_at_ms: now_unix_ms() + 60_000,
                payload: serde_json::to_value(&gb_dota).unwrap(),
            })
            .await;
        assert!(
            !exit_cmd_resp.ok,
            "post-publication child exit must reject SetGameBoost (P1-03)"
        );
        assert_eq!(svc2.current_revision().await.0, 0);
        // P1-05 pre-commit invariant: `vpn-runtime-settings.json` was NEVER touched on disk!
        assert_eq!(
            AdvancedVpnSettings::load_or_default(&vpn_dir2).dns_fake_ip_filter,
            Some(vec!["+.corp.internal".into()]),
            "failed pre-commit SetGameBoost must NOT write game filters to vpn-runtime-settings.json (P1-05)"
        );

        // 2a-ii. R4 P1-03: Child dies AFTER `try_reconcile_mihomo_locked()` succeeds
        //        (via `post_reconcile_crash_once`), AND ALSO when child dies after
        //        `sync_mihomo_for_game_boost_change_locked()` right as `snapshot_json_unlocked()`
        //        calls `local_status()` -> NEITHER may commit `ok: true` or increment revision!
        vpn2.test_set_mihomo_launch_hook(Some(Arc::new(|_go, _rendered| {
            let h = Arc::new(
                super::super::mihomo_api::MihomoRuntimeHandle::test_live_handle_for_controller(
                    19962,
                ),
            );
            Ok(super::super::TestMihomoLaunchPlan {
                handle: h,
                reused_existing_child: false,
                pre_publish_exit_reason: None,
                post_publish_exit_reason: None,
                post_publish_record_crash: None,
            })
        })));
        vpn2.test_set_post_reconcile_crash_once(Some(
            "child exited inside outer reconcile before SetGameBoost commit".into(),
        ));
        let post_reconcile_resp = svc2
            .execute(DeviceVpnCommandEnvelope {
                command_id: "cmd-r4-post-reconcile-crash".into(),
                device_id: "507f1f77bcf86cd799439099".into(),
                actor_id: "507f1f77bcf86cd799439012".into(),
                operation: DeviceVpnOperation::SetGameBoost,
                expected_revision: 0,
                revision_epoch: 1,
                expires_at_ms: now_unix_ms() + 60_000,
                payload: serde_json::to_value(&gb_dota).unwrap(),
            })
            .await;
        assert!(
            !post_reconcile_resp.ok && svc2.current_revision().await.0 == 0,
            "post-reconcile crash must NOT commit ok: true or advance revision (R4 P1-03): {:?}",
            post_reconcile_resp
        );

        // Snapshot-time eviction (`local_status()` detects exited child right before commit):
        vpn2.test_set_kill_mihomo_before_status_once(Some(
            "child exited right before local_status snapshot".into(),
        ));
        let snap_evict_resp = svc2
            .execute(DeviceVpnCommandEnvelope {
                command_id: "cmd-r4-snapshot-evict-crash".into(),
                device_id: "507f1f77bcf86cd799439099".into(),
                actor_id: "507f1f77bcf86cd799439012".into(),
                operation: DeviceVpnOperation::SetGameBoost,
                expected_revision: 0,
                revision_epoch: 1,
                expires_at_ms: now_unix_ms() + 60_000,
                payload: serde_json::to_value(&gb_dota).unwrap(),
            })
            .await;
        assert!(
            !snap_evict_resp.ok && svc2.current_revision().await.0 == 0,
            "snapshot-time child eviction must NOT commit ok: true or advance revision (R4 P1-03): {:?}",
            snap_evict_resp
        );

        // 2b. P1-04: Post-rename durability failure (error AFTER atomic rename published
        //     `device-vpn-service.json`) MUST NOT contradict committed disk state!
        let post_rename_resp = svc2
            .execute_with_commit(
                DeviceVpnCommandEnvelope {
                    command_id: "cmd-r3-post-rename-sync-fail".into(),
                    device_id: "507f1f77bcf86cd799439099".into(),
                    actor_id: "507f1f77bcf86cd799439012".into(),
                    operation: DeviceVpnOperation::SetGameBoost,
                    expected_revision: 0,
                    revision_epoch: 1,
                    expires_at_ms: now_unix_ms() + 60_000,
                    payload: serde_json::to_value(&gb_dota).unwrap(),
                },
                |d, s| {
                    // Atomically publish primary file first, then fail post-rename durability!
                    commit_state_durable_with_post_sync(d, s, |_| {
                        anyhow::bail!("simulated post-rename dir fsync EIO")
                    })?;
                    anyhow::bail!("simulated outer post-rename sync error")
                },
            )
            .await;
        assert!(
            post_rename_resp.ok && post_rename_resp.revision == 1,
            "post-rename error after atomic publication must keep committed state consistent (P1-04): {:?}",
            post_rename_resp
        );
        // Reconstructed service agrees 100% with the returned response!
        let svc2_reloaded = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir2.clone(),
            Some(Arc::clone(&vpn2)),
        );
        assert_eq!(svc2_reloaded.current_revision().await.0, 1);
        let replay_post_rename = svc2_reloaded
            .execute(DeviceVpnCommandEnvelope {
                command_id: "cmd-r3-post-rename-sync-fail".into(),
                device_id: "507f1f77bcf86cd799439099".into(),
                actor_id: "507f1f77bcf86cd799439012".into(),
                operation: DeviceVpnOperation::SetGameBoost,
                expected_revision: 0,
                revision_epoch: 1,
                expires_at_ms: now_unix_ms() + 60_000,
                payload: serde_json::to_value(&gb_dota).unwrap(),
            })
            .await;
        assert!(replay_post_rename.ok && replay_post_rename.revision == 1);

        // 2c. P1-05 post-commit / pre-settings-flush crash recovery (BOTH enable and disable!):
        //     Simulate crash after `device-vpn-service.json` committed rev=1 while
        //     `vpn-runtime-settings.json` was still untouched at pre-enable state!
        user_adv.save_atomic_0600(&vpn_dir2).unwrap();
        let vpn2_restart = super::super::VpnRuntimeManager::new(
            &cfg,
            ov_rx.clone(),
            Some((cfg_path2.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc2_restart = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir2.clone(),
            Some(Arc::clone(&vpn2_restart)),
        );
        let recovered_on_filters = AdvancedVpnSettings::load_or_default(&vpn_dir2)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert!(
            recovered_on_filters.iter().any(|f| f == "+.dota2.com")
                && recovered_on_filters.iter().any(|f| f == "+.corp.internal"),
            "startup reconciliation must restore missing managed game filters after post-commit crash (P1-05): {:?}",
            recovered_on_filters
        );
        assert_eq!(
            vpn2_restart.local_status().await.dns_fake_ip_filter,
            Some(recovered_on_filters.clone()),
            "startup reconciliation must sync VpnRuntimeManager in-memory filters too"
        );
        // Now disable cleanly -> game filters removed, user `+.corp.internal` preserved!
        let mut gb_dota_off = gb_dota.clone();
        gb_dota_off.enabled = false;
        svc2_restart.apply_game_boost(gb_dota_off).await.unwrap();
        let after_disable_filters = AdvancedVpnSettings::load_or_default(&vpn_dir2)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert_eq!(
            after_disable_filters,
            vec!["+.corp.internal".to_string()],
            "disable after crash recovery must cleanly remove ONLY managed game filters (P1-05)"
        );
        vpn2.shutdown().await;
        vpn2_restart.shutdown().await;

        // ── Part 3 (P1-07): Rollback restores GameAccel adapter using intended Daily VPN state ──
        let dir3 = tempfile::tempdir().unwrap();
        let cfg_path3 = dir3.path().join("config.toml");
        let vpn_dir3 = dir3.path().join("vpn");
        std::fs::create_dir_all(vpn_dir3.join("cores")).unwrap();
        std::fs::write(vpn_dir3.join("cores").join(fake_bin_name), stub_bytes).unwrap();
        std::fs::write(
            super::super::mihomo_core::core_meta_path(&vpn_dir3),
            serde_json::to_vec_pretty(&fake_meta).unwrap(),
        )
        .unwrap();

        let mut cfg3 = crate::config::test_fixture();
        cfg3.machine_id = "pc-ds-r3-p107".into();
        cfg3.server_url = String::new();
        cfg3.agent_token = String::new();
        cfg3.vpn_enabled = true;
        cfg3.vpn_gateway_mode = "tun".into();
        crate::config::save(&cfg_path3, &cfg3).unwrap();

        let vpn3 = super::super::VpnRuntimeManager::new(
            &cfg3,
            ov_rx.clone(),
            Some((cfg_path3, Arc::new(tokio::sync::Mutex::new(())))),
        );
        // Set up initial working Daily VPN + GameBoost (`standalone_without_vpn = false`) with live adapter!
        let call_n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_n_hook = Arc::clone(&call_n);
        let saw_adapter_on_rollback = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_adapter_hook = Arc::clone(&saw_adapter_on_rollback);
        let vpn3_for_hook = Arc::downgrade(&vpn3);
        vpn3.test_set_mihomo_launch_hook(Some(Arc::new(move |_go, rendered| {
            let n = call_n_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 1 {
                // Attempt 1 (candidate activation): simulate Mihomo dying mid-restart (clearing st.running!)
                // by returning a handle that exits immediately after publish (`st.running` becomes false!).
                let h = Arc::new(
                    super::super::mihomo_api::MihomoRuntimeHandle::test_live_handle_for_controller(
                        19971,
                    ),
                );
                return Ok(super::super::TestMihomoLaunchPlan {
                    handle: h,
                    reused_existing_child: false,
                    pre_publish_exit_reason: None,
                    post_publish_exit_reason: Some("candidate activation crashed".into()),
                    post_publish_record_crash: None,
                });
            }
            if n == 2 {
                // Attempt 2 (rollback recompilation): verify `__mh_game_accel__` AND live adapter
                // were restored BEFORE Mihomo recompiled!
                let live_adapter = vpn3_for_hook
                    .upgrade()
                    .is_some_and(|m| m.test_game_accel_runtime().telemetry_snapshot().engine_mode != "stopped");
                if live_adapter && rendered.hidden_game_accel_emitted {
                    saw_adapter_hook.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let h = Arc::new(
                super::super::mihomo_api::MihomoRuntimeHandle::test_live_handle_for_controller(
                    19970 + n as u16,
                ),
            );
            Ok(super::super::TestMihomoLaunchPlan {
                handle: h,
                reused_existing_child: false,
                pre_publish_exit_reason: None,
                post_publish_exit_reason: None,
                post_publish_record_crash: None,
            })
        })));
        vpn3.handle_topology(topo).await.unwrap();
        // Reset counter after `handle_topology`'s own initial reconcile so `apply_game_boost`
        // below starts cleanly at call 0 (initial activation), 1 (failed switch), 2 (rollback).
        call_n.store(0, std::sync::atomic::Ordering::SeqCst);
        let svc3 = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir3.clone(),
            Some(Arc::clone(&vpn3)),
        );
        // Initial activation (call 0): Daily VPN ON + GameBoost (`standalone_without_vpn = false`).
        let gb_coex_dota = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: false,
            bypass_fake_ip: true,
            active_preset_id: "dota2".into(),
            ..Default::default()
        };
        svc3.apply_game_boost(gb_coex_dota.clone()).await.unwrap();
        assert!(
            vpn3.test_game_accel_runtime()
                .adapter_info()
                .await
                .is_some(),
            "initial Daily+GameBoost activation must have live UDP loopback adapter"
        );
        let epoch_before = svc3.current_revision().await.1;

        // Candidate switch to CS2 fails at call 1 (leaving transient `st.running = false`) ->
        // Rollback (call 2) MUST restore the adapter using `intended_daily_enabled = true`
        // BEFORE Mihomo recompiles `__mh_game_accel__`!
        let gb_coex_cs2 = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: false,
            bypass_fake_ip: true,
            active_preset_id: "cs2".into(),
            ..Default::default()
        };
        let sw_err = svc3
            .apply_game_boost(gb_coex_cs2)
            .await
            .expect_err("candidate activation crash must return Err");
        assert!(
            !sw_err.to_string().contains("rollback also failed"),
            "clean rollback with intended Daily VPN state must NOT fail rollback: {sw_err:#}"
        );
        assert!(
            saw_adapter_on_rollback.load(std::sync::atomic::Ordering::SeqCst),
            "rollback MUST restore GameAccel adapter and emit __mh_game_accel__ BEFORE Mihomo recompiles (P1-07)"
        );
        assert!(
            vpn3.test_game_accel_runtime()
                .adapter_info()
                .await
                .is_some(),
            "GameAccel UDP loopback adapter must remain active after rollback (P1-07)"
        );
        assert_eq!(svc3.current_revision().await.1, epoch_before);

        // Negative P1-07 check: if rollback restores Mihomo child YET loses the previously active
        // GameAccel adapter, `rollback_mihomo_for_game_boost_locked` MUST report rollback failure!
        let mut rb_errs = Vec::new();
        vpn3.test_game_accel_runtime().shutdown().await;
        assert!(
            vpn3.test_game_accel_runtime()
                .adapter_info()
                .await
                .is_none()
        );
        let rg3 = vpn3.lock_reconcile().await;
        rollback_mihomo_for_game_boost_locked(
            &vpn3,
            &rg3,
            super::super::MihomoRuntimeSnapshot {
                active: true,
                intended_daily_enabled: true,
                game_accel_adapter_active: true,
            },
            &mut rb_errs,
        )
        .await;
        drop(rg3);
        assert!(
            rb_errs
                .iter()
                .any(|e| e.contains("lost previously active GameAccel UDP loopback adapter")),
            "rollback_mihomo_for_game_boost_locked must detect lost GameAccel adapter (P1-07): {:?}",
            rb_errs
        );

        vpn3.test_set_mihomo_launch_hook(None);
        vpn3.shutdown().await;

        // ── Part 4 (R4 P1-04): Previously acknowledged DNS removal records MUST be discarded
        //    on restart once `vpn-runtime-settings.json` has caught up, so a later user-added
        //    filter (`+.steamcommunity.com`) is NEVER deleted when enabling another preset and
        //    crashing before settings flush! ──
        let dir4 = tempfile::tempdir().unwrap();
        let cfg_path4 = dir4.path().join("config.toml");
        let vpn_dir4 = dir4.path().to_path_buf();
        let mut cfg4 = crate::config::test_fixture();
        cfg4.machine_id = "pc-ds-r4-p104".into();
        cfg4.server_url = String::new();
        cfg4.agent_token = String::new();
        cfg4.vpn_enabled = false;
        cfg4.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path4, &cfg4).unwrap();
        AdvancedVpnSettings {
            dns_fake_ip_filter: Some(vec!["+.corp.internal".into()]),
            ..Default::default()
        }
        .save_atomic_0600(&vpn_dir4)
        .unwrap();

        let vpn4a = super::super::VpnRuntimeManager::new(
            &cfg4,
            ov_rx.clone(),
            Some((cfg_path4.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc4a = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir4.clone(),
            Some(Arc::clone(&vpn4a)),
        );
        // Step 1: Enable Dota 2, then Disable Dota 2 cleanly (settings flush acknowledges removal).
        svc4a
            .apply_game_boost(GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                bypass_fake_ip: true,
                active_preset_id: "dota2".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        svc4a
            .apply_game_boost(GameBoostConfig {
                enabled: false,
                standalone_without_vpn: true,
                bypass_fake_ip: true,
                active_preset_id: "dota2".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        vpn4a.shutdown().await;
        drop(svc4a);

        // Step 2: Restart daemon (reconstruct both `VpnRuntimeManager` and `DeviceVpnService`).
        let vpn4b = super::super::VpnRuntimeManager::new(
            &cfg4,
            ov_rx.clone(),
            Some((cfg_path4.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc4b = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir4.clone(),
            Some(Arc::clone(&vpn4b)),
        );
        // Step 3: User manually adds `+.steamcommunity.com` to their settings!
        let mut user_edited_adv = AdvancedVpnSettings::load_or_default(&vpn_dir4);
        let mut user_filters = user_edited_adv.dns_fake_ip_filter.unwrap_or_default();
        user_filters.push("+.steamcommunity.com".into());
        user_edited_adv.dns_fake_ip_filter = Some(user_filters.clone());
        user_edited_adv.save_atomic_0600(&vpn_dir4).unwrap();
        vpn4b.sync_dns_fake_ip_filter_from_startup_reconcile(
            user_edited_adv.dns_fake_ip_filter.clone(),
            user_edited_adv.game_boost_filter_sync_epoch,
            user_edited_adv.game_boost_filter_sync_rev,
        );
        let pre_valorant_settings_bytes =
            std::fs::read(vpn_dir4.join("vpn-runtime-settings.json")).unwrap();

        // Step 4: Enable Valorant, then simulate crash AFTER `device-vpn-service.json` commit
        //         but BEFORE `vpn-runtime-settings.json` flush (by restoring pre-flush settings file).
        svc4b
            .apply_game_boost(GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                bypass_fake_ip: true,
                active_preset_id: "valorant".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        std::fs::write(
            vpn_dir4.join("vpn-runtime-settings.json"),
            &pre_valorant_settings_bytes,
        )
        .unwrap();
        vpn4b.shutdown().await;
        drop(svc4b);

        // Step 5: Restart again -> startup reconciliation runs for Valorant commit and MUST
        //         preserve the user's manually added `+.steamcommunity.com` (NEVER deleting it
        //         with the stale Dota 2 removal record, R4 P1-04)!
        let vpn4c = super::super::VpnRuntimeManager::new(
            &cfg4,
            ov_rx,
            Some((cfg_path4, Arc::new(tokio::sync::Mutex::new(())))),
        );
        let _svc4c = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir4.clone(),
            Some(Arc::clone(&vpn4c)),
        );
        let recovered_filters = AdvancedVpnSettings::load_or_default(&vpn_dir4)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert!(
            recovered_filters.iter().any(|f| f == "+.steamcommunity.com"),
            "user's manually added `+.steamcommunity.com` must NOT be deleted by stale acknowledged Dota 2 removal record (R4 P1-04): {:?}",
            recovered_filters
        );
        assert!(
            recovered_filters.iter().any(|f| f == "+.corp.internal"),
            "existing corporate filter must remain intact: {:?}",
            recovered_filters
        );
        assert!(
            recovered_filters.iter().any(|f| f == "+.riotgames.com"),
            "Valorant's newly committed managed filters must be reconciled onto disk: {:?}",
            recovered_filters
        );
        vpn4c.shutdown().await;
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r5_p1_02_p1_08_p1_09_and_p2_02_activation_outcome_delayed_recovery_fallible_settings_and_epoch_tuple()
    {
        use super::super::runtime_settings::AdvancedVpnSettings;
        use tokio::sync::watch;
        use tunnel_core::localapi::OverlayView;

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());

        // ── Part 1 (R5 P1-02): Direct `MihomoActivationOutcome` prevents post-publication
        //    eviction from silently turning into `None` and passing validation! ──
        let dir1 = tempfile::tempdir().unwrap();
        let cfg_path1 = dir1.path().join("config.toml");
        let vpn_dir1 = dir1.path().join("vpn");
        std::fs::create_dir_all(vpn_dir1.join("cores")).unwrap();
        let fake_bin_name = if cfg!(windows) {
            "mihomo-itachi-r6ds.exe"
        } else {
            "mihomo-itachi-r6ds"
        };
        let stub_bytes = b"stub-core-r6-ds";
        std::fs::write(vpn_dir1.join("cores").join(fake_bin_name), stub_bytes).unwrap();
        let stub_sha = {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            h.update(stub_bytes);
            hex::encode(h.finalize())
        };
        let fake_meta = super::super::mihomo_core::InstalledCoreMeta {
            engine: "mihomo-itachi".into(),
            edition: "itachi-tls-fallback".into(),
            version: "v1.19.32-r6".into(),
            platform: super::super::mihomo_core::platform_token().unwrap().into(),
            binary_filename: fake_bin_name.into(),
            binary_sha256: stub_sha,
            installed_at_ms: 0,
        };
        std::fs::write(
            super::super::mihomo_core::core_meta_path(&vpn_dir1),
            serde_json::to_vec_pretty(&fake_meta).unwrap(),
        )
        .unwrap();
        let mut cfg1 = crate::config::test_fixture();
        cfg1.machine_id = "pc-r6-ds-p102".into();
        cfg1.server_url = String::new();
        cfg1.agent_token = String::new();
        cfg1.vpn_enabled = false;
        cfg1.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path1, &cfg1).unwrap();

        let vpn1 = super::super::VpnRuntimeManager::new(
            &cfg1,
            ov_rx.clone(),
            Some((cfg_path1, Arc::new(tokio::sync::Mutex::new(())))),
        );
        let mut topo = super::super::test_sample_topology();
        topo.user_vpn_token = hex::encode([0x5Cu8; 32]);
        topo.credential_rev = 5;
        vpn1.handle_topology(topo).await.unwrap();
        vpn1.test_set_mihomo_launch_hook(Some(Arc::new(|_go, _rendered| {
            Ok(super::super::TestMihomoLaunchPlan {
                handle: Arc::new(
                    super::super::mihomo_api::MihomoRuntimeHandle::test_live_handle_for_controller(
                        19981,
                    ),
                ),
                reused_existing_child: false,
                pre_publish_exit_reason: None,
                post_publish_exit_reason: None,
                post_publish_record_crash: None,
            })
        })));

        let gb_dota = GameBoostConfig {
            enabled: true,
            standalone_without_vpn: true,
            bypass_fake_ip: true,
            active_preset_id: "dota2".into(),
            ..Default::default()
        }
        .normalize();
        super::super::game_boost::reconcile_game_accel_runtime_at_gen_with_vpn_state(
            &vpn_dir1,
            &gb_dota,
            Some(super::super::game_boost::bump_game_boost_config_gen(&vpn_dir1)),
            Some(false),
        )
        .await
        .unwrap();
        let rg1 = vpn1.lock_reconcile().await;
        let _staged1 = vpn1.stage_game_boost_for_reconcile_locked(&rg1, &gb_dota);
        let outcome = vpn1
            .sync_mihomo_for_game_boost_change_locked(&rg1)
            .await
            .expect("GameOnly activation must succeed");
        assert!(
            matches!(outcome, super::super::MihomoActivationOutcome::Active(_)),
            "successful GameOnly publication must return MihomoActivationOutcome::Active directly (R5 P1-02)"
        );
        // Simulate asynchronous eviction right after publication -> even though `st.mihomo`
        // is now `None`, validating `&outcome` MUST fail closed!
        if let super::super::MihomoActivationOutcome::Active(ref id) = outcome {
            id.handle.test_mark_exited("evicted after publication", false);
        }
        let verify_err = vpn1
            .verify_expected_game_boost_mihomo_alive_locked(&rg1, &outcome)
            .await
            .expect_err("evicted Active outcome must fail closed (R5 P1-02)");
        assert!(verify_err.to_string().contains("exited before command commit"));
        // Meanwhile genuinely childless `IntentionallyAbsent` passes validation cleanly.
        vpn1.verify_expected_game_boost_mihomo_alive_locked(
            &rg1,
            &super::super::MihomoActivationOutcome::IntentionallyAbsent,
        )
        .await
        .expect("IntentionallyAbsent must pass validation cleanly");
        drop(_staged1);
        drop(rg1);
        vpn1.test_set_mihomo_launch_hook(None);
        vpn1.shutdown().await;

        // ── Part 2 (R5 P1-08): Delayed startup recovery after blocked startup clears
        //    acknowledged DNS removals so later user-added `+.steamcommunity.com` survives! ──
        let dir2 = tempfile::tempdir().unwrap();
        let cfg_path2 = dir2.path().join("config.toml");
        let vpn_dir2 = dir2.path().to_path_buf();
        let mut cfg2 = crate::config::test_fixture();
        cfg2.machine_id = "pc-r6-ds-p108".into();
        cfg2.server_url = String::new();
        cfg2.agent_token = String::new();
        cfg2.vpn_enabled = false;
        cfg2.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path2, &cfg2).unwrap();
        AdvancedVpnSettings {
            dns_fake_ip_filter: Some(vec!["+.corp.internal".into()]),
            ..Default::default()
        }
        .save_atomic_0600(&vpn_dir2)
        .unwrap();

        let vpn2a = super::super::VpnRuntimeManager::new(
            &cfg2,
            ov_rx.clone(),
            Some((cfg_path2.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc2a = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir2.clone(),
            Some(Arc::clone(&vpn2a)),
        );
        svc2a.apply_game_boost(gb_dota.clone()).await.unwrap();
        let mut gb_dota_off = gb_dota.clone();
        gb_dota_off.enabled = false;
        svc2a.apply_game_boost(gb_dota_off).await.unwrap();
        vpn2a.shutdown().await;
        drop(svc2a);

        // Block startup with a transient journal I/O obstacle (directory at journal path).
        std::fs::create_dir(journal_path(&vpn_dir2)).unwrap();
        let vpn2b = super::super::VpnRuntimeManager::new(
            &cfg2,
            ov_rx.clone(),
            Some((cfg_path2.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc2b = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir2.clone(),
            Some(Arc::clone(&vpn2b)),
        );
        assert!(svc2b.needs_epoch_recovery().await);
        // Remove transient obstacle -> delayed startup recovery via `ensure_epoch_recovered_locked`
        // MUST run DNS reconciliation and clear acknowledged Dota 2 removal records (`R5 P1-08`)!
        std::fs::remove_dir(journal_path(&vpn_dir2)).unwrap();
        {
            let mut g = svc2b.inner.lock().await;
            ensure_epoch_recovered_locked(&vpn_dir2, &mut g, Some(&vpn2b))
                .await
                .unwrap();
            assert!(
                g.pending_remove_game_fake_ip_filters.is_empty(),
                "delayed startup recovery MUST clear acknowledged Dota 2 removals (R5 P1-08): {:?}",
                g.pending_remove_game_fake_ip_filters
            );
        }
        // User manually adds `+.steamcommunity.com`, enables Valorant, and crashes before settings flush!
        let mut adv2 = AdvancedVpnSettings::load_or_default(&vpn_dir2);
        let mut user_f = adv2.dns_fake_ip_filter.unwrap_or_default();
        user_f.push("+.steamcommunity.com".into());
        adv2.dns_fake_ip_filter = Some(user_f);
        adv2.save_atomic_0600(&vpn_dir2).unwrap();
        vpn2b.sync_dns_fake_ip_filter_from_startup_reconcile(
            adv2.dns_fake_ip_filter.clone(),
            adv2.game_boost_filter_sync_epoch,
            adv2.game_boost_filter_sync_rev,
        );
        let pre_val_bytes = std::fs::read(vpn_dir2.join("vpn-runtime-settings.json")).unwrap();
        svc2b
            .apply_game_boost(GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                bypass_fake_ip: true,
                active_preset_id: "valorant".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        std::fs::write(vpn_dir2.join("vpn-runtime-settings.json"), &pre_val_bytes).unwrap();
        vpn2b.shutdown().await;
        drop(svc2b);

        // Restart -> `+.steamcommunity.com` MUST survive!
        let vpn2c = super::super::VpnRuntimeManager::new(
            &cfg2,
            ov_rx.clone(),
            Some((cfg_path2, Arc::new(tokio::sync::Mutex::new(())))),
        );
        let _svc2c = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir2.clone(),
            Some(Arc::clone(&vpn2c)),
        );
        let filters2c = AdvancedVpnSettings::load_or_default(&vpn_dir2)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert!(
            filters2c.iter().any(|f| f == "+.steamcommunity.com"),
            "delayed startup recovery must preserve later user-added `+.steamcommunity.com` (R5 P1-08): {:?}",
            filters2c
        );
        assert!(filters2c.iter().any(|f| f == "+.riotgames.com"));
        vpn2c.shutdown().await;

        // ── Part 3 (R5 P1-09): Unreadable/corrupt `vpn-runtime-settings.json` during startup
        //    DNS repair MUST NOT be overwritten with defaults and MUST preserve pending removals! ──
        let dir3 = tempfile::tempdir().unwrap();
        let vpn_dir3 = dir3.path().to_path_buf();
        let corrupt_settings = b"{ \"system_proxy_guard\": true, \"dns_servers\": [\"10.0.0.53\", TRUNCATED";
        std::fs::write(vpn_dir3.join("vpn-runtime-settings.json"), corrupt_settings).unwrap();
        let state3 = PersistedServiceState {
            revision: 3,
            revision_epoch: 1,
            managed_game_fake_ip_filters: vec!["+.riotgames.com".into()],
            managed_filter_ownership_version: 1,
            pending_remove_game_fake_ip_filters: vec!["+.dota2.com".into()],
            game_boost_filter_sync_epoch: 1,
            game_boost_filter_sync_rev: 3,
            ..Default::default()
        };
        commit_state_durable(&vpn_dir3, &state3).unwrap();
        let svc3 = DeviceVpnService::new("507f1f77bcf86cd799439099".into(), vpn_dir3.clone(), None);
        assert_eq!(
            std::fs::read(vpn_dir3.join("vpn-runtime-settings.json")).unwrap(),
            corrupt_settings,
            "corrupt/unreadable vpn-runtime-settings.json MUST NOT be overwritten with defaults (R5 P1-09)"
        );
        assert_eq!(
            svc3.inner.lock().await.pending_remove_game_fake_ip_filters,
            vec!["+.dota2.com".to_string()],
            "pending removals MUST remain intact when settings repair cannot load existing file (R5 P1-09)"
        );

        // Absent `vpn-runtime-settings.json` still reconciles cleanly:
        let dir3_abs = tempfile::tempdir().unwrap();
        commit_state_durable(dir3_abs.path(), &state3).unwrap();
        let svc3_abs = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            dir3_abs.path().to_path_buf(),
            None,
        );
        let abs_adv = AdvancedVpnSettings::load_or_default(dir3_abs.path());
        assert_eq!(
            abs_adv.dns_fake_ip_filter.unwrap_or_default(),
            vec!["+.riotgames.com".to_string()]
        );
        assert_eq!(abs_adv.game_boost_filter_sync_epoch, Some(1));
        assert_eq!(abs_adv.game_boost_filter_sync_rev, Some(3));
        assert!(svc3_abs.inner.lock().await.pending_remove_game_fake_ip_filters.is_empty());

        // ── Part 4 (R5 P2-02): Corruption recovery epoch bump resetting revision (`rev=5@ep1` ->
        //    `rev=1@ep2`) MUST STILL reconcile stale `(epoch=1, rev=5)` settings file! ──
        let dir4 = tempfile::tempdir().unwrap();
        let vpn_dir4 = dir4.path().to_path_buf();
        AdvancedVpnSettings {
            dns_fake_ip_filter: Some(vec!["+.corp.internal".into(), "+.dota2.com".into()]),
            game_boost_filter_sync_epoch: Some(1),
            game_boost_filter_sync_rev: Some(5),
            ..Default::default()
        }
        .save_atomic_0600(&vpn_dir4)
        .unwrap();
        let post_corrupt_state = PersistedServiceState {
            revision: 1,
            revision_epoch: 1_700_000_000_000,
            managed_game_fake_ip_filters: vec!["+.riotgames.com".into()],
            managed_filter_ownership_version: 1,
            pending_remove_game_fake_ip_filters: vec!["+.dota2.com".into()],
            game_boost_filter_sync_epoch: 1_700_000_000_000,
            game_boost_filter_sync_rev: 1,
            ..Default::default()
        };
        commit_state_durable(&vpn_dir4, &post_corrupt_state).unwrap();
        let svc4 = DeviceVpnService::new("507f1f77bcf86cd799439099".into(), vpn_dir4.clone(), None);
        let reconciled_adv4 = AdvancedVpnSettings::load_or_default(&vpn_dir4);
        assert_eq!(
            reconciled_adv4.game_boost_filter_sync_epoch,
            Some(1_700_000_000_000),
            "startup DNS reconcile must advance to newer epoch even when revision reset lower (R5 P2-02)"
        );
        assert_eq!(reconciled_adv4.game_boost_filter_sync_rev, Some(1));
        assert_eq!(
            reconciled_adv4.dns_fake_ip_filter.unwrap_or_default(),
            vec!["+.corp.internal".to_string(), "+.riotgames.com".to_string()],
            "epoch-aware startup DNS reconcile must remove pending old filters and add new epoch filters (R5 P2-02)"
        );
        assert!(svc4.inner.lock().await.pending_remove_game_fake_ip_filters.is_empty());

        // ── Part 5 (R6 P1-07 + R6 P1-08 + R6 P1-09 with REAL `VpnRuntimeManager`): ──
        // 5a (R6 P1-07 end-to-end through `DeviceVpnService` + real `VpnRuntimeManager`):
        //    Startup sees corrupt `vpn-runtime-settings.json`, then file recovers with custom
        //    DNS servers + `system_proxy_guard: true` + `+.corp.internal`. Subsequent
        //    `apply_game_boost` MUST preserve all unrelated user settings!
        let dir5 = tempfile::tempdir().unwrap();
        let cfg_path5 = dir5.path().join("config.toml");
        let vpn_dir5 = dir5.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir5).unwrap();
        let mut cfg5 = crate::config::test_fixture();
        cfg5.machine_id = "pc-r7-ds-p107-p109".into();
        cfg5.server_url = String::new();
        cfg5.agent_token = String::new();
        cfg5.vpn_enabled = false;
        cfg5.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path5, &cfg5).unwrap();
        std::fs::write(
            vpn_dir5.join("vpn-runtime-settings.json"),
            b"{ \"system_proxy_guard\": true, CORRUPT",
        )
        .unwrap();
        let vpn5 = super::super::VpnRuntimeManager::new(
            &cfg5,
            ov_rx.clone(),
            Some((cfg_path5.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc5 = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir5.clone(),
            Some(Arc::clone(&vpn5)),
        );
        // R7 P1-07: While `vpn-runtime-settings.json` is STILL corrupt/unreadable during staging,
        // `apply_game_boost` MUST refuse staging instead of computing ownership against defaults!
        assert!(
            svc5.apply_game_boost(gb_dota.clone()).await.is_err(),
            "staging dns_fake_ip_filter MUST fail closed while vpn-runtime-settings.json remains unresolved (R7 P1-07)"
        );
        assert_eq!(
            svc5.current_revision().await.0,
            0,
            "refused staging must not commit device-vpn-service.json"
        );
        // Also verify recovery specifically between staging and persistence cannot happen because
        // staging itself rejects while unresolved; once the file becomes readable BEFORE staging,
        // `apply_game_boost` loads real settings and preserves `+.corp.internal`!
        AdvancedVpnSettings {
            system_proxy_guard: true,
            system_proxy_guard_interval_secs: 45,
            tun_mtu: 1420,
            dns_nameservers: Some(vec!["https://9.9.9.9/dns-query".into()]),
            dns_fake_ip_filter: Some(vec!["+.corp.internal".into()]),
            ..Default::default()
        }
        .save_atomic_0600(&vpn_dir5)
        .unwrap();
        svc5.apply_game_boost(gb_dota.clone()).await.unwrap();
        let dota_enable_rev = svc5.current_revision().await.0;
        let adv5_after = AdvancedVpnSettings::load_or_default(&vpn_dir5);
        assert!(
            adv5_after.system_proxy_guard && adv5_after.tun_mtu == 1420,
            "real VpnRuntimeManager + DeviceVpnService Game Boost apply must NOT clobber user settings after startup read error (R6 P1-07): {:?}",
            adv5_after
        );
        assert_eq!(
            adv5_after.dns_nameservers,
            Some(vec!["https://9.9.9.9/dns-query".into()])
        );
        assert!(
            adv5_after
                .dns_fake_ip_filter
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|f| f == "+.corp.internal")
        );

        // 5b (R7 P1-08 — GENUINE failed settings projection followed by REAL `local_apply`!):
        //    1. Dota filters are synchronized at `dota_enable_rev`.
        //    2. Disable Dota commits `disable_rev` to `device-vpn-service.json`, while
        //       `persist_dns_fake_ip_filter_with_sync_rev_locked` genuinely FAILS -> disk
        //       `vpn-runtime-settings.json` STILL retains `dota_enable_rev`!
        //    3. User re-adds `+.steamcommunity.com` via REAL `vpn5.local_apply(...)`!
        //    4. `local_apply` resolves the outstanding `disable_rev` projection BEFORE applying
        //       the user's edit, advancing the durable sync stamp to `disable_rev`!
        //    5. Restarting OR enabling Valorant + genuine projection failure + restarting MUST
        //       preserve `+.steamcommunity.com`!
        {
            let mut gb_off = gb_dota.clone();
            gb_off.enabled = false;
            vpn5.test_set_fail_next_game_boost_filter_persist_once(true);
            svc5.apply_game_boost(gb_off).await.unwrap();
            let disable_rev = svc5.current_revision().await.0;
            assert!(disable_rev > dota_enable_rev);
            let disk_after_failed_proj = AdvancedVpnSettings::load_or_default(&vpn_dir5);
            assert_eq!(
                disk_after_failed_proj.game_boost_filter_sync_rev,
                Some(dota_enable_rev),
                "genuine failed projection must leave disk sync_rev at dota_enable_rev (R7 P1-08)"
            );
            // User now re-adds `+.steamcommunity.com` via REAL LocalAPI `vpn5.local_apply`!
            vpn5.local_apply(super::super::LocalVpnApplyReq {
                dns_fake_ip_filter: Some(vec![
                    "+.corp.internal".into(),
                    "+.steamcommunity.com".into(),
                ]),
                ..Default::default()
            })
            .await
            .unwrap();
            let disk_after_local_apply = AdvancedVpnSettings::load_or_default(&vpn_dir5);
            assert_eq!(
                disk_after_local_apply.game_boost_filter_sync_rev,
                Some(disable_rev),
                "real local_apply must resolve outstanding projection and preserve disable_rev stamp on disk (R7 P1-08)"
            );
            assert!(
                disk_after_local_apply
                    .dns_fake_ip_filter
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|f| f == "+.steamcommunity.com")
            );
            // Now enable Valorant with ANOTHER genuine failed settings projection ->
            // `prune_acknowledged_pending_removals` sees disk `sync_rev == disable_rev` and
            // MUST NOT carry Dota's old removal of `+.steamcommunity.com` into Valorant's rev!
            vpn5.test_set_fail_next_game_boost_filter_persist_once(true);
            svc5.apply_game_boost(GameBoostConfig {
                enabled: true,
                standalone_without_vpn: true,
                bypass_fake_ip: true,
                active_preset_id: "valorant".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        vpn5.shutdown().await;
        drop(svc5);

        let vpn5_restart = super::super::VpnRuntimeManager::new(
            &cfg5,
            ov_rx.clone(),
            Some((cfg_path5.clone(), Arc::new(tokio::sync::Mutex::new(())))),
        );
        let _svc5_restart = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir5.clone(),
            Some(Arc::clone(&vpn5_restart)),
        );
        let filters5_restart = AdvancedVpnSettings::load_or_default(&vpn_dir5)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert!(
            filters5_restart.iter().any(|f| f == "+.steamcommunity.com"),
            "R7 P1-08: real failed projection + real local_apply + Valorant failed projection + restart MUST preserve user-readded `+.steamcommunity.com`: {:?}",
            filters5_restart
        );
        assert!(filters5_restart.iter().any(|f| f == "+.corp.internal"));
        assert!(filters5_restart.iter().any(|f| f == "+.riotgames.com"));
        vpn5_restart.shutdown().await;

        // 5d (R7 P1-09): Startup recovery merging 1 pending managed filter into 128 valid user
        //    filters (129 > MAX_CUSTOM_FAKE_IP_FILTERS) MUST fail strict validation, preserve
        //    ALL 128 valid user filters untouched on disk, and NOT advance sync_rev!
        let dir7 = tempfile::tempdir().unwrap();
        let vpn_dir7 = dir7.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir7).unwrap();
        let user_128: Vec<String> = (0..128)
            .map(|i| format!("+.user-zone-{i}.internal"))
            .collect();
        AdvancedVpnSettings {
            dns_fake_ip_filter: Some(user_128.clone()),
            game_boost_filter_sync_epoch: Some(1),
            game_boost_filter_sync_rev: Some(1),
            ..Default::default()
        }
        .save_atomic_0600(&vpn_dir7)
        .unwrap();
        let overflow_state = PersistedServiceState {
            revision: 2,
            revision_epoch: 1,
            managed_game_fake_ip_filters: vec!["+.dota2.com".into()],
            managed_filter_ownership_version: 1,
            pending_remove_game_fake_ip_filters: vec!["+.old-managed.example".into()],
            game_boost_filter_sync_epoch: 1,
            game_boost_filter_sync_rev: 2,
            ..Default::default()
        };
        commit_state_durable(&vpn_dir7, &overflow_state).unwrap();
        let svc7 = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir7.clone(),
            None,
        );
        let after7 = AdvancedVpnSettings::load_or_default(&vpn_dir7);
        assert_eq!(
            after7.dns_fake_ip_filter.as_deref(),
            Some(user_128.as_slice()),
            "R7 P1-09: 128+1 startup recovery merge MUST NOT silently erase all 128 valid user filters"
        );
        assert_eq!(
            after7.game_boost_filter_sync_rev,
            Some(1),
            "R7 P1-09: failed strict validation MUST NOT advance sync_rev"
        );
        assert_eq!(
            svc7.inner.lock().await.pending_remove_game_fake_ip_filters,
            vec!["+.old-managed.example".to_string()],
            "R7 P1-09: failed startup recovery MUST keep pending recovery intact"
        );

        // 5c (R6 P1-08): Delayed startup DNS repair MUST wait on `reconcile_lock` while a
        //    concurrent LocalAPI settings mutation is in flight, so the user's new filter is
        //    NEVER overwritten by stale disk data!
        let dir6 = tempfile::tempdir().unwrap();
        let cfg_path6 = dir6.path().join("config.toml");
        let vpn_dir6 = dir6.path().join("vpn");
        std::fs::create_dir_all(&vpn_dir6).unwrap();
        let mut cfg6 = crate::config::test_fixture();
        cfg6.machine_id = "pc-r7-ds-p108".into();
        cfg6.server_url = String::new();
        cfg6.agent_token = String::new();
        cfg6.vpn_enabled = false;
        cfg6.vpn_gateway_mode = "off".into();
        crate::config::save(&cfg_path6, &cfg6).unwrap();
        AdvancedVpnSettings {
            dns_fake_ip_filter: Some(vec!["+.corp.internal".into()]),
            game_boost_filter_sync_epoch: Some(1),
            game_boost_filter_sync_rev: Some(1),
            ..Default::default()
        }
        .save_atomic_0600(&vpn_dir6)
        .unwrap();
        let pending_state6 = PersistedServiceState {
            revision: 2,
            revision_epoch: 1,
            managed_game_fake_ip_filters: vec!["+.riotgames.com".into()],
            managed_filter_ownership_version: 1,
            pending_remove_game_fake_ip_filters: Vec::new(),
            game_boost_filter_sync_epoch: 1,
            game_boost_filter_sync_rev: 2,
            ..Default::default()
        };
        commit_state_durable(&vpn_dir6, &pending_state6).unwrap();
        std::fs::create_dir(journal_path(&vpn_dir6)).unwrap();

        let vpn6 = super::super::VpnRuntimeManager::new(
            &cfg6,
            ov_rx,
            Some((cfg_path6, Arc::new(tokio::sync::Mutex::new(())))),
        );
        let svc6 = DeviceVpnService::new(
            "507f1f77bcf86cd799439099".into(),
            vpn_dir6.clone(),
            Some(Arc::clone(&vpn6)),
        );
        assert!(svc6.needs_epoch_recovery().await);
        std::fs::remove_dir(journal_path(&vpn_dir6)).unwrap();

        // Hold `reconcile_lock` (simulating an in-flight LocalAPI settings edit that stages and
        // persists `+.user-live-edit.internal` BEFORE releasing `reconcile_lock`) while spawning
        // delayed startup recovery concurrently!
        let inflight_rg = vpn6.lock_reconcile().await;
        let svc6_rec = Arc::clone(&svc6);
        let rec_task = tokio::spawn(async move {
            let mut g = svc6_rec.inner.lock().await;
            ensure_epoch_recovered_locked(&svc6_rec.vpn_data_dir, &mut g, svc6_rec.vpn.as_ref())
                .await
                .unwrap();
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        // Delayed recovery MUST be serialized behind `inflight_rg` (not yet finished)!
        assert!(
            !rec_task.is_finished(),
            "delayed startup DNS repair must serialize on reconcile_lock (R6 P1-08)"
        );
        // In-flight LocalAPI mutation persists `+.user-live-edit.internal` and releases lock:
        vpn6.update_dns_fake_ip_filter_locked(&inflight_rg, |cur| {
            let mut v = cur.unwrap_or(&[]).to_vec();
            v.push("+.user-live-edit.internal".into());
            Some(v)
        })
        .await
        .unwrap();
        drop(inflight_rg);
        rec_task.await.unwrap();

        let final_filters6 = AdvancedVpnSettings::load_or_default(&vpn_dir6)
            .dns_fake_ip_filter
            .unwrap_or_default();
        assert!(
            final_filters6
                .iter()
                .any(|f| f == "+.user-live-edit.internal"),
            "in-flight LocalAPI user filter edit must NEVER be overwritten by delayed startup DNS repair (R6 P1-08): {:?}",
            final_filters6
        );
        assert!(
            final_filters6.iter().any(|f| f == "+.riotgames.com"),
            "delayed startup DNS repair must still merge Valorant filters cleanly: {:?}",
            final_filters6
        );
        vpn6.shutdown().await;
    }
}
