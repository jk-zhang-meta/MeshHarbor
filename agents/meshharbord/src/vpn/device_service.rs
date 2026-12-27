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
    prior_filters: Option<Vec<String>>,
    #[cfg(feature = "vpn-client")]
    runtime: Option<RuntimeRollback>,
}

impl ConfigRollback {
    #[cfg(feature = "vpn-client")]
    fn runtime_only(runtime: RuntimeRollback) -> Self {
        Self {
            prior_override: None,
            prior_filters: None,
            runtime: Some(runtime),
        }
    }

    async fn rollback(
        self,
        #[cfg(feature = "vpn-client")] vpn: Option<&Arc<super::VpnRuntimeManager>>,
    ) -> Result<()> {
        #[cfg(not(feature = "vpn-client"))]
        {
            Ok(())
        }
        #[cfg(feature = "vpn-client")]
        {
            let needs_vpn = self.prior_filters.is_some()
                || self.prior_override.is_some()
                || self.runtime.is_some();
            if !needs_vpn {
                return Ok(());
            }
            let Some(vpn) = vpn else {
                anyhow::bail!("VPN runtime unavailable during rollback");
            };

            let mut errors: Vec<String> = Vec::new();
            if let Some(prev_filters) = self.prior_filters {
                let mut req = tunnel_core::localapi::LocalVpnApplyReq::default();
                req.dns_fake_ip_filter = Some(prev_filters);
                if let Err(e) = vpn.local_apply(req).await {
                    errors.push(format!("restore dns_fake_ip_filter failed: {e:#}"));
                }
            }
            if let Some(prev_ov) = self.prior_override {
                if let Err(e) = restore_global_override(vpn, prev_ov).await {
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

/// Staged mutation output returned by [`DeviceVpnService::dispatch_operation_locked`]:
/// carries optional runtime/override rollback instructions plus any config snapshot to be
/// committed atomically inside `device-vpn-service.json` and mirrored best-effort afterward.
#[derive(Default)]
struct StagedOperation {
    rollback: Option<ConfigRollback>,
    next_app_rules: Option<VpnAppRulesPayload>,
    next_game_boost: Option<(GameBoostConfig, Vec<String>)>,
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
        let persisted = outcome.state;
        let needs_epoch_recovery = outcome.needs_epoch_recovery;
        let startup_block = outcome.startup_block;
        let epoch_marker_durable = outcome.epoch_marker_durable;
        if startup_block == StartupRecoveryBlock::None {
            reconcile_standalone_projections(&vpn_data_dir, &persisted);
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
        if let Err(rec_err) = ensure_epoch_recovered_locked(&self.vpn_data_dir, &mut g) {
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
        let prev_game_boost_for_rb = if env.operation == DeviceVpnOperation::SetGameBoost {
            Some(
                g.game_boost
                    .clone()
                    .unwrap_or_else(|| super::game_boost::load_game_boost(&self.vpn_data_dir)),
            )
        } else {
            None
        };

        let exec_res = self
            .dispatch_operation_locked(&mut g, env.operation, &env.payload)
            .await;

        match exec_res {
            Ok(staged) => {
                // Capture VPN status BEFORE acquiring `game_boost_op_lock` so `local_status()`
                // (which can trigger `handle_unexpected_mihomo_exit` -> `reconcile_game_accel_from_disk`)
                // can never re-enter `game_boost_op_lock` while held.
                #[cfg(feature = "vpn-client")]
                let pre_vpn_status = if staged.next_game_boost.is_some() {
                    if let Some(vpn) = &self.vpn {
                        Some(
                            serde_json::to_value(vpn.local_status().await)
                                .unwrap_or(serde_json::Value::Null),
                        )
                    } else {
                        Some(serde_json::Value::Null)
                    }
                } else {
                    None
                };
                #[cfg(not(feature = "vpn-client"))]
                let pre_vpn_status: Option<serde_json::Value> = None;

                // Reconcile standalone Pure-Rust `GameAccelRuntime` for remote `SetGameBoost`
                // BEFORE committing, keeping `game_boost_op_lock` held continuously across
                // runtime reconcile -> durable commit -> projection mirror (and across runtime
                // rollback on commit failure) so no gateway transition can ever interleave and
                // resurrect an obsolete config (`P1-04`).
                let mut reconciled_gb_wire: Option<serde_json::Value> = None;
                let mut runtime_reconciled_for_gb = false;
                let mut gb_op_guard: Option<tokio::sync::OwnedMutexGuard<()>> = None;
                if let Some((ref gb, _)) = staged.next_game_boost {
                    let op_lock = super::game_boost::game_boost_op_lock(&self.vpn_data_dir);
                    gb_op_guard = Some(op_lock.lock_owned().await);
                    let gb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                    match super::game_boost::reconcile_game_accel_runtime_at_gen(
                        &self.vpn_data_dir,
                        gb,
                        Some(gb_gen),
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
                                    super::game_boost::reconcile_game_accel_runtime_at_gen(
                                        &self.vpn_data_dir,
                                        prev_gb,
                                        Some(rb_gen),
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
                                    )
                                    .await
                            {
                                rb_errors.push(format!("override rollback: {rb_err:#}"));
                            }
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

                let next_rev = prev_rev.saturating_add(1);
                let epoch = g.revision_epoch;
                let snap_app_rules = staged.next_app_rules.as_ref().or(g.app_rules.as_ref());
                let snap_game_boost = staged
                    .next_game_boost
                    .as_ref()
                    .map(|(gb, _)| gb)
                    .or(g.game_boost.as_ref());
                let snap = self
                    .snapshot_json_unlocked_with_vpn_status(
                        next_rev,
                        epoch,
                        snap_app_rules,
                        snap_game_boost,
                        reconciled_gb_wire,
                        pre_vpn_status,
                    )
                    .await;
                let resp = DeviceVpnCommandResponse {
                    ok: true,
                    revision: next_rev,
                    revision_epoch: epoch,
                    conflict: false,
                    error: None,
                    snapshot: snap,
                };

                // P0 + P1-R3-02: Single atomic commit containing revision, idempotency entry,
                // AND authoritative config snapshot in `device-vpn-service.json`.
                let mut candidate = g.to_persisted();
                candidate.revision = next_rev;
                if let Some(ref rules) = staged.next_app_rules {
                    candidate.app_rules = Some(rules.clone());
                }
                if let Some((ref gb, ref filters)) = staged.next_game_boost {
                    candidate.game_boost = Some(gb.clone());
                    candidate.managed_game_fake_ip_filters = filters.clone();
                }
                append_persisted_idempotency(
                    &mut candidate.idempotency_entries,
                    cmd_id.clone(),
                    resp.clone(),
                );

                if let Err(persist_err) = commit_fn(&self.vpn_data_dir, &candidate) {
                    // Roll back GameAccelRuntime FIRST while still holding `gb_op_guard` so disk
                    // and runtime agree before releasing `game_boost_op_lock`, then release
                    // `gb_op_guard` before rolling back Mihomo override / filters / VPN state
                    // (strictly obeying lock DAG: `reconcile_lock -> game_boost_op_lock`).
                    let mut err_msg = format!(
                        "failed to persist committed VPN revision state: {persist_err:#}"
                    );
                    g.revision = prev_rev;
                    let mut rb_errors: Vec<String> = Vec::new();
                    if runtime_reconciled_for_gb
                        && let Some(ref prev_gb) = prev_game_boost_for_rb
                    {
                        let rb_gen =
                            super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                        if let Err(rt_rb_err) =
                            super::game_boost::reconcile_game_accel_runtime_at_gen(
                                &self.vpn_data_dir,
                                prev_gb,
                                Some(rb_gen),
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
                            )
                            .await
                    {
                        rb_errors.push(format!("{rb_err:#}"));
                    }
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
                let committed_game_boost = staged.next_game_boost.is_some();
                if let Some((gb, filters)) = staged.next_game_boost {
                    g.managed_game_fake_ip_filters = filters;
                    g.game_boost = Some(gb.clone());
                    mirror_game_boost_projection(&self.vpn_data_dir, &gb);
                }
                remember_idempotent(&mut g, cmd_id, resp.clone());
                drop(gb_op_guard);
                // Recompile/reload live Mihomo (coexistence `__mh_game_accel__` or `GameOnly` TUN)
                // strictly AFTER releasing `game_boost_op_lock` (obeying lock DAG:
                // `DeviceVpnService::inner -> reconcile_lock -> game_boost_op_lock`).
                #[cfg(feature = "vpn-client")]
                if committed_game_boost && let Some(vpn) = &self.vpn {
                    if let Err(sync_err) = vpn.sync_mihomo_for_game_boost_change().await {
                        tracing::warn!(
                            %sync_err,
                            "remote SetGameBoost Mihomo coexistence/GameOnly sync failed"
                        );
                    }
                }
                #[cfg(not(feature = "vpn-client"))]
                let _ = committed_game_boost;
                resp
            }
            Err(err) => {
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
        ensure_epoch_recovered_locked(&self.vpn_data_dir, &mut g)?;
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
            ensure_epoch_recovered_locked(&self.vpn_data_dir, &mut g)?;
            let prev_gb = g
                .game_boost
                .clone()
                .unwrap_or_else(|| super::game_boost::load_game_boost(&self.vpn_data_dir));
            let prev_filters = g.managed_game_fake_ip_filters.clone();
            let prev_rev = g.revision;
            let (norm, next_managed_filters, rollback) =
                self.apply_game_boost_locked(&mut g, incoming).await?;

            // Stage Pure-Rust `GameAccelRuntime` under `game_boost_op_lock` BEFORE committing so
            // live loopback port & credentials are active before Mihomo recompiles!
            let op_lock = super::game_boost::game_boost_op_lock(&self.vpn_data_dir);
            let mut gb_op_guard = Some(op_lock.lock_owned().await);
            let gb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
            if let Err(rec_err) = super::game_boost::reconcile_game_accel_runtime_at_gen(
                &self.vpn_data_dir,
                &norm,
                Some(gb_gen),
            )
            .await
            {
                let rb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                let _ = super::game_boost::reconcile_game_accel_runtime_at_gen(
                    &self.vpn_data_dir,
                    &prev_gb,
                    Some(rb_gen),
                )
                .await;
                drop(gb_op_guard.take());
                let _ = rollback
                    .rollback(
                        #[cfg(feature = "vpn-client")]
                        self.vpn.as_ref(),
                    )
                    .await;
                return Err(DeviceVpnServiceError::Apply(format!(
                    "failed to reconcile pure-Rust GameAccelRuntime: {rec_err:#}"
                )));
            }

            let next_rev = prev_rev.saturating_add(1);
            let mut candidate = g.to_persisted();
            candidate.revision = next_rev;
            candidate.game_boost = Some(norm.clone());
            candidate.managed_game_fake_ip_filters = next_managed_filters.clone();
            if let Err(e) = commit_state_durable(&self.vpn_data_dir, &candidate) {
                let rb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                let _ = super::game_boost::reconcile_game_accel_runtime_at_gen(
                    &self.vpn_data_dir,
                    &prev_gb,
                    Some(rb_gen),
                )
                .await;
                drop(gb_op_guard.take());
                if let Err(rb_err) = rollback
                    .rollback(
                        #[cfg(feature = "vpn-client")]
                        self.vpn.as_ref(),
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
                        "apply_game_boost commit and rollback both failed; bumped revision_epoch"
                    );
                    return Err(DeviceVpnServiceError::Persistence(format!(
                        "{e:#}; rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {rb_err:#}"
                    )));
                }
                return Err(DeviceVpnServiceError::Persistence(format!("{e:#}")));
            }
            g.revision = next_rev;
            g.managed_game_fake_ip_filters = next_managed_filters;
            g.game_boost = Some(norm.clone());
            mirror_game_boost_projection(&self.vpn_data_dir, &norm);
            drop(gb_op_guard.take());

            // Atomically recompile & reload live Mihomo coexistence (`__mh_game_accel__`) or
            // `GameOnly` TUN strictly AFTER releasing `game_boost_op_lock`, rolling back on error!
            #[cfg(feature = "vpn-client")]
            if let Some(vpn) = &self.vpn
                && let Err(sync_err) = vpn.sync_mihomo_for_game_boost_change().await
            {
                let mut rb_candidate = g.to_persisted();
                rb_candidate.revision = prev_rev;
                rb_candidate.game_boost = Some(prev_gb.clone());
                rb_candidate.managed_game_fake_ip_filters = prev_filters.clone();
                let mut rb_errors: Vec<String> = Vec::new();
                if let Err(pe) = commit_state_durable(&self.vpn_data_dir, &rb_candidate) {
                    rb_errors.push(format!("state rollback: {pe:#}"));
                } else {
                    g.revision = prev_rev;
                    g.game_boost = Some(prev_gb.clone());
                    g.managed_game_fake_ip_filters = prev_filters;
                    mirror_game_boost_projection(&self.vpn_data_dir, &prev_gb);
                }
                {
                    let _rb_op = super::game_boost::game_boost_op_lock(&self.vpn_data_dir)
                        .lock_owned()
                        .await;
                    let rb_gen = super::game_boost::bump_game_boost_config_gen(&self.vpn_data_dir);
                    if let Err(re) = super::game_boost::reconcile_game_accel_runtime_at_gen(
                        &self.vpn_data_dir,
                        &prev_gb,
                        Some(rb_gen),
                    )
                    .await
                    {
                        rb_errors.push(format!("runtime rollback: {re:#}"));
                    }
                }
                if let Err(rb_err) = rollback.rollback(self.vpn.as_ref()).await {
                    rb_errors.push(format!("{rb_err:#}"));
                }
                let _ = vpn.sync_mihomo_for_game_boost_change().await;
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
            #[cfg(not(feature = "vpn-client"))]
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
    ) -> std::result::Result<(GameBoostConfig, Vec<String>, ConfigRollback), DeviceVpnServiceError>
    {
        incoming
            .validate()
            .map_err(DeviceVpnServiceError::Validation)?;
        let normalized = incoming.normalize();
        let next_managed_filters = normalized.compile_fake_ip_filters();

        #[cfg(not(feature = "vpn-client"))]
        let _ = g;

        #[cfg(feature = "vpn-client")]
        let mut rollback_ov: Option<Option<String>> = None;
        #[cfg(feature = "vpn-client")]
        let mut rollback_filters: Option<Vec<String>> = None;

        #[cfg(feature = "vpn-client")]
        if let Some(vpn) = &self.vpn {
            use super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID;
            use tunnel_core::localapi::{LocalVpnApplyReq, LocalVpnProfileDocSaveReq};

            // 1. Runtime Game Boost rules & `__mh_game_accel__` credentials are injected live
            //    at Mihomo render time — NEVER persisted in `__global__.override.yaml`!
            //    Read existing `__global__` override only to strip any legacy persisted
            //    `# BEGIN MESHHARBOR GAME BOOST` marker block on upgrade/migration.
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
                let save_res = vpn
                    .local_profile_doc_save(LocalVpnProfileDocSaveReq {
                        profile_id: Some(GLOBAL_OVERRIDE_PROFILE_ID.to_string()),
                        name: None,
                        raw_yaml: None,
                        override_yaml: Some(stripped_ov),
                        activate: false,
                        validate_only: false,
                    })
                    .await
                    .map_err(|e| DeviceVpnServiceError::Apply(format!("{e:#}")))?;
                if !save_res.ok {
                    return Err(DeviceVpnServiceError::Apply(
                        save_res.error.unwrap_or_else(|| {
                            "failed to strip legacy Mihomo game-boost override block".into()
                        }),
                    ));
                }
                rollback_ov = Some(existing_ov);
            }

            // 2. Recompute complete effective `dns.fake-ip-filter` by removing previously
            //    managed game filters and installing `next_managed_filters` (so disabling
            //    Game Boost or switching presets cleanly removes stale managed filters!).
            if g.managed_game_fake_ip_filters != next_managed_filters {
                let st = vpn.local_status().await;
                let prev_filters = st.dns_fake_ip_filter.unwrap_or_default();
                let recomputed = recompute_managed_fake_ip_filters(
                    &prev_filters,
                    &g.managed_game_fake_ip_filters,
                    &next_managed_filters,
                );
                let mut apply_req = LocalVpnApplyReq::default();
                apply_req.dns_fake_ip_filter = Some(recomputed);
                if let Err(e) = vpn.local_apply(apply_req).await {
                    if let Some(prev_ov) = rollback_ov.take()
                        && let Err(rb_err) = restore_global_override(vpn, prev_ov).await
                    {
                        let (new_epoch, epoch_persisted, marker_persisted) =
                            handle_rollback_failure_locked(&self.vpn_data_dir, g);
                        tracing::error!(
                            apply_error = %e,
                            rollback_error = %rb_err,
                            revision_epoch = new_epoch,
                            epoch_persisted,
                            marker_persisted,
                            "game-boost fake-ip-filter apply and override rollback both failed; bumped revision_epoch"
                        );
                        return Err(DeviceVpnServiceError::Apply(format!(
                            "failed to update game fake-ip-filter: {e:#}; override rollback also failed (revision_epoch bumped to {new_epoch}, persisted={epoch_persisted}, marker_persisted={marker_persisted}): {rb_err:#}"
                        )));
                    }
                    return Err(DeviceVpnServiceError::Apply(format!(
                        "failed to update game fake-ip-filter: {e:#}"
                    )));
                }
                rollback_filters = Some(prev_filters);
            }
        }

        // Standalone `game-boost.json` is mirrored ONLY AFTER atomic `device-vpn-service.json` commit succeeds.
        Ok((
            normalized,
            next_managed_filters,
            ConfigRollback {
                #[cfg(feature = "vpn-client")]
                prior_override: rollback_ov,
                #[cfg(feature = "vpn-client")]
                prior_filters: rollback_filters,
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
        ensure_epoch_recovered_locked(&self.vpn_data_dir, &mut g)?;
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
            runtime: None,
        };
        let next_rev = g.revision.saturating_add(1);
        let mut candidate = g.to_persisted();
        candidate.revision = next_rev;
        candidate.router_lan_policy = Some(incoming.clone());
        if let Err(e) = commit_state_durable(&self.vpn_data_dir, &candidate) {
            if let Err(rb_err) = rollback.rollback(self.vpn.as_ref()).await {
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
            let (normalized, next_filters, rb) = self.apply_game_boost_locked(g, cfg).await?;
            return Ok(StagedOperation {
                rollback: Some(rb),
                next_app_rules: None,
                next_game_boost: Some((normalized, next_filters)),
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

/// Remove all `previous_managed` entries from `existing` (preserving user-owned entries)
/// and append `next_managed` deduplicated case-insensitively.
#[cfg_attr(not(any(test, feature = "vpn-client")), allow(dead_code))]
pub(crate) fn recompute_managed_fake_ip_filters(
    existing: &[String],
    previous_managed: &[String],
    next_managed: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = existing
        .iter()
        .filter(|item| {
            !previous_managed
                .iter()
                .any(|old| old.eq_ignore_ascii_case(item))
        })
        .cloned()
        .collect();
    for f in next_managed {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(f)) {
            out.push(f.clone());
        }
    }
    out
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
fn ensure_epoch_recovered_locked(
    vpn_data_dir: &Path,
    g: &mut ServiceInner,
) -> std::result::Result<(), DeviceVpnServiceError> {
    ensure_epoch_recovered_with_hooks(
        vpn_data_dir,
        g,
        commit_state_durable,
        copy_corrupt_regular_file_for_quarantine,
    )
}

fn ensure_epoch_recovered_with_hooks<F, Q>(
    vpn_data_dir: &Path,
    g: &mut ServiceInner,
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
        // Original read + any required quarantine succeeded! Hydrate authoritative recovered state.
        let floor = g.revision_epoch;
        let mut recovered = outcome.state;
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
async fn restore_global_override(vpn: &super::VpnRuntimeManager, prev: Option<String>) -> Result<()> {
    use super::profile_overrides::GLOBAL_OVERRIDE_PROFILE_ID;
    use tunnel_core::localapi::LocalVpnProfileDocSaveReq;
    let save_res = vpn
        .local_profile_doc_save(LocalVpnProfileDocSaveReq {
            profile_id: Some(GLOBAL_OVERRIDE_PROFILE_ID.to_string()),
            name: None,
            raw_yaml: None,
            override_yaml: Some(prev.unwrap_or_default()),
            activate: false,
            validate_only: false,
        })
        .await
        .context("restore __global__ Mihomo override")?;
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

    StartupLoadOutcome {
        state,
        needs_epoch_recovery,
        startup_block,
        epoch_marker_durable: needs_epoch_recovery && marker_write_ok,
    }
}

/// Single-file atomic durable state commit:
/// Writes temp file -> fsync -> chmod 0600 -> atomic rename -> parent-dir fsync directly
/// to `device-vpn-service.json`, eliminating any two-phase journal-ahead window where a
/// failed primary write could leave an uncommitted journal to be promoted on restart.
fn commit_state_durable(vpn_data_dir: &Path, state: &PersistedServiceState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state).context("serialize PersistedServiceState")?;
    let spath = state_path(vpn_data_dir);
    write_atomic_0600_serialized(&spath, &bytes)
        .with_context(|| format!("commit state {}", spath.display()))?;
    fsync_parent_dir(&spath)
        .with_context(|| format!("fsync parent dir after commit {}", spath.display()))?;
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
            "+.steampowered.com".to_string(),
            "+.steamserver.net".to_string(),
        ];
        let prev_cs2 = vec![
            "+.steampowered.com".to_string(),
            "+.steamserver.net".to_string(),
        ];
        let next_val = vec!["+.riotgames.com".to_string(), "+.pvp.net".to_string()];

        // Switch CS2 -> Valorant removes CS2 filters and preserves user's `+.corp.internal`!
        let switched = recompute_managed_fake_ip_filters(&user_plus_cs2, &prev_cs2, &next_val);
        assert_eq!(
            switched,
            vec![
                "+.corp.internal".to_string(),
                "+.riotgames.com".to_string(),
                "+.pvp.net".to_string(),
            ]
        );

        // Disable Game Boost removes Valorant filters and leaves ONLY user's filter!
        let disabled = recompute_managed_fake_ip_filters(&switched, &next_val, &[]);
        assert_eq!(disabled, vec!["+.corp.internal".to_string()]);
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
            runtime: None,
        };
        assert!(rb_missing_vpn.rollback(None).await.is_err());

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
        assert!(rb_unknown_member.rollback(Some(&mgr)).await.is_err());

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
            ensure_epoch_recovered_locked(dir_io.path(), &mut g).unwrap();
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
            |_d, _s| {
                commit_called.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            |_p, _ts| anyhow::bail!("quarantine still ENOSPC"),
        );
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
        ensure_epoch_recovered_locked(dir_q.path(), &mut inner).unwrap();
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
}
