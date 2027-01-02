// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Pure-Rust Zero-Mihomo Game Accelerator (`GET/PUT /api/local/vpn/game-boost`
//! & `POST /api/local/vpn/game-boost/probe`).
//!
//! - Uses ONE unified atomic configuration store (`GameBoostConfig` inside
//!   `device-vpn-service.json`, projected to `game-boost.json` with `0600` permissions),
//!   eliminating split-file drift between legacy and SOTA fields (`P1-08`).
//! - Serializes config load/save/reconcile under a per-directory async mutex with rollback on
//!   runtime reconciliation failure (`P1-08`).
//! - Strictly validates incoming wire JSON via typed deserialization, rejecting wrong-typed
//!   fields (`enabled: "true"`, negative RS params, non-string array items, invalid chars)
//!   while preserving legacy `region`, `fec_mode`, and `target_proxy` names containing `/`
//!   and cleanly clearing both `exit_node_id` and `target_proxy` when cleared (`P1-09`/`P1-10`).
//! - Prepends Bulk CDN isolation rules (`steamcontent.com`, `dl.steam.clngaa.com`,
//!   `download.epicgames.com`, `riotcdn.net`, etc.) BEFORE Mihomo coexistence `PROCESS-NAME`
//!   rules so game patch downloads produce ZERO game FEC bytes.
//! - Probes ONLY the actual selected path's UDP endpoint (or explicit request/config target)
//!   without silently falling back to an unrelated node or the local loopback responder (`P1-07`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use anyhow::{Context, Result, anyhow, bail};
use meshharbor_node_core::atomic_io::write_atomic_0600_serialized;
use meshharbor_node_core::vpn_policy::{GameBoostConfig, GameBoostTelemetry, GameNatType};
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use super::game_udp::{
    GameAccelLiveTelemetry, GameAccelRuntime, GameAccelRuntimeConfig, GameNodeDescriptor,
    GameProbeOutcome, GameProbeRequest,
};

const GAME_BOOST_FILE: &str = "game-boost.json";
const DEVICE_VPN_SERVICE_FILE: &str = "device-vpn-service.json";
const LEGACY_SOTA_FILE: &str = "game-boost-sota.json";
const BEGIN_GAME_MARKER: &str = super::app_rules::BEGIN_GAME_BOOST_MARKER;
const END_GAME_MARKER: &str = super::app_rules::END_GAME_BOOST_MARKER;

/// Authoritative Bulk CDN domains bypassed BEFORE `PROCESS-NAME` rules in Mihomo coexistence mode
/// so Steam/Epic/Blizzard/Riot/Console patch downloads never consume game FEC bytes.
pub const COEXIST_BULK_CDN_BYPASS_DOMAINS: &[&str] = &[
    "steamcontent.com",
    "dl.steam.clngaa.com",
    "dl.steam.ksyna.com",
    "download.epicgames.com",
    "epicgamescdn.com",
    "riotcdn.net",
    "dl.playstation.net",
    "assets1.xboxlive.com",
    "assets2.xboxlive.com",
];

static PUT_LOCK_REGISTRY: OnceLock<StdMutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>> =
    OnceLock::new();
static OP_LOCK_REGISTRY: OnceLock<StdMutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>> =
    OnceLock::new();
static CONFIG_GEN_REGISTRY: OnceLock<StdMutex<HashMap<PathBuf, Arc<AtomicU64>>>> = OnceLock::new();

fn lock_key(vpn_data_dir: &Path) -> PathBuf {
    std::fs::canonicalize(vpn_data_dir).unwrap_or_else(|_| vpn_data_dir.to_path_buf())
}

/// Outer per-`vpn_data_dir` async serialization mutex for HTTP `GET`/`PUT`/`POST /probe`
/// operations that read or mutate [`DeviceVpnService`] before reconciling [`GameAccelRuntime`].
///
/// Strict lock ordering (deadlock-free DAG):
/// `game_boost_put_lock` -> `DeviceVpnService::inner` -> `VpnRuntimeManager::reconcile_lock`
/// -> `game_boost_op_lock` -> `VpnRuntimeManager::state` -> `GameAccelRuntime::lifecycle_lock`.
pub fn game_boost_put_lock(vpn_data_dir: &Path) -> Arc<AsyncMutex<()>> {
    let key = lock_key(vpn_data_dir);
    let map_lock = PUT_LOCK_REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        map.entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
    )
}

/// Per-`vpn_data_dir` async serialization mutex guarding atomic `(load latest config +
/// collect topology + reconcile GameAccelRuntime)` across HTTP endpoints, probes, and
/// gateway transitions (`P1-04`, `P1-08`).
pub fn game_boost_op_lock(vpn_data_dir: &Path) -> Arc<AsyncMutex<()>> {
    let key = lock_key(vpn_data_dir);
    let map_lock = OP_LOCK_REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        map.entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
    )
}

fn config_gen_counter(vpn_data_dir: &Path) -> Arc<AtomicU64> {
    let key = lock_key(vpn_data_dir);
    let map_lock = CONFIG_GEN_REGISTRY.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(map.entry(key).or_insert_with(|| Arc::new(AtomicU64::new(0))))
}

/// Monotonically advance the per-`vpn_data_dir` configuration generation so delayed
/// reconciliations carrying older snapshots can never overwrite a newer mutation (`P1-04`).
pub fn bump_game_boost_config_gen(vpn_data_dir: &Path) -> u64 {
    config_gen_counter(vpn_data_dir)
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1)
}

/// Read the current per-`vpn_data_dir` configuration generation.
pub fn current_game_boost_config_gen(vpn_data_dir: &Path) -> u64 {
    config_gen_counter(vpn_data_dir).load(Ordering::Acquire)
}

/// Strictly parse, validate, and normalize an incoming wire JSON payload into the unified
/// [`GameBoostConfig`] (`P1-09`, `P1-10`).
pub fn parse_game_boost_wire_json(val: &Value) -> Result<GameBoostConfig> {
    if !val.is_object() {
        bail!("game-boost payload must be a JSON object");
    }
    let cfg: GameBoostConfig =
        serde_json::from_value(val.clone()).map_err(|e| anyhow!("invalid game-boost field: {e}"))?;
    cfg.validate().map_err(|e| anyhow!(e))?;
    Ok(cfg.normalize())
}

/// Convert unified [`GameBoostConfig`] into [`GameAccelRuntimeConfig`] for [`GameAccelRuntime`].
pub fn to_runtime_config(cfg: &GameBoostConfig) -> GameAccelRuntimeConfig {
    GameAccelRuntimeConfig {
        enabled: cfg.enabled,
        standalone_without_vpn: cfg.standalone_without_vpn,
        entry_mode: cfg.entry_mode.clone(),
        primary_entry_id: cfg.primary_entry_id.clone(),
        backup_entry_id: cfg.backup_entry_id.clone(),
        dual_path_enabled: cfg.dual_path_enabled,
        exit_region: cfg.exit_region.clone(),
        exit_node_id: cfg.exit_node_id.clone(),
        pin_during_match: cfg.pin_during_match,
        fec_policy: cfg.fec_policy.clone(),
        rs_k: cfg.rs_k,
        rs_r: cfg.rs_r,
        xor_k: cfg.xor_k,
        stagger_ms: cfg.stagger_ms,
        native_game_tproxy_port: cfg.native_game_tproxy_port,
        udp_probe_target: cfg.udp_probe_target.clone(),
        stun_server: cfg.stun_server.clone(),
    }
}

/// Serialize unified wire JSON combining [`GameBoostConfig`], live pure-Rust telemetry, and
/// available HarborFabric Entry/Exit candidates.
pub fn to_wire_json(
    cfg: &GameBoostConfig,
    telemetry: &GameAccelLiveTelemetry,
    available_entries: &[GameNodeDescriptor],
    available_exits: &[GameNodeDescriptor],
) -> Value {
    let mut obj = serde_json::to_value(cfg).unwrap_or_else(|_| json!({}));
    if let Some(map) = obj.as_object_mut() {
        map.insert("engine_mode".into(), json!(telemetry.engine_mode));
        map.insert(
            "telemetry".into(),
            serde_json::to_value(telemetry).unwrap_or_else(|_| json!({})),
        );
        map.insert(
            "available_entries".into(),
            serde_json::to_value(available_entries).unwrap_or_else(|_| json!([])),
        );
        map.insert(
            "available_exits".into(),
            serde_json::to_value(available_exits).unwrap_or_else(|_| json!([])),
        );
    }
    obj
}

pub fn game_boost_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(GAME_BOOST_FILE)
}

fn device_vpn_service_path(vpn_data_dir: &Path) -> PathBuf {
    vpn_data_dir.join(DEVICE_VPN_SERVICE_FILE)
}

/// Attempt to load the authoritative committed `"game_boost"` object from
/// `<vpn_data_dir>/device-vpn-service.json` (`P1-04`).
///
/// Returns:
/// - `Some(Ok(cfg))` when `device-vpn-service.json` exists, parses cleanly, and contains a
///   non-null `"game_boost"` object that validates cleanly.
/// - `Some(Err(()))` when `device-vpn-service.json` contains a non-null `"game_boost"` field
///   that is malformed or fails validation (caller must return defaults without falling back
/// - `Some(Err(()))` when `device-vpn-service.json` exists (not `NotFound`) but cannot be read,
///   contains malformed JSON, or carries an invalid `"game_boost"` object — fails closed to
///   defaults without falling back to a potentially stale `game-boost.json` projection (`P1-04`).
/// - `None` ONLY when `device-vpn-service.json` does not exist (`NotFound`) OR parses cleanly
///   with no `"game_boost"` field (`None` / `null`).
fn load_authoritative_committed_game_boost(
    vpn_data_dir: &Path,
) -> Option<std::result::Result<GameBoostConfig, ()>> {
    let auth_path = device_vpn_service_path(vpn_data_dir);
    let raw = match std::fs::read_to_string(&auth_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::error!(
                path = %auth_path.display(),
                error = %e,
                "failed to read authoritative device-vpn-service.json while loading game_boost; refusing stale projection fallback and returning defaults"
            );
            return Some(Err(()));
        }
    };
    let root: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(
                path = %auth_path.display(),
                error = %e,
                "authoritative device-vpn-service.json contains malformed JSON while loading game_boost; refusing stale projection fallback and returning defaults"
            );
            return Some(Err(()));
        }
    };
    let gb_val = root.get("game_boost")?;
    if gb_val.is_null() {
        return None;
    }
    match serde_json::from_value::<GameBoostConfig>(gb_val.clone()) {
        Ok(parsed) => match parsed.validate() {
            Ok(()) => Some(Ok(parsed.normalize())),
            Err(e) => {
                tracing::error!(
                    path = %auth_path.display(),
                    error = %e,
                    "authoritative game_boost in device-vpn-service.json failed validation; returning defaults"
                );
                Some(Err(()))
            }
        },
        Err(e) => {
            tracing::error!(
                path = %auth_path.display(),
                error = %e,
                "authoritative game_boost in device-vpn-service.json is malformed; returning defaults"
            );
            Some(Err(()))
        }
    }
}

/// Load persisted unified [`GameBoostConfig`], checking authoritative committed
/// `<vpn_data_dir>/device-vpn-service.json` FIRST (`P1-04`), then falling back to
/// `<vpn_data_dir>/game-boost.json`.
///
/// Read-only migration fallback to legacy `game-boost-sota.json` is permitted ONLY when
/// neither `device-vpn-service.json` has a committed `"game_boost"` nor `game-boost.json`
/// exists (`ErrorKind::NotFound`). If `game-boost.json` exists but is unreadable, malformed
/// JSON, or fails validation, this logs an error and returns `GameBoostConfig::default()`
/// without ever resurrecting stale legacy settings (`P1-08`).
pub fn load_game_boost(vpn_data_dir: &Path) -> GameBoostConfig {
    if let Some(auth_res) = load_authoritative_committed_game_boost(vpn_data_dir) {
        return auth_res.unwrap_or_default();
    }

    let primary = game_boost_path(vpn_data_dir);
    match std::fs::read_to_string(&primary) {
        Ok(raw) => match serde_json::from_str::<GameBoostConfig>(&raw) {
            Ok(parsed) => match parsed.validate() {
                Ok(()) => return parsed.normalize(),
                Err(e) => {
                    tracing::error!(
                        path = %primary.display(),
                        error = %e,
                        "game-boost.json failed validation; refusing legacy fallback and returning defaults"
                    );
                    return GameBoostConfig::default();
                }
            },
            Err(e) => {
                tracing::error!(
                    path = %primary.display(),
                    error = %e,
                    "game-boost.json contains malformed JSON; refusing legacy fallback and returning defaults"
                );
                return GameBoostConfig::default();
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(
                path = %primary.display(),
                error = %e,
                "failed to read game-boost.json; refusing legacy fallback and returning defaults"
            );
            return GameBoostConfig::default();
        }
    }

    let legacy_sota = vpn_data_dir.join(LEGACY_SOTA_FILE);
    match std::fs::read_to_string(&legacy_sota) {
        Ok(raw) => match serde_json::from_str::<GameBoostConfig>(&raw) {
            Ok(parsed) => match parsed.validate() {
                Ok(()) => return parsed.normalize(),
                Err(e) => {
                    tracing::warn!(
                        path = %legacy_sota.display(),
                        error = %e,
                        "legacy game-boost-sota.json failed validation; returning defaults"
                    );
                }
            },
            Err(e) => {
                tracing::warn!(
                    path = %legacy_sota.display(),
                    error = %e,
                    "legacy game-boost-sota.json contains malformed JSON; returning defaults"
                );
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(
                path = %legacy_sota.display(),
                error = %e,
                "failed to read legacy game-boost-sota.json; returning defaults"
            );
        }
    }
    GameBoostConfig::default()
}

pub fn save_game_boost_atomic(vpn_data_dir: &Path, cfg: &GameBoostConfig) -> Result<()> {
    cfg.validate().map_err(|e| anyhow!(e))?;
    let path = game_boost_path(vpn_data_dir);
    let bytes = serde_json::to_vec_pretty(cfg).context("serialize game-boost.json")?;
    write_atomic_0600_serialized(&path, &bytes)?;
    bump_game_boost_config_gen(vpn_data_dir);
    Ok(())
}

/// Return `true` if `proc_name` is safe to embed inside a Mihomo nested logical rule
/// `AND,((PROCESS-NAME,<proc>),(NETWORK,UDP)),<target>` without delimiter injection.
pub fn is_safe_mihomo_process_selector(proc_name: &str) -> bool {
    let t = proc_name.trim();
    !t.is_empty()
        && t.len() <= 128
        && !t
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '(' | ')' | '/' | '\\' | '\0'))
}

/// Collect validated, deduplicated `(processes, canonical_cidrs)` selectors for a [`GameBoostConfig`].
/// Empty when `!cfg.enabled` so disabled configs never emit game rules.
pub fn collect_game_boost_selectors(cfg: &GameBoostConfig) -> (Vec<String>, Vec<String>) {
    if !cfg.enabled {
        return (Vec::new(), Vec::new());
    }
    let mut procs = Vec::new();
    let mut seen_procs = std::collections::HashSet::new();
    if let Some(preset) = meshharbor_node_core::vpn_policy::builtin_game_boost_presets()
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(cfg.active_preset_id.trim()))
    {
        for p in preset.processes {
            let trimmed = p.trim();
            if is_safe_mihomo_process_selector(trimmed) && seen_procs.insert(trimmed.to_string()) {
                procs.push(trimmed.to_string());
            }
        }
    }
    for p in &cfg.custom_processes {
        let trimmed = p.trim();
        if is_safe_mihomo_process_selector(trimmed) && seen_procs.insert(trimmed.to_string()) {
            procs.push(trimmed.to_string());
        }
    }

    let mut cidrs = Vec::new();
    for raw in &cfg.custom_cidrs {
        if let Some((canon, _)) = meshharbor_node_core::route_planner::canonicalize_cidr(raw)
            && !cidrs.iter().any(|c: &String| c.eq_ignore_ascii_case(&canon))
        {
            cidrs.push(canon);
        }
    }
    (procs, cidrs)
}

/// Collect validated, deduplicated active-preset game domains for encrypted DoH
/// `dns.nameserver-policy` resolution in standalone `GameOnly` mode so game domains never
/// receive upstream LAN/router Fake-IPs (`198.18.0.0/15`).
pub fn collect_game_boost_domains(cfg: &GameBoostConfig) -> Vec<String> {
    if !cfg.enabled {
        return Vec::new();
    }
    let mut domains = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(preset) = meshharbor_node_core::vpn_policy::builtin_game_boost_presets()
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(cfg.active_preset_id.trim()))
    {
        for raw in preset.bypass_domains {
            let norm = raw
                .trim()
                .trim_start_matches("+.")
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !norm.is_empty()
                && !norm
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ',' | '/' | '\\'))
                && seen.insert(norm.clone())
            {
                domains.push(norm);
            }
        }
    }
    domains
}

/// Strip any legacy `# BEGIN MESHHARBOR GAME BOOST` .. `# END MESHHARBOR GAME BOOST` block
/// from `__global__.override.yaml`. Runtime Game Boost rules and hidden `__mh_game_accel__`
/// credentials are generated exclusively in-memory by the Mihomo config compiler.
pub fn strip_legacy_game_boost_override_yaml(existing_override_yaml: Option<&str>) -> String {
    super::app_rules::strip_legacy_game_boost_block(existing_override_yaml)
}

/// Splice Bulk CDN bypass + compiled Game Boost `PROCESS-NAME` + `IP-CIDR` rules into Mihomo
/// `__global__` override YAML using structured YAML merging without touching app-rules, user
/// rules, or daemon-owned keys.
pub fn merge_game_boost_into_override_yaml(
    existing_override_yaml: Option<&str>,
    cfg: &GameBoostConfig,
) -> String {
    let mut compiled = Vec::new();
    if cfg.enabled {
        // Ordered traffic separation BEFORE process-name rules: Bulk CDN patch domains route
        // directly over ordinary bulk transport (0 game FEC bytes!).
        for dom in COEXIST_BULK_CDN_BYPASS_DOMAINS {
            compiled.push(format!("DOMAIN-SUFFIX,{dom},DIRECT"));
        }
        compiled.extend(cfg.compile_mihomo_rules());
    }
    super::app_rules::merge_managed_prepend_rules_block(
        existing_override_yaml,
        BEGIN_GAME_MARKER,
        END_GAME_MARKER,
        &compiled,
    )
}

/// Read verified live Pure-Rust Game Accelerator telemetry for `DeviceVpnService::get_game_boost`
/// without executing fake TCP HTTP HEAD probes!
pub async fn probe_game_telemetry(
    cfg: &GameBoostConfig,
    _local_proxy_port: Option<u16>,
) -> GameBoostTelemetry {
    if !cfg.enabled {
        return GameBoostTelemetry::default();
    }
    if let Some(vpn_mgr) = super::primary_vpn_manager() {
        let rt = vpn_mgr.game_accel();
        let snap = rt.telemetry_snapshot();
        return GameBoostTelemetry {
            rtt_ms: snap.rtt_ms,
            jitter_ms: snap.jitter_ms,
            loss_pct: snap.loss_pct,
            raw_loss_pct: snap.raw_loss_pct,
            effective_loss_pct: snap.effective_loss_pct,
            fec_recovered_packets: snap.fec_recovered_packets,
            nat_type: snap.nat_type,
            direct_rtt_ms: snap.direct_rtt_ms,
        };
    }
    GameBoostTelemetry {
        nat_type: GameNatType::Unknown,
        ..Default::default()
    }
}

/// Collect live topology Entry/Exit node descriptors and VPN running state cleanly from
/// `VpnRuntimeManager` when available.
pub async fn collect_topology_context() -> (Vec<GameNodeDescriptor>, Vec<GameNodeDescriptor>, bool) {
    if let Some(vpn_mgr) = super::primary_vpn_manager() {
        return vpn_mgr.game_accel_topology_nodes().await;
    }
    (Vec::new(), Vec::new(), false)
}

/// Collect the live `MHGS1` user authentication context from `VpnRuntimeManager` when available.
pub async fn collect_game_auth_context() -> Option<super::game_udp::GameSessionAuthContext> {
    if let Some(vpn_mgr) = super::primary_vpn_manager() {
        return vpn_mgr.game_accel_auth_context().await;
    }
    None
}

/// Reconcile the managed [`GameAccelRuntime`] for `vpn_data_dir` at an optional monotonic
/// `config_gen` fence and optional intended daily VPN running state override (`P1-07`),
/// returning its live telemetry (caller holds `game_boost_op_lock`).
pub async fn reconcile_game_accel_runtime_at_gen_with_vpn_state(
    vpn_data_dir: &Path,
    cfg: &GameBoostConfig,
    config_gen: Option<u64>,
    vpn_running_override: Option<bool>,
) -> Result<(
    GameAccelLiveTelemetry,
    Vec<GameNodeDescriptor>,
    Vec<GameNodeDescriptor>,
)> {
    let (entries, exits, live_vpn_running) = collect_topology_context().await;
    let auth_ctx = collect_game_auth_context().await;
    let runtime = GameAccelRuntime::for_data_dir(vpn_data_dir);
    runtime.set_auth_context(auth_ctx);
    let effective_vpn_running = vpn_running_override.unwrap_or(live_vpn_running);
    let telemetry = runtime
        .reconcile_at_config_gen(
            config_gen,
            to_runtime_config(cfg),
            effective_vpn_running,
            &entries,
            &exits,
        )
        .await?;
    Ok((telemetry, entries, exits))
}

/// Reconcile the managed [`GameAccelRuntime`] for `vpn_data_dir` at an optional monotonic
/// `config_gen` fence and return its live telemetry (caller holds `game_boost_op_lock`).
pub async fn reconcile_game_accel_runtime_at_gen(
    vpn_data_dir: &Path,
    cfg: &GameBoostConfig,
    config_gen: Option<u64>,
) -> Result<(
    GameAccelLiveTelemetry,
    Vec<GameNodeDescriptor>,
    Vec<GameNodeDescriptor>,
)> {
    reconcile_game_accel_runtime_at_gen_with_vpn_state(vpn_data_dir, cfg, config_gen, None).await
}

/// Reconcile the managed [`GameAccelRuntime`] for `vpn_data_dir` and return its live telemetry.
pub async fn reconcile_game_accel_runtime(
    vpn_data_dir: &Path,
    cfg: &GameBoostConfig,
) -> Result<(
    GameAccelLiveTelemetry,
    Vec<GameNodeDescriptor>,
    Vec<GameNodeDescriptor>,
)> {
    let config_gen = current_game_boost_config_gen(vpn_data_dir);
    reconcile_game_accel_runtime_at_gen(vpn_data_dir, cfg, Some(config_gen)).await
}

/// Resolve the UDP echo endpoint strictly for the ACTUAL selected active route:
/// selected primary entry > selected backup entry (when dual-path enabled) > selected exit.
/// NEVER picks an unrelated first topology node, NEVER reads stale retained telemetry IDs
/// when disabled, and NEVER silently falls back to loopback (`P1-07`).
pub fn resolve_selected_probe_udp_endpoint(
    cfg: &GameBoostConfig,
    telemetry: &GameAccelLiveTelemetry,
    entries: &[GameNodeDescriptor],
    exits: &[GameNodeDescriptor],
) -> Option<SocketAddr> {
    let primary_id = if cfg.enabled {
        telemetry
            .active_primary_entry
            .as_deref()
            .or(cfg.primary_entry_id.as_deref())
    } else {
        cfg.primary_entry_id.as_deref()
    };
    if let Some(pid) = primary_id
        && let Some(addr) = entries
            .iter()
            .find(|n| n.id == pid && n.online)
            .and_then(|n| n.udp_endpoint.as_deref())
            .and_then(|s| s.parse::<SocketAddr>().ok())
    {
        return Some(addr);
    }
    if cfg.dual_path_enabled {
        let backup_id = if cfg.enabled {
            telemetry
                .active_backup_entry
                .as_deref()
                .or(cfg.backup_entry_id.as_deref())
        } else {
            cfg.backup_entry_id.as_deref()
        };
        if let Some(bid) = backup_id
            && let Some(addr) = entries
                .iter()
                .find(|n| n.id == bid && n.online)
                .and_then(|n| n.udp_endpoint.as_deref())
                .and_then(|s| s.parse::<SocketAddr>().ok())
        {
            return Some(addr);
        }
    }
    let exit_id = if cfg.enabled {
        telemetry
            .active_exit_node
            .as_deref()
            .or(cfg.exit_node_id.as_deref())
    } else {
        cfg.exit_node_id.as_deref()
    };
    if let Some(xid) = exit_id
        && let Some(addr) = exits
            .iter()
            .find(|n| n.id == xid && n.online)
            .and_then(|n| n.udp_endpoint.as_deref())
            .and_then(|s| s.parse::<SocketAddr>().ok())
    {
        return Some(addr);
    }
    None
}

/// Execute a real native `MHGP` UDP Echo + RFC 8489/5780 STUN probe on `vpn_data_dir`'s
/// managed [`GameAccelRuntime`], reconciling ONLY the latest config under `game_boost_op_lock`
/// before releasing the lock to run the network probe (`P1-04`, `P1-07`).
pub async fn run_game_boost_real_probe(
    vpn_data_dir: &Path,
    fallback_cfg: &GameBoostConfig,
    req: GameProbeRequest,
) -> (GameProbeOutcome, Value) {
    let runtime = GameAccelRuntime::for_data_dir(vpn_data_dir);
    let (latest_cfg, entries, exits, selected_udp) = {
        let op_lock = game_boost_op_lock(vpn_data_dir);
        let _op_guard = op_lock.lock().await;
        let latest_cfg = match load_authoritative_committed_game_boost(vpn_data_dir) {
            Some(Ok(cfg)) => cfg,
            Some(Err(())) => GameBoostConfig::default(),
            None if game_boost_path(vpn_data_dir).exists() => load_game_boost(vpn_data_dir),
            None => fallback_cfg.clone(),
        };
        let config_gen = current_game_boost_config_gen(vpn_data_dir);
        let (entries, exits, vpn_running) = collect_topology_context().await;
        if !runtime.is_shutdown() {
            let _ = runtime
                .reconcile_at_config_gen(
                    Some(config_gen),
                    to_runtime_config(&latest_cfg),
                    vpn_running,
                    &entries,
                    &exits,
                )
                .await;
        }
        let snap = runtime.telemetry_snapshot();
        let selected_udp = resolve_selected_probe_udp_endpoint(&latest_cfg, &snap, &entries, &exits);
        (latest_cfg, entries, exits, selected_udp)
    };

    let outcome = runtime.run_real_probe(req, selected_udp).await;
    let merged_config = to_wire_json(&latest_cfg, &outcome.telemetry, &entries, &exits);
    (outcome, merged_config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::vpn_policy::{GameBoostFecMode, summarize_rtt_samples};

    #[test]
    fn merges_bulk_cdn_bypass_and_game_boost_rules_without_touching_daemon_keys() {
        let cfg = GameBoostConfig {
            enabled: true,
            active_preset_id: "cs2".into(),
            region: "jp".into(),
            target_proxy: None,
            udp_passthrough: true,
            bypass_fake_ip: true,
            fec_mode: GameBoostFecMode::XorParity { group_size: 4 },
            custom_processes: vec!["mygame.exe".into()],
            custom_cidrs: vec!["45.121.184.0/24".into()],
            ..Default::default()
        }
        .normalize();
        cfg.validate().unwrap();

        let existing = "prepend-rules:\n  - \"PROCESS-NAME,WeChat.exe,DIRECT\"\n";
        let merged = merge_game_boost_into_override_yaml(Some(existing), &cfg);
        assert_eq!(merged.matches("prepend-rules:").count(), 1);
        let cdn_pos = merged
            .find("DOMAIN-SUFFIX,steamcontent.com,DIRECT")
            .expect("Bulk CDN bypass rule must be emitted");
        let proc_pos = merged
            .find("PROCESS-NAME,cs2.exe,🇯🇵 日本节点")
            .expect("Game process rule must be emitted");
        assert!(
            cdn_pos < proc_pos,
            "Bulk CDN bypass MUST precede PROCESS-NAME game rules"
        );
        assert!(merged.contains("PROCESS-NAME,mygame.exe,🇯🇵 日本节点"));
        assert!(merged.contains("IP-CIDR,45.121.184.0/24,🇯🇵 日本节点,no-resolve"));
        assert!(merged.contains("PROCESS-NAME,WeChat.exe,DIRECT"));
        assert!(!merged.contains("external-controller"));
        assert!(!merged.contains("secret:"));

        let filters = cfg.compile_fake_ip_filters();
        assert!(filters.contains(&"+.steampowered.com".to_string()));
        assert!(filters.contains(&"+.steamserver.net".to_string()));

        let mut disabled = cfg;
        disabled.enabled = false;
        let cleaned = merge_game_boost_into_override_yaml(Some(&merged), &disabled);
        assert!(!cleaned.contains("cs2.exe"));
        assert!(!cleaned.contains("steamcontent.com"));
        assert!(cleaned.contains("PROCESS-NAME,WeChat.exe,DIRECT"));

        let (rtt, jitter, loss) = summarize_rtt_samples(&[Some(30.0), Some(34.0), Some(32.0)]);
        assert_eq!(rtt, Some(32.0));
        assert_eq!(jitter, Some(3.0));
        assert_eq!(loss, 0.0);
    }

    #[test]
    fn unified_single_store_wire_parsing_strict_validation_and_selected_path_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let raw = json!({
            "enabled": true,
            "standalone_without_vpn": true,
            "active_preset_id": "valorant",
            "entry_mode": "manual",
            "primary_entry_id": "po0-gz",
            "backup_entry_id": "tencent-sh",
            "dual_path_enabled": true,
            "exit_region": "jp",
            "exit_node_id": "jp-tokyo-01",
            "pin_during_match": true,
            "fec_policy": "rs_parity",
            "rs_k": 4,
            "rs_r": 2,
            "custom_processes": ["VALORANT-Win64-Shipping.exe"],
            "custom_cidrs": ["162.249.72.0/21"]
        });
        let cfg = parse_game_boost_wire_json(&raw).unwrap();
        assert_eq!(cfg.entry_mode, "manual");
        assert_eq!(cfg.primary_entry_id.as_deref(), Some("po0-gz"));
        assert_eq!(cfg.backup_entry_id.as_deref(), Some("tencent-sh"));
        assert_eq!(cfg.exit_region, "jp");
        assert_eq!(cfg.region, "jp");
        assert_eq!(cfg.exit_node_id.as_deref(), Some("jp-tokyo-01"));
        assert!(cfg.pin_during_match);
        assert_eq!(cfg.fec_policy, "rs_parity");
        assert_eq!(cfg.rs_k, 4);
        assert_eq!(cfg.rs_r, 2);

        // Persisted in ONE single file (`game-boost.json`), zero split `game-boost-sota.json`!
        save_game_boost_atomic(dir.path(), &cfg).unwrap();
        assert!(!dir.path().join(LEGACY_SOTA_FILE).exists());
        let loaded = load_game_boost(dir.path());
        assert_eq!(loaded.primary_entry_id.as_deref(), Some("po0-gz"));
        assert_eq!(loaded.backup_entry_id.as_deref(), Some("tencent-sh"));
        assert_eq!(loaded.exit_node_id.as_deref(), Some("jp-tokyo-01"));
        assert_eq!(loaded.fec_policy, "rs_parity");
        assert_eq!(loaded.rs_k, 4);
        assert_eq!(loaded.rs_r, 2);

        // Strict type rejections (`P1-09`)
        assert!(parse_game_boost_wire_json(&json!({ "enabled": "true" })).is_err());
        assert!(parse_game_boost_wire_json(&json!({ "rs_k": -2 })).is_err());
        assert!(parse_game_boost_wire_json(&json!({ "custom_processes": ["ok.exe", 42] })).is_err());

        // Legacy `target_proxy` with `/` preserved (`P1-10`)
        let slash_proxy = parse_game_boost_wire_json(&json!({
            "enabled": true,
            "region": "hk",
            "target_proxy": "HK/Gaming-01"
        }))
        .unwrap();
        assert_eq!(slash_proxy.target_proxy.as_deref(), Some("HK/Gaming-01"));
        assert_eq!(slash_proxy.exit_node_id, None);

        // Selected-path probe endpoint picks ONLY selected entry, NEVER unrelated first node (`P1-07`)
        let entries = vec![
            GameNodeDescriptor {
                id: "unrelated-first".into(),
                name: "First".into(),
                region: "cn".into(),
                rtt_ms: Some(10.0),
                jitter_ms: None,
                loss_pct: None,
                score: Some(10.0),
                online: true,
                carrier_group: None,
                udp_endpoint: Some("198.51.100.1:443".into()),
            },
            GameNodeDescriptor {
                id: "po0-gz".into(),
                name: "Selected".into(),
                region: "cn".into(),
                rtt_ms: Some(14.0),
                jitter_ms: None,
                loss_pct: None,
                score: Some(14.0),
                online: true,
                carrier_group: None,
                udp_endpoint: Some("198.51.100.2:443".into()),
            },
        ];
        let tel = GameAccelLiveTelemetry {
            active_primary_entry: Some("po0-gz".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_selected_probe_udp_endpoint(&cfg, &tel, &entries, &[]),
            Some("198.51.100.2:443".parse().unwrap())
        );

        // If selected entry has no UDP endpoint, MUST return None instead of unrelated first node!
        let tel_other = GameAccelLiveTelemetry {
            active_primary_entry: Some("missing-entry".into()),
            ..Default::default()
        };
        let cfg_missing = GameBoostConfig {
            primary_entry_id: Some("missing-entry".into()),
            backup_entry_id: None,
            exit_node_id: None,
            ..Default::default()
        };
        assert_eq!(
            resolve_selected_probe_udp_endpoint(&cfg_missing, &tel_other, &entries, &[]),
            None
        );

        // Disabled config MUST ignore stale retained telemetry IDs and use newer config IDs (`P1-07`)!
        let stale_tel = GameAccelLiveTelemetry {
            active_primary_entry: Some("unrelated-first".into()),
            ..Default::default()
        };
        let disabled_newer_cfg = GameBoostConfig {
            enabled: false,
            primary_entry_id: Some("po0-gz".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_selected_probe_udp_endpoint(&disabled_newer_cfg, &stale_tel, &entries, &[]),
            Some("198.51.100.2:443".parse().unwrap())
        );
    }

    #[test]
    fn corrupt_or_invalid_primary_never_resurrects_legacy_sota_config() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_cfg = GameBoostConfig {
            enabled: true,
            active_preset_id: "valorant".into(),
            region: "jp".into(),
            exit_region: "jp".into(),
            primary_entry_id: Some("legacy-entry".into()),
            ..Default::default()
        }
        .normalize();
        let legacy_bytes = serde_json::to_vec_pretty(&legacy_cfg).unwrap();
        std::fs::write(dir.path().join(LEGACY_SOTA_FILE), &legacy_bytes).unwrap();

        // 1. Primary genuinely missing -> migrates cleanly from legacy file.
        let migrated = load_game_boost(dir.path());
        assert!(migrated.enabled);
        assert_eq!(migrated.primary_entry_id.as_deref(), Some("legacy-entry"));

        // 2. Primary exists with corrupt JSON -> MUST return defaults, NEVER resurrect legacy (`P1-08`)!
        std::fs::write(game_boost_path(dir.path()), b"{corrupt json").unwrap();
        let on_corrupt = load_game_boost(dir.path());
        assert_eq!(on_corrupt, GameBoostConfig::default());

        // 3. Primary exists with invalid config (`rs_k: 99`) -> MUST return defaults, NEVER resurrect legacy!
        std::fs::write(
            game_boost_path(dir.path()),
            br#"{"enabled":true,"rs_k":99}"#,
        )
        .unwrap();
        let on_invalid = load_game_boost(dir.path());
        assert_eq!(on_invalid, GameBoostConfig::default());
    }

    #[test]
    fn load_game_boost_prefers_authoritative_device_vpn_service_over_stale_projection() {
        let dir = tempfile::tempdir().unwrap();

        // Stale projection `game-boost.json` still has `enabled: true` (simulating a failed
        // projection mirror after a committed disable in `device-vpn-service.json`, `P1-04`).
        let stale_enabled = GameBoostConfig {
            enabled: true,
            exit_region: "jp".into(),
            fec_policy: "rs_parity".into(),
            rs_k: 4,
            rs_r: 2,
            ..Default::default()
        }
        .normalize();
        save_game_boost_atomic(dir.path(), &stale_enabled).unwrap();

        // Authoritative committed `device-vpn-service.json` has `enabled: false`.
        let committed_disabled = GameBoostConfig {
            enabled: false,
            exit_region: "auto".into(),
            ..Default::default()
        }
        .normalize();
        let auth_doc = json!({
            "revision": 4,
            "revision_epoch": 1,
            "game_boost": committed_disabled
        });
        std::fs::write(
            device_vpn_service_path(dir.path()),
            serde_json::to_vec_pretty(&auth_doc).unwrap(),
        )
        .unwrap();

        let loaded = load_game_boost(dir.path());
        assert!(
            !loaded.enabled,
            "load_game_boost MUST return authoritative committed disabled config from device-vpn-service.json even when stale game-boost.json is enabled"
        );
        assert_eq!(loaded.exit_region, "auto");

        // When `device-vpn-service.json` has no `game_boost` field (e.g., only app_rules committed),
        // fall back cleanly to `game-boost.json`.
        std::fs::write(
            device_vpn_service_path(dir.path()),
            serde_json::to_vec_pretty(&json!({
                "revision": 5,
                "revision_epoch": 1
            }))
            .unwrap(),
        )
        .unwrap();
        let fallback = load_game_boost(dir.path());
        assert!(fallback.enabled);
        assert_eq!(fallback.exit_region, "jp");

        // When `device-vpn-service.json` exists but is corrupt/malformed JSON, MUST fail safe
        // to defaults instead of falling back to the potentially obsolete `game-boost.json` (`P1-04`).
        std::fs::write(device_vpn_service_path(dir.path()), "{corrupt-authoritative").unwrap();
        let on_corrupt_auth = load_game_boost(dir.path());
        assert!(
            !on_corrupt_auth.enabled,
            "corrupt device-vpn-service.json MUST NOT fall back to stale enabled game-boost.json"
        );
        assert_eq!(on_corrupt_auth, GameBoostConfig::default());
    }

    #[test]
    fn saving_app_rules_after_game_boost_never_moves_app_rules_above_game_boost() {
        use meshharbor_node_core::vpn_policy::{VpnAppRule, VpnAppRulesPayload};

        let gb = GameBoostConfig {
            enabled: true,
            active_preset_id: "cs2".into(),
            region: "jp".into(),
            ..Default::default()
        }
        .normalize();
        let app_rules = VpnAppRulesPayload {
            rules: vec![VpnAppRule {
                id: "cs2-override".into(),
                process_name: "cs2.exe".into(),
                display_name: "CS2".into(),
                action: "DIRECT".into(),
                enabled: true,
            }],
        };

        let user_yaml = "prepend-rules:\n  - \"DOMAIN,user.example.com,DIRECT\"\n";
        let after_gb = merge_game_boost_into_override_yaml(Some(user_yaml), &gb);
        let after_app = super::super::app_rules::merge_app_rules_into_override_yaml(
            Some(&after_gb),
            &app_rules,
        );

        let after_app_first = super::super::app_rules::merge_app_rules_into_override_yaml(
            Some(user_yaml),
            &app_rules,
        );
        let after_gb_second = merge_game_boost_into_override_yaml(Some(&after_app_first), &gb);

        assert_eq!(after_app, after_gb_second);
        let pos_gb = after_app.find(BEGIN_GAME_MARKER).unwrap();
        let pos_app = after_app
            .find(super::super::app_rules::BEGIN_APP_RULES_MARKER)
            .unwrap();
        let pos_user = after_app.find("DOMAIN,user.example.com,DIRECT").unwrap();
        assert!(pos_gb < pos_app && pos_app < pos_user);
    }
}
