// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 shared VPN App-Level Process Split Tunneling rules (§1.3)
//! and Typed Revisioned `DeviceVPNService` envelope (§1.7).

use serde::{Deserialize, Serialize};

pub const MAX_APP_RULES: usize = 256;
pub const MAX_PROCESS_NAME_LEN: usize = 128;
pub const MAX_ACTION_LEN: usize = 96;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnAppRule {
    pub id: String,
    pub process_name: String,
    #[serde(default)]
    pub display_name: String,
    /// `DIRECT`, `PROXY`, `REJECT`, or an explicit Mihomo proxy group name.
    pub action: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnAppRulesPayload {
    #[serde(default)]
    pub rules: Vec<VpnAppRule>,
}

impl VpnAppRulesPayload {
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.len() > MAX_APP_RULES {
            return Err(format!("too many app rules (max {MAX_APP_RULES})"));
        }
        let mut seen = std::collections::HashSet::with_capacity(self.rules.len());
        for rule in &self.rules {
            let id = rule.id.trim();
            if id.is_empty() || id.len() > 64 {
                return Err("app rule id must be 1..=64 characters".to_string());
            }
            if !seen.insert(id.to_string()) {
                return Err(format!("duplicate app rule id `{id}`"));
            }
            let proc_name = rule.process_name.trim();
            if proc_name.is_empty()
                || proc_name.len() > MAX_PROCESS_NAME_LEN
                || proc_name
                    .chars()
                    .any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r' | '/' | '\\'))
            {
                return Err(format!(
                    "app rule `{id}` has invalid process_name `{proc_name}`"
                ));
            }
            let action = rule.action.trim();
            if action.is_empty()
                || action.len() > MAX_ACTION_LEN
                || action.chars().any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r'))
            {
                return Err(format!("app rule `{id}` has invalid action `{action}`"));
            }
        }
        Ok(())
    }

    pub fn normalize(mut self) -> Self {
        for r in &mut self.rules {
            r.id = r.id.trim().to_string();
            r.process_name = r.process_name.trim().to_string();
            r.display_name = if r.display_name.trim().is_empty() {
                r.process_name.clone()
            } else {
                r.display_name.trim().to_string()
            };
            r.action = r.action.trim().to_string();
        }
        self
    }

    /// Compile enabled rules into deterministic Mihomo `PROCESS-NAME,<name>,<action>` lines.
    pub fn compile_mihomo_rules(&self) -> Vec<String> {
        self.rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| {
                let proc_name = r.process_name.trim();
                let action = r.action.trim();
                format!("PROCESS-NAME,{proc_name},{action}")
            })
            .collect()
    }
}

/// Typed `DeviceVPNService` operation discriminator (`wave1_api_contracts.md §1.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceVpnOperation {
    Start,
    Stop,
    SetMode,
    SetRouteMode,
    SelectProxy,
    SwitchTemplate,
    SyncCore,
    UpdateGeodata,
    FlushFakeIp,
    SetAppRules,
    SetGameBoost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameNatType {
    FullCone,
    Restricted,
    PortRestricted,
    Symmetric,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameBoostPreset {
    pub id: String,
    pub name: String,
    pub processes: Vec<String>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum GameBoostFecMode {
    #[default]
    Off,
    Adaptive,
    #[serde(alias = "dual_path_race")]
    DualDuplicate,
    XorParity {
        #[serde(default = "default_fec_group_size")]
        group_size: u8,
    },
    RsParity {
        #[serde(default = "default_rs_k")]
        k: u8,
        #[serde(default = "default_rs_r")]
        r: u8,
    },
    StaggeredBurst {
        #[serde(default = "default_stagger_ms")]
        stagger_ms: u16,
    },
}

impl GameBoostFecMode {
    pub fn validate(&self) -> Result<(), String> {
        match *self {
            Self::Off | Self::Adaptive | Self::DualDuplicate => Ok(()),
            Self::XorParity { group_size } => {
                if !(2..=8).contains(&group_size) {
                    return Err(format!(
                        "fec_mode xor_parity group_size must be in 2..=8, got {group_size}"
                    ));
                }
                Ok(())
            }
            Self::RsParity { k, r } => {
                if !(2..=8).contains(&k) {
                    return Err(format!("fec_mode rs_parity k must be in 2..=8, got {k}"));
                }
                if !(1..=4).contains(&r) {
                    return Err(format!("fec_mode rs_parity r must be in 1..=4, got {r}"));
                }
                Ok(())
            }
            Self::StaggeredBurst { stagger_ms } => {
                if stagger_ms == 0 || stagger_ms > 50 {
                    return Err(format!(
                        "fec_mode staggered_burst stagger_ms must be in 1..=50, got {stagger_ms}"
                    ));
                }
                Ok(())
            }
        }
    }
}

const fn default_fec_group_size() -> u8 {
    4
}

const fn default_rs_k() -> u8 {
    4
}

const fn default_rs_r() -> u8 {
    2
}

const fn default_xor_k() -> u8 {
    4
}

const fn default_stagger_ms() -> u16 {
    4
}

fn default_game_entry_mode() -> String {
    "auto".to_string()
}

fn default_game_fec_policy() -> String {
    "adaptive".to_string()
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Deserialize an optional-when-omitted but strictly non-nullable field:
/// missing JSON keys use `#[serde(default)]` (`None`), while explicit JSON `null`
/// is rejected with a type error (`P1-09`).
fn deserialize_non_null_opt<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn has_boundary_ws_or_control(raw: &str) -> bool {
    raw != raw.trim() || raw.chars().any(|c| c.is_control())
}

fn reject_boundary_ws_or_control(field: &str, raw: &str) -> Result<(), String> {
    if has_boundary_ws_or_control(raw) {
        return Err(format!(
            "invalid {field}: leading/trailing whitespace or control characters are not allowed"
        ));
    }
    Ok(())
}

fn non_empty_opt_string(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct GameBoostTelemetry {
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    #[serde(default)]
    pub loss_pct: f64,
    #[serde(default)]
    pub raw_loss_pct: f64,
    #[serde(default)]
    pub effective_loss_pct: f64,
    #[serde(default)]
    pub fec_recovered_packets: u64,
    #[serde(default)]
    pub nat_type: GameNatType,
    #[serde(default)]
    pub direct_rtt_ms: Option<f64>,
}

/// Strictly-typed wire representation for [`GameBoostConfig`] deserialization:
/// rejects wrong-typed fields (`enabled: "true"`, negative `rs_k`, non-string array items),
/// rejects explicit JSON `null` on all non-nullable fields (`enabled`, `rs_k`, `rs_r`, etc.),
/// rejects leading/trailing whitespace and ASCII control characters before normalization,
/// distinguishes omitted fields from explicit `null` on nullable optional fields (so clearing
/// `exit_node_id` genuinely clears both `exit_node_id` and stale `target_proxy`), and preserves
/// legacy `region`, `fec_mode` parameters, and `target_proxy` names containing `/`.
#[derive(Debug, Deserialize)]
struct RawGameBoostConfig {
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    standalone_without_vpn: Option<bool>,
    #[serde(default, alias = "preset_id", deserialize_with = "deserialize_non_null_opt")]
    active_preset_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    region: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    target_proxy: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    entry_mode: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    primary_entry_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    backup_entry_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    dual_path_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    exit_region: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    exit_node_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    pin_during_match: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    fec_policy: Option<String>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    rs_k: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    rs_r: Option<u8>,
    #[serde(
        default,
        alias = "xor_group_size",
        deserialize_with = "deserialize_non_null_opt"
    )]
    xor_k: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    stagger_ms: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    udp_passthrough: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    bypass_fake_ip: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    fec_mode: Option<GameBoostFecMode>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    custom_processes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    custom_cidrs: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_non_null_opt")]
    presets: Option<Vec<GameBoostPreset>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    telemetry: Option<Option<GameBoostTelemetry>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    native_game_tproxy_port: Option<Option<u16>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    udp_probe_target: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    stun_server: Option<Option<String>>,
}

fn clean_opt_string(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn is_valid_strict_node_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !has_boundary_ws_or_control(raw)
        && !raw
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r' | '/' | '\\' | '\0'))
}

/// MeshHarbor 8.0.0 Game Accelerator configuration & live telemetry (`wave1_api_contracts.md §1.3`).
///
/// Natively stores the complete SOTA independent Dual-Selector (`entry_mode`, `primary_entry_id`,
/// `backup_entry_id`, `dual_path_enabled`, `exit_region`, `exit_node_id`, `pin_during_match`),
/// all 6 FEC policies (`adaptive`, `rs_parity`, `xor_parity`, `dual_path_race`, `staggered_burst`,
/// `off`), and standalone-without-VPN operation in ONE atomic config store while preserving 100%
/// backwards compatibility with legacy `GameBoostConfig` payloads.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GameBoostConfig {
    pub enabled: bool,
    pub standalone_without_vpn: bool,
    pub active_preset_id: String,
    pub region: String,
    pub target_proxy: Option<String>,
    pub entry_mode: String,
    pub primary_entry_id: Option<String>,
    pub backup_entry_id: Option<String>,
    pub dual_path_enabled: bool,
    pub exit_region: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_node_id: Option<String>,
    pub pin_during_match: bool,
    pub fec_policy: String,
    pub rs_k: u8,
    pub rs_r: u8,
    pub xor_k: u8,
    pub stagger_ms: u16,
    pub udp_passthrough: bool,
    pub bypass_fake_ip: bool,
    pub fec_mode: GameBoostFecMode,
    pub custom_processes: Vec<String>,
    pub custom_cidrs: Vec<String>,
    pub presets: Vec<GameBoostPreset>,
    pub telemetry: GameBoostTelemetry,
    pub native_game_tproxy_port: Option<u16>,
    pub udp_probe_target: Option<String>,
    pub stun_server: Option<String>,
}

impl<'de> Deserialize<'de> for GameBoostConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawGameBoostConfig::deserialize(deserializer)?;

        // Reject leading/trailing whitespace and ASCII control characters BEFORE any
        // normalization or trimming (`P1-09`).
        for (field, opt) in [
            ("active_preset_id", raw.active_preset_id.as_deref()),
            ("region", raw.region.as_deref()),
            ("entry_mode", raw.entry_mode.as_deref()),
            ("exit_region", raw.exit_region.as_deref()),
            ("fec_policy", raw.fec_policy.as_deref()),
            (
                "primary_entry_id",
                raw.primary_entry_id.as_ref().and_then(|o| o.as_deref()),
            ),
            (
                "backup_entry_id",
                raw.backup_entry_id.as_ref().and_then(|o| o.as_deref()),
            ),
            (
                "exit_node_id",
                raw.exit_node_id.as_ref().and_then(|o| o.as_deref()),
            ),
            (
                "target_proxy",
                raw.target_proxy.as_ref().and_then(|o| o.as_deref()),
            ),
            (
                "udp_probe_target",
                raw.udp_probe_target.as_ref().and_then(|o| o.as_deref()),
            ),
            (
                "stun_server",
                raw.stun_server.as_ref().and_then(|o| o.as_deref()),
            ),
        ] {
            if let Some(s) = opt {
                reject_boundary_ws_or_control(field, s).map_err(serde::de::Error::custom)?;
            }
        }
        if let Some(ref procs) = raw.custom_processes {
            for p in procs {
                reject_boundary_ws_or_control("custom_processes", p)
                    .map_err(serde::de::Error::custom)?;
            }
        }
        if let Some(ref cidrs) = raw.custom_cidrs {
            for c in cidrs {
                reject_boundary_ws_or_control("custom_cidrs", c)
                    .map_err(serde::de::Error::custom)?;
            }
        }
        if let Some(ref presets) = raw.presets {
            for preset in presets {
                reject_boundary_ws_or_control("presets.id", &preset.id)
                    .map_err(serde::de::Error::custom)?;
                reject_boundary_ws_or_control("presets.name", &preset.name)
                    .map_err(serde::de::Error::custom)?;
                for p in &preset.processes {
                    reject_boundary_ws_or_control("presets.processes", p)
                        .map_err(serde::de::Error::custom)?;
                }
                for d in &preset.bypass_domains {
                    reject_boundary_ws_or_control("presets.bypass_domains", d)
                        .map_err(serde::de::Error::custom)?;
                }
            }
        }

        let explicit_exit_region = raw
            .exit_region
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let explicit_region = raw
            .region
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let (region, exit_region) = match (explicit_exit_region, explicit_region) {
            (Some(er), _) => (er.clone(), er),
            (None, Some(r)) => (r.clone(), r),
            (None, None) => (default_game_region(), default_game_region()),
        };

        // Preserve legacy `target_proxy` (including `/`) when `exit_node_id` is omitted,
        // AND when incoming JSON explicitly sets `exit_node_id` to `null` or `""`, clear BOTH
        // `exit_node_id` and `target_proxy` even if the payload also carried a stale
        // `target_proxy` (`P1-10`).
        let (exit_node_id, target_proxy) = match (raw.exit_node_id, raw.target_proxy) {
            (Some(en_opt), Some(tp_opt)) => {
                let en = non_empty_opt_string(en_opt);
                if en.is_none() {
                    (None, None)
                } else {
                    let tp = non_empty_opt_string(tp_opt).or_else(|| en.clone());
                    (en, tp)
                }
            }
            (Some(en_opt), None) => {
                let en = non_empty_opt_string(en_opt);
                let tp = en.clone();
                (en, tp)
            }
            (None, Some(tp_opt)) => {
                let tp = non_empty_opt_string(tp_opt);
                // Only promote legacy `target_proxy` into `exit_node_id` if it is a valid strict
                // HarborFabric node ID (never reject legacy Mihomo proxy names containing `/`).
                let en = tp
                    .as_deref()
                    .filter(|s| is_valid_strict_node_id(s))
                    .map(str::to_string);
                (en, tp)
            }
            (None, None) => (None, None),
        };

        let mut rs_k = raw.rs_k.unwrap_or_else(default_rs_k);
        let mut rs_r = raw.rs_r.unwrap_or_else(default_rs_r);
        let mut xor_k = raw.xor_k.unwrap_or_else(default_xor_k);
        let mut stagger_ms = raw.stagger_ms.unwrap_or_else(default_stagger_ms);

        let raw_fec_mode = raw.fec_mode;
        if let Some(fm) = raw_fec_mode {
            match fm {
                GameBoostFecMode::XorParity { group_size } if raw.xor_k.is_none() => {
                    xor_k = group_size;
                }
                GameBoostFecMode::RsParity { k, r } => {
                    if raw.rs_k.is_none() {
                        rs_k = k;
                    }
                    if raw.rs_r.is_none() {
                        rs_r = r;
                    }
                }
                GameBoostFecMode::StaggeredBurst { stagger_ms: ms }
                    if raw.stagger_ms.is_none() =>
                {
                    stagger_ms = ms;
                }
                _ => {}
            }
        }

        let explicit_policy = raw
            .fec_policy
            .as_deref()
            .map(str::to_ascii_lowercase)
            .filter(|s| !s.is_empty());

        let fec_policy = match explicit_policy.as_deref() {
            Some("auto") => "adaptive".to_string(),
            Some("dual_duplicate") => "dual_path_race".to_string(),
            Some(other) => other.to_string(),
            None => match raw_fec_mode {
                Some(GameBoostFecMode::Off) => "off".to_string(),
                Some(GameBoostFecMode::Adaptive) => "adaptive".to_string(),
                Some(GameBoostFecMode::DualDuplicate) => "dual_path_race".to_string(),
                Some(GameBoostFecMode::XorParity { .. }) => "xor_parity".to_string(),
                Some(GameBoostFecMode::RsParity { .. }) => "rs_parity".to_string(),
                Some(GameBoostFecMode::StaggeredBurst { .. }) => "staggered_burst".to_string(),
                None => default_game_fec_policy(),
            },
        };

        // Keep `fec_mode` strictly consistent with resolved `(fec_policy, rs_k, rs_r, xor_k,
        // stagger_ms)` unless an invalid legacy `fec_mode` must be preserved so `validate()`
        // rejects it (`P1-10`).
        let fec_mode = if let Some(fm) = raw_fec_mode
            && fm.validate().is_err()
        {
            fm
        } else {
            match fec_policy.as_str() {
                "off" => GameBoostFecMode::Off,
                "adaptive" => GameBoostFecMode::Adaptive,
                "dual_path_race" => GameBoostFecMode::DualDuplicate,
                "xor_parity" => GameBoostFecMode::XorParity { group_size: xor_k },
                "rs_parity" => GameBoostFecMode::RsParity { k: rs_k, r: rs_r },
                "staggered_burst" => GameBoostFecMode::StaggeredBurst { stagger_ms },
                _ => raw_fec_mode.unwrap_or(GameBoostFecMode::Off),
            }
        };

        Ok(Self {
            enabled: raw.enabled.unwrap_or(false),
            standalone_without_vpn: raw.standalone_without_vpn.unwrap_or(true),
            active_preset_id: raw
                .active_preset_id
                .unwrap_or_else(default_game_preset_id),
            region,
            target_proxy,
            entry_mode: raw.entry_mode.unwrap_or_else(default_game_entry_mode),
            primary_entry_id: non_empty_opt_string(raw.primary_entry_id.flatten()),
            backup_entry_id: non_empty_opt_string(raw.backup_entry_id.flatten()),
            dual_path_enabled: raw.dual_path_enabled.unwrap_or(true),
            exit_region,
            exit_node_id,
            pin_during_match: raw.pin_during_match.unwrap_or(true),
            fec_policy,
            rs_k,
            rs_r,
            xor_k,
            stagger_ms,
            udp_passthrough: raw.udp_passthrough.unwrap_or(true),
            bypass_fake_ip: raw.bypass_fake_ip.unwrap_or(true),
            fec_mode,
            custom_processes: raw.custom_processes.unwrap_or_default(),
            custom_cidrs: raw.custom_cidrs.unwrap_or_default(),
            presets: raw
                .presets
                .filter(|p| !p.is_empty())
                .unwrap_or_else(builtin_game_boost_presets),
            telemetry: raw.telemetry.flatten().unwrap_or_default(),
            native_game_tproxy_port: raw.native_game_tproxy_port.flatten().filter(|&p| p > 0),
            udp_probe_target: non_empty_opt_string(raw.udp_probe_target.flatten()),
            stun_server: non_empty_opt_string(raw.stun_server.flatten()),
        })
    }
}

impl Default for GameBoostConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            standalone_without_vpn: true,
            active_preset_id: default_game_preset_id(),
            region: default_game_region(),
            target_proxy: None,
            entry_mode: default_game_entry_mode(),
            primary_entry_id: None,
            backup_entry_id: None,
            dual_path_enabled: true,
            exit_region: default_game_region(),
            exit_node_id: None,
            pin_during_match: true,
            fec_policy: default_game_fec_policy(),
            rs_k: default_rs_k(),
            rs_r: default_rs_r(),
            xor_k: default_xor_k(),
            stagger_ms: default_stagger_ms(),
            udp_passthrough: true,
            bypass_fake_ip: true,
            fec_mode: GameBoostFecMode::Off,
            custom_processes: Vec::new(),
            custom_cidrs: Vec::new(),
            presets: builtin_game_boost_presets(),
            telemetry: GameBoostTelemetry::default(),
            native_game_tproxy_port: None,
            udp_probe_target: None,
            stun_server: None,
        }
    }
}

pub fn builtin_game_boost_presets() -> Vec<GameBoostPreset> {
    vec![
        // ── FPS ─────────────────────────────────────────────────────────────
        GameBoostPreset {
            id: "cs2".into(),
            name: "Counter-Strike 2".into(),
            processes: vec!["cs2.exe".into(), "cs2".into(), "cs2_linux64".into()],
            bypass_domains: vec![
                "steampowered.com".into(),
                "steamserver.net".into(),
                "steamcommunity.com".into(),
                "valvesoftware.com".into(),
                "steamstatic.com".into(),
            ],
        },
        GameBoostPreset {
            id: "valorant".into(),
            name: "Valorant".into(),
            processes: vec![
                "VALORANT-Win64-Shipping.exe".into(),
                "RiotClientServices.exe".into(),
            ],
            bypass_domains: vec![
                "riotgames.com".into(),
                "pvp.net".into(),
                "playvalorant.com".into(),
            ],
        },
        GameBoostPreset {
            id: "apex".into(),
            name: "Apex Legends".into(),
            processes: vec!["r5apex.exe".into(), "r5apex_dx12.exe".into()],
            bypass_domains: vec![
                "ea.com".into(),
                "respawn.com".into(),
                "easyanticheat.net".into(),
            ],
        },
        GameBoostPreset {
            id: "pubg".into(),
            name: "PUBG: BATTLEGROUNDS".into(),
            processes: vec!["TslGame.exe".into(), "ExecPubg.exe".into()],
            bypass_domains: vec![
                "pubg.com".into(),
                "krafton.com".into(),
                "battleye.com".into(),
                "steampowered.com".into(),
                "steamserver.net".into(),
            ],
        },
        GameBoostPreset {
            id: "delta_force".into(),
            name: "Delta Force".into(),
            processes: vec![
                "DeltaForceClient-Win64-Shipping.exe".into(),
                "DFLauncher.exe".into(),
                "delta_force_launcher.exe".into(),
            ],
            bypass_domains: vec![
                "playdeltaforce.com".into(),
                "intlgame.com".into(),
                "ace.qq.com".into(),
            ],
        },
        GameBoostPreset {
            id: "cod".into(),
            name: "Call of Duty".into(),
            processes: vec![
                "cod.exe".into(),
                "cod22-cod.exe".into(),
                "ModernWarfare.exe".into(),
            ],
            bypass_domains: vec![
                "activision.com".into(),
                "callofduty.com".into(),
                "demonware.net".into(),
                "battle.net".into(),
                "blizzard.com".into(),
            ],
        },
        GameBoostPreset {
            id: "overwatch".into(),
            name: "Overwatch 2".into(),
            processes: vec!["Overwatch.exe".into(), "Battle.net.exe".into()],
            bypass_domains: vec!["battle.net".into(), "blizzard.com".into()],
        },
        GameBoostPreset {
            id: "tarkov".into(),
            name: "Escape from Tarkov".into(),
            processes: vec![
                "EscapeFromTarkov.exe".into(),
                "EscapeFromTarkov_BE.exe".into(),
                "BsgLauncher.exe".into(),
            ],
            bypass_domains: vec![
                "escapefromtarkov.com".into(),
                "battlestategames.com".into(),
                "battleye.com".into(),
            ],
        },
        GameBoostPreset {
            id: "r6s".into(),
            name: "Rainbow Six Siege".into(),
            processes: vec![
                "RainbowSix.exe".into(),
                "RainbowSix_Vulkan.exe".into(),
                "RainbowSix_BE.exe".into(),
            ],
            bypass_domains: vec![
                "ubisoft.com".into(),
                "ubi.com".into(),
                "battleye.com".into(),
            ],
        },
        // ── MOBA / Action ───────────────────────────────────────────────────
        GameBoostPreset {
            id: "lol".into(),
            name: "League of Legends".into(),
            processes: vec![
                "League of Legends.exe".into(),
                "LeagueClientUx.exe".into(),
                "LeagueClient.exe".into(),
                "LeagueofLegends".into(),
            ],
            bypass_domains: vec![
                "leagueoflegends.com".into(),
                "riotgames.com".into(),
                "pvp.net".into(),
            ],
        },
        GameBoostPreset {
            id: "dota2".into(),
            name: "Dota 2".into(),
            processes: vec!["dota2.exe".into(), "dota2".into()],
            bypass_domains: vec![
                "dota2.com".into(),
                "steampowered.com".into(),
                "steamserver.net".into(),
                "steamcommunity.com".into(),
                "valvesoftware.com".into(),
                "steamstatic.com".into(),
            ],
        },
        GameBoostPreset {
            id: "naraka".into(),
            name: "NARAKA: BLADEPOINT".into(),
            processes: vec!["NarakaBladepoint.exe".into()],
            bypass_domains: vec![
                "narakathegame.com".into(),
                "neteasegames.com".into(),
                "163.com".into(),
            ],
        },
        GameBoostPreset {
            id: "marvel_rivals".into(),
            name: "Marvel Rivals".into(),
            processes: vec![
                "Marvel-Win64-Shipping.exe".into(),
                "MarvelRivals_Launcher.exe".into(),
            ],
            bypass_domains: vec![
                "marvelrivals.com".into(),
                "neteasegames.com".into(),
                "easebar.com".into(),
            ],
        },
        // ── Coop / Sandbox / RPG ────────────────────────────────────────────
        GameBoostPreset {
            id: "mhwilds".into(),
            name: "Monster Hunter Wilds".into(),
            processes: vec!["MonsterHunterWilds.exe".into()],
            bypass_domains: vec![
                "capcom.com".into(),
                "capcom-unity.com".into(),
                "steampowered.com".into(),
                "steamserver.net".into(),
            ],
        },
        GameBoostPreset {
            id: "helldivers2".into(),
            name: "Helldivers 2".into(),
            processes: vec!["helldivers2.exe".into()],
            bypass_domains: vec![
                "arrowheadgamestudios.com".into(),
                "playstation.net".into(),
                "nprotect.com".into(),
                "steampowered.com".into(),
                "steamserver.net".into(),
            ],
        },
        GameBoostPreset {
            id: "poe2".into(),
            name: "Path of Exile 2".into(),
            processes: vec![
                "PathOfExile.exe".into(),
                "PathOfExileSteam.exe".into(),
                "PathOfExile_x64.exe".into(),
                "PathOfExile_x64Steam.exe".into(),
            ],
            bypass_domains: vec![
                "pathofexile.com".into(),
                "grindinggear.com".into(),
                "poecdn.com".into(),
            ],
        },
        GameBoostPreset {
            id: "gta_online".into(),
            name: "GTA Online".into(),
            processes: vec![
                "GTA5.exe".into(),
                "GTA5_Enhanced.exe".into(),
                "PlayGTAV.exe".into(),
                "SocialClubHelper.exe".into(),
            ],
            bypass_domains: vec![
                "rockstargames.com".into(),
                "rsg.sc".into(),
                "battleye.com".into(),
            ],
        },
        GameBoostPreset {
            id: "minecraft".into(),
            name: "Minecraft".into(),
            processes: vec![
                "Minecraft.Windows.exe".into(),
                "javaw.exe".into(),
                "MinecraftLauncher.exe".into(),
                "java".into(),
            ],
            bypass_domains: vec![
                "minecraft.net".into(),
                "mojang.com".into(),
                "xboxlive.com".into(),
                "minecraftservices.com".into(),
            ],
        },
        // ── Platform / Voice ────────────────────────────────────────────────
        GameBoostPreset {
            id: "steam".into(),
            name: "Steam Gaming".into(),
            processes: vec![
                "steam.exe".into(),
                "steam".into(),
                "steam_osx".into(),
                "steamwebhelper.exe".into(),
            ],
            bypass_domains: vec![
                "steampowered.com".into(),
                "steamcommunity.com".into(),
                "steamserver.net".into(),
                "valvesoftware.com".into(),
                "steamstatic.com".into(),
            ],
        },
        GameBoostPreset {
            id: "epic".into(),
            name: "Epic Games".into(),
            processes: vec![
                "EpicGamesLauncher.exe".into(),
                "FortniteClient-Win64-Shipping.exe".into(),
                "EpicWebHelper.exe".into(),
            ],
            bypass_domains: vec![
                "epicgames.com".into(),
                "unrealengine.com".into(),
                "easyanticheat.net".into(),
                "fortnite.com".into(),
            ],
        },
        GameBoostPreset {
            id: "battlenet".into(),
            name: "Battle.net".into(),
            processes: vec![
                "Battle.net.exe".into(),
                "Battle.net".into(),
                "Agent.exe".into(),
            ],
            bypass_domains: vec!["battle.net".into(), "blizzard.com".into()],
        },
        GameBoostPreset {
            id: "discord".into(),
            name: "Discord Voice".into(),
            processes: vec![
                "Discord.exe".into(),
                "Discord".into(),
                "DiscordPTB.exe".into(),
                "DiscordCanary.exe".into(),
            ],
            bypass_domains: vec![
                "discord.gg".into(),
                "discord.media".into(),
                "discord.com".into(),
                "discordapp.com".into(),
                "discordapp.net".into(),
            ],
        },
    ]
}

impl GameBoostConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (field, val) in [
            ("active_preset_id", self.active_preset_id.as_str()),
            ("region", self.region.as_str()),
            ("exit_region", self.exit_region.as_str()),
            ("entry_mode", self.entry_mode.as_str()),
            ("fec_policy", self.fec_policy.as_str()),
        ] {
            reject_boundary_ws_or_control(field, val)?;
        }
        for (field, opt) in [
            ("primary_entry_id", self.primary_entry_id.as_deref()),
            ("backup_entry_id", self.backup_entry_id.as_deref()),
            ("exit_node_id", self.exit_node_id.as_deref()),
            ("target_proxy", self.target_proxy.as_deref()),
            ("udp_probe_target", self.udp_probe_target.as_deref()),
            ("stun_server", self.stun_server.as_deref()),
        ] {
            if let Some(s) = opt {
                reject_boundary_ws_or_control(field, s)?;
            }
        }
        for preset in &self.presets {
            reject_boundary_ws_or_control("presets.id", &preset.id)?;
            reject_boundary_ws_or_control("presets.name", &preset.name)?;
            for p in &preset.processes {
                reject_boundary_ws_or_control("presets.processes", p)?;
            }
            for d in &preset.bypass_domains {
                reject_boundary_ws_or_control("presets.bypass_domains", d)?;
            }
        }

        let preset_id = self.active_preset_id.to_ascii_lowercase();
        let valid_preset = preset_id == "custom"
            || builtin_game_boost_presets()
                .iter()
                .any(|p| p.id == preset_id);
        if !valid_preset {
            return Err(format!("unknown game boost preset `{preset_id}`"));
        }
        let region = self.region.to_ascii_lowercase();
        if !matches!(
            region.as_str(),
            "auto" | "hk" | "jp" | "sg" | "us_west" | "eu"
        ) {
            return Err(format!("invalid game boost region `{}`", self.region));
        }
        let exit_region = self.exit_region.to_ascii_lowercase();
        if !exit_region.is_empty()
            && !matches!(
                exit_region.as_str(),
                "auto" | "hk" | "jp" | "sg" | "us_west" | "eu"
            )
        {
            return Err(format!("invalid game boost exit_region `{}`", self.exit_region));
        }
        let entry_mode = self.entry_mode.to_ascii_lowercase();
        if !matches!(entry_mode.as_str(), "auto" | "manual") {
            return Err(format!(
                "invalid game boost entry_mode `{}` (expected auto|manual)",
                self.entry_mode
            ));
        }
        if let Some(p) = self.primary_entry_id.as_deref()
            && !is_valid_strict_node_id(p)
        {
            return Err(format!("invalid primary_entry_id `{p}`"));
        }
        if let Some(b) = self.backup_entry_id.as_deref()
            && !is_valid_strict_node_id(b)
        {
            return Err(format!("invalid backup_entry_id `{b}`"));
        }
        if entry_mode == "manual"
            && let (Some(p), Some(b)) = (
                self.primary_entry_id.as_deref(),
                self.backup_entry_id.as_deref(),
            )
            && !p.is_empty()
            && p.eq_ignore_ascii_case(b)
        {
            return Err("backup_entry_id must differ from primary_entry_id".into());
        }
        if let Some(ex) = self.exit_node_id.as_deref()
            && !is_valid_strict_node_id(ex)
        {
            return Err(format!("invalid exit_node_id `{ex}`"));
        }
        if let Some(tp) = self.target_proxy.as_deref().filter(|s| !s.is_empty()) {
            if tp.len() > MAX_ACTION_LEN
                || tp
                    .chars()
                    .any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r' | '\0'))
            {
                return Err(format!("invalid target_proxy `{tp}`"));
            }
        }
        let policy = self.fec_policy.to_ascii_lowercase();
        if !policy.is_empty()
            && !matches!(
                policy.as_str(),
                "adaptive"
                    | "auto"
                    | "rs_parity"
                    | "xor_parity"
                    | "dual_path_race"
                    | "dual_duplicate"
                    | "staggered_burst"
                    | "off"
            )
        {
            return Err(format!("invalid game boost fec_policy `{}`", self.fec_policy));
        }
        if !(2..=8).contains(&self.rs_k) {
            return Err(format!("rs_k must be in 2..=8, got {}", self.rs_k));
        }
        if !(1..=4).contains(&self.rs_r) {
            return Err(format!("rs_r must be in 1..=4, got {}", self.rs_r));
        }
        if !(2..=8).contains(&self.xor_k) {
            return Err(format!("xor_k must be in 2..=8, got {}", self.xor_k));
        }
        if self.stagger_ms == 0 || self.stagger_ms > 50 {
            return Err(format!(
                "stagger_ms must be in 1..=50 ms, got {}",
                self.stagger_ms
            ));
        }
        self.fec_mode.validate()?;
        for (label, opt) in [
            ("udp_probe_target", self.udp_probe_target.as_deref()),
            ("stun_server", self.stun_server.as_deref()),
        ] {
            if let Some(raw) = opt.filter(|s| !s.is_empty()) {
                if raw.len() > 256
                    || raw
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ',' | '\0'))
                {
                    return Err(format!("invalid {label} `{raw}`"));
                }
            }
        }
        if self.custom_processes.len() > 64 {
            return Err("custom_processes exceeds maximum of 64 entries".into());
        }
        for p in &self.custom_processes {
            reject_boundary_ws_or_control("custom_processes", p)?;
            if p.is_empty()
                || p.len() > MAX_PROCESS_NAME_LEN
                || p.chars()
                    .any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r' | '/' | '\\' | '\0'))
            {
                return Err(format!("invalid custom process `{p}`"));
            }
        }
        if self.custom_cidrs.len() > 64 {
            return Err("custom_cidrs exceeds maximum of 64 entries".into());
        }
        for cidr in &self.custom_cidrs {
            reject_boundary_ws_or_control("custom_cidrs", cidr)?;
            if crate::route_planner::canonicalize_cidr(cidr).is_none() {
                return Err(format!("invalid custom CIDR `{cidr}`"));
            }
        }
        Ok(())
    }

    pub fn normalize(mut self) -> Self {
        self.active_preset_id = self.active_preset_id.trim().to_ascii_lowercase();
        let reg = self.region.trim().to_ascii_lowercase();
        let ex_reg = self.exit_region.trim().to_ascii_lowercase();
        let eff_reg = if !ex_reg.is_empty() && (ex_reg != "auto" || reg == "auto" || reg.is_empty())
        {
            ex_reg
        } else if !reg.is_empty() {
            reg
        } else {
            default_game_region()
        };
        self.region = eff_reg.clone();
        self.exit_region = eff_reg;

        self.entry_mode = self.entry_mode.trim().to_ascii_lowercase();
        if self.entry_mode != "manual" {
            self.entry_mode = "auto".to_string();
        }
        self.primary_entry_id = clean_opt_string(self.primary_entry_id);
        self.backup_entry_id = clean_opt_string(self.backup_entry_id);
        self.exit_node_id = clean_opt_string(self.exit_node_id);
        self.target_proxy = clean_opt_string(self.target_proxy);

        let raw_pol = self.fec_policy.trim().to_ascii_lowercase();
        self.fec_policy = match raw_pol.as_str() {
            "" => match self.fec_mode {
                GameBoostFecMode::Off => "off".to_string(),
                GameBoostFecMode::Adaptive => "adaptive".to_string(),
                GameBoostFecMode::DualDuplicate => "dual_path_race".to_string(),
                GameBoostFecMode::XorParity { .. } => "xor_parity".to_string(),
                GameBoostFecMode::RsParity { .. } => "rs_parity".to_string(),
                GameBoostFecMode::StaggeredBurst { .. } => "staggered_burst".to_string(),
            },
            "auto" => "adaptive".to_string(),
            "dual_duplicate" => "dual_path_race".to_string(),
            other => other.to_string(),
        };
        self.native_game_tproxy_port = self.native_game_tproxy_port.filter(|&p| p > 0);
        self.udp_probe_target = clean_opt_string(self.udp_probe_target);
        self.stun_server = clean_opt_string(self.stun_server);

        self.custom_processes = self
            .custom_processes
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.custom_cidrs = self
            .custom_cidrs
            .into_iter()
            .filter_map(|c| crate::route_planner::canonicalize_cidr(&c).map(|(canon, _)| canon))
            .collect();
        self.presets = builtin_game_boost_presets();
        self
    }

    /// Resolve effective Mihomo proxy/group target for game traffic.
    pub fn effective_target(&self) -> String {
        if let Some(tp) = self
            .target_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return tp.to_string();
        }
        if let Some(ex) = self
            .exit_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ex.to_string();
        }
        let eff_region = if !self.exit_region.trim().is_empty()
            && !self.exit_region.trim().eq_ignore_ascii_case("auto")
        {
            self.exit_region.trim().to_ascii_lowercase()
        } else {
            self.region.trim().to_ascii_lowercase()
        };
        match eff_region.as_str() {
            "hk" => "🇭🇰 香港节点".to_string(),
            "jp" => "🇯🇵 日本节点".to_string(),
            "sg" => "🇸🇬 狮城节点".to_string(),
            "us_west" => "🇺🇸 美国节点".to_string(),
            "eu" => "🇪🇺 欧洲节点".to_string(),
            _ => "🚀 节点选择".to_string(),
        }
    }

    /// Compile high-priority `PROCESS-NAME` + `IP-CIDR`/`IP-CIDR6` Mihomo rules when enabled.
    pub fn compile_mihomo_rules(&self) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let target = self.effective_target();
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();

        if let Some(preset) = builtin_game_boost_presets()
            .into_iter()
            .find(|p| p.id.eq_ignore_ascii_case(&self.active_preset_id))
        {
            for proc_name in preset.processes {
                let line = format!("PROCESS-NAME,{proc_name},{target}");
                if seen.insert(line.clone()) {
                    out.push(line);
                }
            }
        }
        for proc_name in &self.custom_processes {
            let line = format!("PROCESS-NAME,{},{target}", proc_name.trim());
            if seen.insert(line.clone()) {
                out.push(line);
            }
        }
        for cidr in &self.custom_cidrs {
            if let Some((canon, is_v6)) = crate::route_planner::canonicalize_cidr(cidr) {
                let kind = if is_v6 { "IP-CIDR6" } else { "IP-CIDR" };
                let line = format!("{kind},{canon},{target},no-resolve");
                if seen.insert(line.clone()) {
                    out.push(line);
                }
            }
        }
        out
    }

    /// Compile `dns.fake-ip-filter` patterns (`+.<domain>`) when enabled and `bypass_fake_ip == true`
    /// so anti-cheat & game clients receive real IP addresses instead of `198.18.x.x`.
    pub fn compile_fake_ip_filters(&self) -> Vec<String> {
        if !self.enabled || !self.bypass_fake_ip {
            return Vec::new();
        }
        let Some(preset) = builtin_game_boost_presets()
            .into_iter()
            .find(|p| p.id.eq_ignore_ascii_case(&self.active_preset_id))
        else {
            return Vec::new();
        };
        preset
            .bypass_domains
            .into_iter()
            .map(|d| format!("+.{}", d.trim().trim_start_matches("+.")))
            .collect()
    }
}

/// Compute mean RTT, RFC-3550-style mean consecutive jitter, and packet loss % from bounded samples.
pub fn summarize_rtt_samples(samples: &[Option<f64>]) -> (Option<f64>, Option<f64>, f64) {
    if samples.is_empty() {
        return (None, None, 0.0);
    }
    let total = samples.len();
    let ok: Vec<f64> = samples
        .iter()
        .copied()
        .flatten()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    let lost = total.saturating_sub(ok.len());
    let loss_pct = ((lost as f64) * 100.0) / (total as f64);
    if ok.is_empty() {
        return (None, None, (loss_pct * 10.0).round() / 10.0);
    }
    let mean = ok.iter().sum::<f64>() / (ok.len() as f64);
    let jitter = if ok.len() >= 2 {
        let sum_diff: f64 = ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        Some(((sum_diff / ((ok.len() - 1) as f64)) * 10.0).round() / 10.0)
    } else {
        Some(0.0)
    };
    (
        Some((mean * 10.0).round() / 10.0),
        jitter,
        (loss_pct * 10.0).round() / 10.0,
    )
}

fn default_game_preset_id() -> String {
    "cs2".to_string()
}

fn default_game_region() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceVpnCommandEnvelope {
    pub command_id: String,
    pub device_id: String,
    #[serde(default)]
    pub actor_id: String,
    pub operation: DeviceVpnOperation,
    pub expected_revision: u64,
    #[serde(default = "default_revision_epoch")]
    pub revision_epoch: u64,
    #[serde(default)]
    pub expires_at_ms: u64,
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceVpnCommandResponse {
    pub ok: bool,
    pub revision: u64,
    pub revision_epoch: u64,
    pub conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub snapshot: serde_json::Value,
}

const fn default_true() -> bool {
    true
}

const fn default_revision_epoch() -> u64 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_deterministic_process_name_rules_and_rejects_injection() {
        let valid = VpnAppRulesPayload {
            rules: vec![
                VpnAppRule {
                    id: "r1".into(),
                    process_name: "WeChat.exe".into(),
                    display_name: "WeChat".into(),
                    action: "DIRECT".into(),
                    enabled: true,
                },
                VpnAppRule {
                    id: "r2".into(),
                    process_name: "curl".into(),
                    display_name: "".into(),
                    action: "PROXY".into(),
                    enabled: false,
                },
            ],
        };
        valid.validate().unwrap();
        let norm = valid.normalize();
        assert_eq!(norm.rules[1].display_name, "curl");
        assert_eq!(
            norm.compile_mihomo_rules(),
            vec!["PROCESS-NAME,WeChat.exe,DIRECT".to_string()]
        );

        let injected = VpnAppRulesPayload {
            rules: vec![VpnAppRule {
                id: "bad".into(),
                process_name: "WeChat.exe,DIRECT\nexternal-controller: 0.0.0.0:9090".into(),
                display_name: "bad".into(),
                action: "DIRECT".into(),
                enabled: true,
            }],
        };
        assert!(injected.validate().is_err());
    }

    #[test]
    fn game_boost_sota_strict_deserialization_legacy_compat_and_exit_clearing() {
        // 1. Full SOTA dual-selector + RS(4,2) roundtrip
        let sota_json = serde_json::json!({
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
        let sota: GameBoostConfig = serde_json::from_value(sota_json).unwrap();
        sota.validate().unwrap();
        let sota = sota.normalize();
        assert_eq!(sota.entry_mode, "manual");
        assert_eq!(sota.primary_entry_id.as_deref(), Some("po0-gz"));
        assert_eq!(sota.backup_entry_id.as_deref(), Some("tencent-sh"));
        assert_eq!(sota.exit_region, "jp");
        assert_eq!(sota.region, "jp");
        assert_eq!(sota.exit_node_id.as_deref(), Some("jp-tokyo-01"));
        assert_eq!(sota.fec_policy, "rs_parity");
        assert_eq!(sota.fec_mode, GameBoostFecMode::RsParity { k: 4, r: 2 });

        // 2. Legacy payload with region, fec_mode, and target_proxy containing `/` MUST survive cleanly!
        let legacy_json = serde_json::json!({
            "enabled": true,
            "active_preset_id": "cs2",
            "region": "hk",
            "target_proxy": "🇭🇰 HK/IPLC-01",
            "fec_mode": { "mode": "xor_parity", "group_size": 6 }
        });
        let legacy: GameBoostConfig = serde_json::from_value(legacy_json).unwrap();
        legacy.validate().unwrap();
        let legacy = legacy.normalize();
        assert_eq!(legacy.region, "hk");
        assert_eq!(legacy.exit_region, "hk");
        assert_eq!(legacy.fec_policy, "xor_parity");
        assert_eq!(legacy.xor_k, 6);
        assert_eq!(legacy.fec_mode, GameBoostFecMode::XorParity { group_size: 6 });
        assert_eq!(legacy.target_proxy.as_deref(), Some("🇭🇰 HK/IPLC-01"));
        assert_eq!(legacy.exit_node_id, None);
        assert_eq!(legacy.effective_target(), "🇭🇰 HK/IPLC-01");

        // 3. Clearing exit_node_id + target_proxy genuinely clears BOTH
        let cleared: GameBoostConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "exit_region": "sg",
            "exit_node_id": null,
            "target_proxy": null
        }))
        .unwrap();
        cleared.validate().unwrap();
        assert_eq!(cleared.exit_node_id, None);
        assert_eq!(cleared.target_proxy, None);

        // 4. Strict typing rejects wrong-typed fields (P1-09)
        assert!(serde_json::from_value::<GameBoostConfig>(serde_json::json!({
            "enabled": "true"
        })).is_err());
        assert!(serde_json::from_value::<GameBoostConfig>(serde_json::json!({
            "rs_k": -1
        })).is_err());
        assert!(serde_json::from_value::<GameBoostConfig>(serde_json::json!({
            "custom_processes": ["cs2.exe", 123]
        })).is_err());
        assert!(serde_json::from_value::<GameBoostConfig>(serde_json::json!({
            "fec_mode": "off"
        })).is_err());

        // 5. Strict validation rejects invalid node IDs, duplicate manual entries, bad RS params
        let bad_node: GameBoostConfig = serde_json::from_value(serde_json::json!({
            "primary_entry_id": "bad/node"
        }))
        .unwrap();
        assert!(bad_node.validate().is_err());

        let dup_manual: GameBoostConfig = serde_json::from_value(serde_json::json!({
            "entry_mode": "manual",
            "primary_entry_id": "po0-gz",
            "backup_entry_id": "po0-gz"
        }))
        .unwrap();
        assert!(dup_manual.validate().is_err());

        // 6. P1-09: Reject explicit JSON nulls on all non-nullable fields
        for bad_null in [
            serde_json::json!({ "enabled": null }),
            serde_json::json!({ "standalone_without_vpn": null }),
            serde_json::json!({ "rs_k": null }),
            serde_json::json!({ "rs_r": null }),
            serde_json::json!({ "xor_k": null }),
            serde_json::json!({ "xor_group_size": null }),
            serde_json::json!({ "stagger_ms": null }),
            serde_json::json!({ "dual_path_enabled": null }),
            serde_json::json!({ "pin_during_match": null }),
            serde_json::json!({ "udp_passthrough": null }),
            serde_json::json!({ "bypass_fake_ip": null }),
            serde_json::json!({ "fec_policy": null }),
            serde_json::json!({ "fec_mode": null }),
            serde_json::json!({ "region": null }),
            serde_json::json!({ "exit_region": null }),
            serde_json::json!({ "entry_mode": null }),
            serde_json::json!({ "active_preset_id": null }),
            serde_json::json!({ "custom_processes": null }),
            serde_json::json!({ "custom_cidrs": null }),
            serde_json::json!({ "presets": null }),
        ] {
            assert!(
                serde_json::from_value::<GameBoostConfig>(bad_null.clone()).is_err(),
                "explicit null must be rejected for non-nullable field: {bad_null}"
            );
        }

        // 7. P1-09: Reject leading/trailing whitespace and ASCII control characters BEFORE normalizing
        for bad_ws in [
            serde_json::json!({ "primary_entry_id": " po0-gz" }),
            serde_json::json!({ "primary_entry_id": "po0-gz\n" }),
            serde_json::json!({ "backup_entry_id": "tencent-sh " }),
            serde_json::json!({ "exit_node_id": "jp-tokyo-01\t" }),
            serde_json::json!({ "exit_node_id": "   " }),
            serde_json::json!({ "target_proxy": "HK/Gaming-01\r" }),
            serde_json::json!({ "region": " jp " }),
            serde_json::json!({ "fec_policy": "rs_parity\n" }),
            serde_json::json!({ "custom_processes": [" cs2.exe"] }),
            serde_json::json!({ "custom_processes": ["cs2.exe\u{0000}"] }),
            serde_json::json!({ "custom_cidrs": ["162.249.72.0/21 "] }),
            serde_json::json!({ "presets": [{ "id": " cs2", "name": "CS2", "processes": ["cs2.exe"] }] }),
        ] {
            assert!(
                serde_json::from_value::<GameBoostConfig>(bad_ws.clone()).is_err(),
                "boundary whitespace / control chars must be rejected: {bad_ws}"
            );
        }

        // 8. P1-10: Legacy fec_mode RS / XOR / Stagger params survive round-trip without reverting to 4/2
        let legacy_rs: GameBoostConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "fec_mode": { "mode": "rs_parity", "k": 6, "r": 3 }
        }))
        .unwrap();
        legacy_rs.validate().unwrap();
        assert_eq!(legacy_rs.fec_policy, "rs_parity");
        assert_eq!(legacy_rs.rs_k, 6);
        assert_eq!(legacy_rs.rs_r, 3);
        assert_eq!(legacy_rs.fec_mode, GameBoostFecMode::RsParity { k: 6, r: 3 });
        let roundtripped: GameBoostConfig =
            serde_json::from_str(&serde_json::to_string(&legacy_rs).unwrap()).unwrap();
        assert_eq!(roundtripped.rs_k, 6);
        assert_eq!(roundtripped.rs_r, 3);
        assert_eq!(roundtripped.fec_mode, GameBoostFecMode::RsParity { k: 6, r: 3 });

        let legacy_stagger: GameBoostConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "fec_mode": { "mode": "staggered_burst", "stagger_ms": 12 }
        }))
        .unwrap();
        legacy_stagger.validate().unwrap();
        assert_eq!(legacy_stagger.fec_policy, "staggered_burst");
        assert_eq!(legacy_stagger.stagger_ms, 12);
        assert_eq!(
            legacy_stagger.fec_mode,
            GameBoostFecMode::StaggeredBurst { stagger_ms: 12 }
        );

        // Explicit rs_k/rs_r override stale fec_mode params consistently
        let explicit_override: GameBoostConfig = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "fec_policy": "rs_parity",
            "rs_k": 5,
            "rs_r": 1,
            "fec_mode": { "mode": "rs_parity", "k": 4, "r": 2 }
        }))
        .unwrap();
        explicit_override.validate().unwrap();
        assert_eq!(explicit_override.rs_k, 5);
        assert_eq!(explicit_override.rs_r, 1);
        assert_eq!(
            explicit_override.fec_mode,
            GameBoostFecMode::RsParity { k: 5, r: 1 }
        );

        // 9. P1-10: Explicitly clearing `exit_node_id` (`null` or `""`) clears BOTH `exit_node_id` AND stale `target_proxy`!
        for cleared_payload in [
            serde_json::json!({
                "enabled": true,
                "exit_region": "sg",
                "exit_node_id": null,
                "target_proxy": "HK/Gaming-01"
            }),
            serde_json::json!({
                "enabled": true,
                "exit_region": "sg",
                "exit_node_id": "",
                "target_proxy": "jp-tokyo-01"
            }),
        ] {
            let cleared_both: GameBoostConfig = serde_json::from_value(cleared_payload).unwrap();
            cleared_both.validate().unwrap();
            assert_eq!(cleared_both.exit_node_id, None);
            assert_eq!(cleared_both.target_proxy, None);
            assert_eq!(cleared_both.effective_target(), "🇸🇬 狮城节点");
        }

        // Legacy target_proxy with `/` survives serialize -> deserialize round-trip cleanly when exit_node_id is omitted
        let slash_rt: GameBoostConfig =
            serde_json::from_str(&serde_json::to_string(&legacy).unwrap()).unwrap();
        assert_eq!(slash_rt.exit_node_id, None);
        assert_eq!(slash_rt.target_proxy.as_deref(), Some("🇭🇰 HK/IPLC-01"));
    }

    #[test]
    fn canonical_22_game_boost_presets_and_custom_validate_cleanly() {
        let presets = builtin_game_boost_presets();
        let expected_ids = [
            "cs2",
            "valorant",
            "apex",
            "pubg",
            "delta_force",
            "cod",
            "overwatch",
            "tarkov",
            "r6s",
            "lol",
            "dota2",
            "naraka",
            "marvel_rivals",
            "mhwilds",
            "helldivers2",
            "poe2",
            "gta_online",
            "minecraft",
            "steam",
            "epic",
            "battlenet",
            "discord",
        ];
        assert_eq!(presets.len(), expected_ids.len());
        let actual_ids: Vec<&str> = presets.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(actual_ids, expected_ids);

        let mut seen = std::collections::HashSet::new();
        for preset in &presets {
            assert!(seen.insert(preset.id.as_str()), "duplicate preset id {}", preset.id);
            assert!(!preset.name.is_empty());
            assert!(!preset.processes.is_empty(), "preset {} has no processes", preset.id);
            assert!(
                !preset.bypass_domains.is_empty(),
                "preset {} has no bypass_domains",
                preset.id
            );
            for proc_name in &preset.processes {
                assert!(
                    !proc_name.is_empty()
                        && proc_name == proc_name.trim()
                        && !proc_name
                            .chars()
                            .any(|c| c.is_control() || matches!(c, ',' | '\n' | '\r' | '/' | '\\' | '\0')),
                    "invalid process `{proc_name}` in preset {}",
                    preset.id
                );
            }
            for domain in &preset.bypass_domains {
                assert!(
                    !domain.is_empty()
                        && domain == domain.trim()
                        && !domain.chars().any(|c| c.is_control() || c.is_whitespace())
                        && domain != "steamcontent.com"
                        && domain != "blz-contentstack.com"
                        && domain != "riotcdn.net",
                    "invalid or bulk-CDN bypass_domain `{domain}` in preset {}",
                    preset.id
                );
            }

            let cfg = GameBoostConfig {
                enabled: true,
                active_preset_id: preset.id.clone(),
                ..Default::default()
            };
            cfg.validate()
                .unwrap_or_else(|e| panic!("preset {} failed validate(): {e}", preset.id));
            assert!(
                !cfg.compile_mihomo_rules().is_empty(),
                "preset {} compiled zero rules",
                preset.id
            );
            assert!(
                !cfg.compile_fake_ip_filters().is_empty(),
                "preset {} compiled zero fake-ip filters",
                preset.id
            );
        }

        // `custom` preset is accepted cleanly with empty built-in processes/bypass_domains
        let custom = GameBoostConfig {
            enabled: true,
            active_preset_id: "custom".into(),
            custom_processes: vec!["MyGame.exe".into()],
            custom_cidrs: vec!["203.0.113.0/24".into()],
            ..Default::default()
        };
        custom.validate().unwrap();
        assert!(custom.compile_fake_ip_filters().is_empty());
        assert_eq!(
            custom.compile_mihomo_rules(),
            vec![
                "PROCESS-NAME,MyGame.exe,🚀 节点选择".to_string(),
                "IP-CIDR,203.0.113.0/24,🚀 节点选择,no-resolve".to_string(),
            ]
        );
    }
}
