// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! SSH v2 wire DTOs (`meshharbor-pty@v2`, frame tags `0x60..=0x66`) and CLI
//! flag parsers for `--ttl`, `--carrier`, `--stale`, and `signal`.

use anyhow::{Result, bail};
use meshharbor_node_core::pty_resume::{
    PersistStatus, ReplayKind, SessionId,
    v2::types::{
        CarrierKind, PersistenceClass, SessionMetadataV2, SessionTtl, SessionWarning,
    },
};
use serde::{Deserialize, Serialize};

/// Wire frame type tags for `meshharbor-pty@v2` (matching `meshharbord::ssh_persist::v2_proto`).
pub const WIRE_V2_OPEN: u8 = 0x60;
pub const WIRE_V2_OPENED: u8 = 0x61;
pub const WIRE_V2_ATTACH: u8 = 0x62;
pub const WIRE_V2_ATTACHED: u8 = 0x63;
pub const WIRE_V2_META_UPDATE: u8 = 0x64;
pub const WIRE_V2_MGMT_REQ: u8 = 0x65;
pub const WIRE_V2_MGMT_RESP: u8 = 0x66;

/// Target B -> Client A reply to `WIRE_V2_OPEN`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenedV2 {
    pub session_id: SessionId,
    pub resume_secret: [u8; 32],
    pub persist: PersistStatus,
    pub meta: SessionMetadataV2,
    pub epoch: u64,
    pub ring_bytes: u32,
    #[serde(default)]
    pub detached_count_on_host: usize,
    #[serde(default)]
    pub warnings: Vec<SessionWarning>,
    /// Stable 128-bit controller candidate ID bound by the server during v2 `Open`
    /// so make-before-break reconnects reuse the exact same owner identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<[u8; 16]>,
}

/// Target B -> Client A reply to `WIRE_V2_ATTACH`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachedV2 {
    pub server_proof: [u8; 32],
    pub replay: ReplayKind,
    /// Absolute stdout cursor from which subsequent `Data` frames begin.
    pub replay_base_seq: u64,
    pub gap_bytes: u64,
    pub c2s_acked: u64,
    pub epoch: u64,
    pub meta: SessionMetadataV2,
    #[serde(default)]
    pub warnings: Vec<SessionWarning>,
}

fn serialize_opt_name_as_str<S: serde::Serializer>(
    val: &Option<String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(val.as_deref().unwrap_or(""))
}

/// Non-attaching management request over `meshharbor-pty@v2` (`WIRE_V2_MGMT_REQ`).
///
/// Wire field names match `meshharbord::ssh_persist::v2_proto::MgmtRequestV2`
/// identically (`session_ref`, `include_exited`, `name`), while accepting legacy
/// aliases defensively on deserialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MgmtRequestV2 {
    List {
        #[serde(default, rename = "include_exited", alias = "include_ended")]
        include_ended: bool,
    },
    Inspect {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
    },
    Rename {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        #[serde(
            rename = "name",
            alias = "new_name",
            serialize_with = "serialize_opt_name_as_str"
        )]
        new_name: Option<String>,
    },
    Tag {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        tags: Vec<String>,
    },
    Untag {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        tags: Vec<String>,
    },
    SetTtl {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        ttl: SessionTtl,
    },
    Signal {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        signal: String,
    },
    Detach {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
    },
    Kill {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        #[serde(default)]
        force: bool,
    },
    Delete {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
    },
    Peek {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        #[serde(default = "default_peek_lines")]
        lines: usize,
    },
    Tail {
        #[serde(rename = "session_ref", alias = "session_id")]
        session_id: SessionId,
        #[serde(default = "default_tail_lines")]
        lines: usize,
    },
    Doctor,
}

fn default_peek_lines() -> usize {
    40
}

fn default_tail_lines() -> usize {
    100
}

fn default_true() -> bool {
    true
}

/// Wire helper accepting BOTH new daemon `HostDoctorInfo` (emitting both
/// `live_sessions` + `active_sessions` and `ring_bytes` + `total_ring_bytes`)
/// and older daemon/CLI payloads without `serde` duplicate-field conflicts.
#[derive(Deserialize)]
struct HostDoctorInfoWire {
    #[serde(default)]
    persistence_class: Option<PersistenceClass>,
    #[serde(default)]
    persistence: Option<PersistenceClass>,
    effective_ram_bytes: u64,
    #[serde(default)]
    available_ram_bytes: u64,
    #[serde(default)]
    active_sessions: Option<usize>,
    #[serde(default)]
    live_sessions: Option<usize>,
    #[serde(default)]
    detached_sessions: usize,
    #[serde(default)]
    total_ring_bytes: Option<u64>,
    #[serde(default)]
    ring_bytes: Option<u64>,
    #[serde(default = "default_true")]
    v2_supported: bool,
    #[serde(default)]
    systemd_kill_mode_ok: Option<bool>,
    #[serde(default)]
    warnings: Vec<SessionWarning>,
}

impl From<HostDoctorInfoWire> for HostDoctorInfo {
    fn from(w: HostDoctorInfoWire) -> Self {
        let persistence = w
            .persistence_class
            .or(w.persistence)
            .unwrap_or(PersistenceClass::SurvivesDaemonRestart);
        let active_sessions = w
            .active_sessions
            .or_else(|| w.live_sessions.map(|l| l.saturating_sub(w.detached_sessions)))
            .unwrap_or(0);
        let total_ring_bytes = w.total_ring_bytes.or(w.ring_bytes).unwrap_or(0);
        Self {
            persistence,
            effective_ram_bytes: w.effective_ram_bytes,
            available_ram_bytes: w.available_ram_bytes,
            active_sessions,
            detached_sessions: w.detached_sessions,
            total_ring_bytes,
            v2_supported: w.v2_supported,
            systemd_kill_mode_ok: w.systemd_kill_mode_ok,
            warnings: w.warnings,
        }
    }
}

/// Target host health and persistence capability snapshot (`mh ssh doctor`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "HostDoctorInfoWire")]
pub struct HostDoctorInfo {
    #[serde(rename = "persistence_class")]
    pub persistence: PersistenceClass,
    pub effective_ram_bytes: u64,
    pub available_ram_bytes: u64,
    pub active_sessions: usize,
    pub detached_sessions: usize,
    pub total_ring_bytes: u64,
    pub v2_supported: bool,
    pub systemd_kill_mode_ok: Option<bool>,
    pub warnings: Vec<SessionWarning>,
}

/// Target B -> Client A reply to `WIRE_V2_MGMT_REQ`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MgmtResponseV2 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionMetadataV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionMetadataV2>,
    #[serde(
        default,
        rename = "text",
        alias = "output",
        skip_serializing_if = "Option::is_none"
    )]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killed_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SessionWarning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctor: Option<HostDoctorInfo>,
}

/// Parse `--ttl <7d|24h|30m|600s|forever>` into `SessionTtl`.
pub fn parse_ttl_flag(raw: &str) -> Result<SessionTtl> {
    let t = raw.trim().to_ascii_lowercase();
    if t == "none" {
        return Ok(SessionTtl::Forever);
    }
    SessionTtl::parse(&t).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Parse a human duration (`7d`, `24h`, `30m`, `60s`, or raw seconds).
pub fn parse_duration_secs(raw: &str) -> Result<u64> {
    match SessionTtl::parse(raw) {
        Ok(SessionTtl::DurationSecs(secs)) => Ok(secs),
        Ok(SessionTtl::Forever) => bail!("expected a finite duration (e.g. `24h`, `7d`), got `{raw}`"),
        Err(e) => bail!("{e}"),
    }
}

/// Parse `--carrier <auto|quic|tcp|kwg|fabric|classic>` into `Option<CarrierKind>`
/// (`None` means automatic best-carrier selection).
pub fn parse_carrier_flag(raw: &str) -> Result<Option<CarrierKind>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(None),
        "quic" | "quic_v2" | "overlay-quic" => Ok(Some(CarrierKind::QuicV2)),
        "tcp" | "stream_v2_ssh" | "overlay-tcp" => Ok(Some(CarrierKind::StreamV2Ssh)),
        "kwg" | "kwg_fast_lane" => Ok(Some(CarrierKind::KwgFastLane)),
        "fabric" | "fabric_interactive" | "derp" => Ok(Some(CarrierKind::FabricInteractive)),
        "classic" | "classic_ssh" => Ok(Some(CarrierKind::ClassicSsh)),
        other => bail!("unknown carrier `{other}` (expected auto|quic|tcp|kwg)"),
    }
}

/// Canonicalize `mh ssh signal <ref> <INT|TERM|HUP|KILL>`.
pub fn parse_signal_flag(raw: &str) -> Result<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let norm = upper.strip_prefix("SIG").unwrap_or(&upper);
    match norm {
        "INT" | "TERM" | "HUP" | "KILL" | "QUIT" | "USR1" | "USR2" | "STOP" | "CONT" => {
            Ok(norm.to_string())
        }
        other => bail!(
            "unsupported signal `{other}` (expected INT, TERM, HUP, KILL, QUIT, USR1, USR2)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_carrier_and_signal_flag_parsers() {
        assert_eq!(parse_ttl_flag("7d").unwrap(), SessionTtl::DurationSecs(7 * 86_400));
        assert_eq!(parse_ttl_flag("24h").unwrap(), SessionTtl::DurationSecs(86_400));
        assert_eq!(parse_ttl_flag("forever").unwrap(), SessionTtl::Forever);
        assert!(parse_ttl_flag("0s").is_err());

        assert_eq!(parse_carrier_flag("auto").unwrap(), None);
        assert_eq!(parse_carrier_flag("quic").unwrap(), Some(CarrierKind::QuicV2));
        assert_eq!(parse_carrier_flag("tcp").unwrap(), Some(CarrierKind::StreamV2Ssh));
        assert_eq!(parse_carrier_flag("kwg").unwrap(), Some(CarrierKind::KwgFastLane));
        assert!(parse_carrier_flag("carrier-pigeon").is_err());

        assert_eq!(parse_signal_flag("sigterm").unwrap(), "TERM");
        assert_eq!(parse_signal_flag("INT").unwrap(), "INT");
        assert_eq!(parse_signal_flag("kill").unwrap(), "KILL");
        assert!(parse_signal_flag("FAKE").is_err());
    }

    #[test]
    fn mgmt_request_v2_serializes_daemon_wire_schema_for_all_13_variants() {
        let sid = SessionId::from_hex("0123456789abcdef0123456789abcdef").unwrap();
        let sid_hex = sid.to_hex();

        let cases: Vec<(MgmtRequestV2, serde_json::Value)> = vec![
            (
                MgmtRequestV2::List { include_ended: true },
                serde_json::json!({"op": "list", "include_exited": true}),
            ),
            (
                MgmtRequestV2::Inspect { session_id: sid },
                serde_json::json!({"op": "inspect", "session_ref": sid_hex}),
            ),
            (
                MgmtRequestV2::Rename {
                    session_id: sid,
                    new_name: Some("gpu-train".into()),
                },
                serde_json::json!({"op": "rename", "session_ref": sid_hex, "name": "gpu-train"}),
            ),
            (
                MgmtRequestV2::Tag {
                    session_id: sid,
                    tags: vec!["ml".into(), "prod".into()],
                },
                serde_json::json!({"op": "tag", "session_ref": sid_hex, "tags": ["ml", "prod"]}),
            ),
            (
                MgmtRequestV2::Untag {
                    session_id: sid,
                    tags: vec!["prod".into()],
                },
                serde_json::json!({"op": "untag", "session_ref": sid_hex, "tags": ["prod"]}),
            ),
            (
                MgmtRequestV2::SetTtl {
                    session_id: sid,
                    ttl: SessionTtl::Forever,
                },
                serde_json::json!({"op": "set_ttl", "session_ref": sid_hex, "ttl": {"kind": "forever"}}),
            ),
            (
                MgmtRequestV2::Signal {
                    session_id: sid,
                    signal: parse_signal_flag("sigterm").unwrap(),
                },
                serde_json::json!({"op": "signal", "session_ref": sid_hex, "signal": "TERM"}),
            ),
            (
                MgmtRequestV2::Detach { session_id: sid },
                serde_json::json!({"op": "detach", "session_ref": sid_hex}),
            ),
            (
                MgmtRequestV2::Kill {
                    session_id: sid,
                    force: true,
                },
                serde_json::json!({"op": "kill", "session_ref": sid_hex, "force": true}),
            ),
            (
                MgmtRequestV2::Delete { session_id: sid },
                serde_json::json!({"op": "delete", "session_ref": sid_hex}),
            ),
            (
                MgmtRequestV2::Peek {
                    session_id: sid,
                    lines: 50,
                },
                serde_json::json!({"op": "peek", "session_ref": sid_hex, "lines": 50}),
            ),
            (
                MgmtRequestV2::Tail {
                    session_id: sid,
                    lines: 120,
                },
                serde_json::json!({"op": "tail", "session_ref": sid_hex, "lines": 120}),
            ),
            (MgmtRequestV2::Doctor, serde_json::json!({"op": "doctor"})),
        ];

        assert_eq!(cases.len(), 13);
        for (req, expected_json) in cases {
            let actual = serde_json::to_value(&req).unwrap();
            assert_eq!(actual, expected_json, "wire mismatch for {req:?}");
            // Must roundtrip back cleanly into CLI MgmtRequestV2 too.
            let decoded: MgmtRequestV2 = serde_json::from_value(actual).unwrap();
            assert_eq!(serde_json::to_value(&decoded).unwrap(), expected_json);
        }
    }

    #[test]
    fn mgmt_response_v2_and_doctor_deserialize_daemon_wire_format() {
        let daemon_peek = serde_json::json!({
            "ok": true,
            "text": "hello world\n"
        });
        let resp: MgmtResponseV2 = serde_json::from_value(daemon_peek).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.output.as_deref(), Some("hello world\n"));

        let daemon_doctor = serde_json::json!({
            "ok": true,
            "doctor": {
                "os": "linux",
                "host_tier": "high",
                "effective_ram_bytes": 17179869184u64,
                "available_ram_bytes": 8589934592u64,
                "persistence_class": {"kind": "survives_daemon_restart"},
                "systemd_kill_mode_ok": true,
                "catalog_ok": true,
                "live_sessions": 3,
                "active_sessions": 1,
                "detached_sessions": 2,
                "ring_bytes": 4194304,
                "total_ring_bytes": 12582912u64,
                "mem_budget_bytes": 1073741824u64,
                "hard_caps_enabled": false,
                "v2_supported": true,
                "warnings": []
            }
        });
        let resp: MgmtResponseV2 = serde_json::from_value(daemon_doctor).unwrap();
        let doc = resp.doctor.expect("doctor present");
        assert!(doc.v2_supported);
        assert_eq!(doc.persistence, PersistenceClass::SurvivesDaemonRestart);
        assert_eq!(doc.active_sessions, 1);
        assert_eq!(doc.detached_sessions, 2);
        assert_eq!(doc.total_ring_bytes, 12_582_912);
        assert_eq!(doc.available_ram_bytes, 8_589_934_592);
    }
}
