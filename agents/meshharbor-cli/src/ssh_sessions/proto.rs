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
    pub detached_count_on_host: usize,
    #[serde(default)]
    pub warnings: Vec<SessionWarning>,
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

/// Non-attaching management request over `meshharbor-pty@v2` (`WIRE_V2_MGMT_REQ`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MgmtRequestV2 {
    List {
        #[serde(default)]
        include_ended: bool,
    },
    Inspect {
        session_id: SessionId,
    },
    Rename {
        session_id: SessionId,
        new_name: Option<String>,
    },
    Tag {
        session_id: SessionId,
        tags: Vec<String>,
    },
    Untag {
        session_id: SessionId,
        tags: Vec<String>,
    },
    SetTtl {
        session_id: SessionId,
        ttl: SessionTtl,
    },
    Signal {
        session_id: SessionId,
        signal: String,
    },
    Detach {
        session_id: SessionId,
    },
    Kill {
        session_id: SessionId,
        #[serde(default)]
        force: bool,
    },
    Delete {
        session_id: SessionId,
    },
    Peek {
        session_id: SessionId,
        #[serde(default = "default_peek_lines")]
        lines: usize,
    },
    Tail {
        session_id: SessionId,
        #[serde(default = "default_peek_lines")]
        lines: usize,
    },
    Doctor,
}

fn default_peek_lines() -> usize {
    40
}

/// Target host health and persistence capability snapshot (`mh ssh doctor`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDoctorInfo {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
}
