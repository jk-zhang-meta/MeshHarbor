// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Wire DTOs and frame tags for `meshharbor-pty@v2` (`0x60..=0x66`),
//! cleanly layered above `meshharbor-pty@v1` (`0x01..=0x50`) with full
//! backward compatibility for legacy v1 clients and hosts.

use meshharbor_node_core::pty_resume::{
    PersistStatus, ReplayKind, SessionId, SignalKind,
    v2::types::{AttachRole, HostTier, PersistenceClass, SessionMetadataV2, SessionTtl, SessionWarning},
};
use serde::{Deserialize, Serialize};

pub const WIRE_V2_OPEN: u8 = 0x60;
pub const WIRE_V2_OPENED: u8 = 0x61;
pub const WIRE_V2_ATTACH: u8 = 0x62;
pub const WIRE_V2_ATTACHED: u8 = 0x63;
pub const WIRE_V2_META_UPDATE: u8 = 0x64;
pub const WIRE_V2_MGMT_REQ: u8 = 0x65;
pub const WIRE_V2_MGMT_RESP: u8 = 0x66;

fn default_peek_lines() -> usize {
    40
}

fn default_tail_lines() -> usize {
    100
}

fn default_true() -> bool {
    true
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// Reply to `WIRE_V2_OPEN` (`OpenRequestV2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedV2 {
    pub session_id: SessionId,
    pub resume_secret: [u8; 32],
    pub persist: PersistStatus,
    pub meta: SessionMetadataV2,
    pub epoch: u64,
    pub ring_bytes: u32,
    #[serde(default)]
    pub detached_count_on_host: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SessionWarning>,
    /// Stable 128-bit controller candidate ID bound on `ssh-pty-host` during
    /// fresh v2 `Open` so make-before-break reconnects reuse the exact owner ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<[u8; 16]>,
}

/// Reply to `WIRE_V2_ATTACH` (`AttachRequestV2`) carrying absolute stream cursors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedV2 {
    pub server_proof: [u8; 32],
    pub replay: ReplayKind,
    /// Exact absolute stream offset at which replayed bytes (or snapshot) begin.
    pub replay_base_seq: u64,
    /// Current head offset of the host output ring.
    pub s2c_head: u64,
    pub gap_bytes: u64,
    /// Strictly post-write confirmed c2s byte offset (`written_offset`).
    pub c2s_acked: u64,
    pub epoch: u64,
    pub role: AttachRole,
    pub meta: SessionMetadataV2,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SessionWarning>,
}

/// Non-attaching target management RPC request over `meshharbor-pty@v2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MgmtRequestV2 {
    List {
        #[serde(default, alias = "include_ended")]
        include_exited: bool,
    },
    Inspect {
        #[serde(alias = "session_id")]
        session_ref: String,
    },
    Rename {
        #[serde(alias = "session_id")]
        session_ref: String,
        #[serde(default, alias = "new_name", deserialize_with = "deserialize_null_default")]
        name: String,
    },
    Tag {
        #[serde(alias = "session_id")]
        session_ref: String,
        tags: Vec<String>,
    },
    Untag {
        #[serde(alias = "session_id")]
        session_ref: String,
        tags: Vec<String>,
    },
    SetTtl {
        #[serde(alias = "session_id")]
        session_ref: String,
        ttl: SessionTtl,
    },
    Signal {
        #[serde(alias = "session_id")]
        session_ref: String,
        signal: SignalKind,
    },
    Detach {
        #[serde(alias = "session_id")]
        session_ref: String,
    },
    Kill {
        #[serde(alias = "session_id")]
        session_ref: String,
        #[serde(default)]
        force: bool,
    },
    Delete {
        #[serde(alias = "session_id")]
        session_ref: String,
    },
    Peek {
        #[serde(alias = "session_id")]
        session_ref: String,
        #[serde(default = "default_peek_lines")]
        lines: usize,
    },
    Tail {
        #[serde(alias = "session_id")]
        session_ref: String,
        #[serde(default = "default_tail_lines")]
        lines: usize,
    },
    Doctor,
}

/// Host persistence & resource health diagnostics returned by `MgmtRequestV2::Doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDoctorInfo {
    pub os: String,
    pub host_tier: HostTier,
    pub effective_ram_bytes: u64,
    #[serde(default)]
    pub available_ram_bytes: u64,
    pub persistence_class: PersistenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_kill_mode_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launchd_abandon_pg_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_breakaway_supported: Option<bool>,
    pub catalog_ok: bool,
    pub live_sessions: usize,
    #[serde(default)]
    pub active_sessions: usize,
    pub detached_sessions: usize,
    pub ring_bytes: usize,
    #[serde(default)]
    pub total_ring_bytes: u64,
    pub mem_budget_bytes: u64,
    pub hard_caps_enabled: bool,
    #[serde(default = "default_true")]
    pub v2_supported: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SessionWarning>,
}

/// Authoritative ownership snapshot for a single server-minted SSH grant on
/// this device (`BUG-01` / Codex R1 #1, #10).
///
/// A grant is authoritatively complete ONLY when all four fields indicate no
/// remaining work: `!grant_pending && !transport_open && !pending_open && live_durable_ptys == 0`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantOwnershipStatusV2 {
    pub grant_pending: bool,
    pub transport_open: bool,
    pub pending_open: bool,
    pub live_durable_ptys: usize,
}

impl GrantOwnershipStatusV2 {
    pub fn is_complete(&self) -> bool {
        !self.grant_pending
            && !self.transport_open
            && !self.pending_open
            && self.live_durable_ptys == 0
    }
}

/// Reply envelope for `MgmtRequestV2`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MgmtResponseV2 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionMetadataV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionMetadataV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SessionWarning>,
    #[serde(default, alias = "output", skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killed_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctor: Option<HostDoctorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_status: Option<GrantOwnershipStatusV2>,
}

impl MgmtResponseV2 {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_mgmt_request_v2_roundtrips_all_13_cli_wire_variants_and_legacy_aliases() {
        let sid = "0123456789abcdef0123456789abcdef";

        let canonical_cases: Vec<(serde_json::Value, MgmtRequestV2)> = vec![
            (
                serde_json::json!({"op": "list", "include_exited": true}),
                MgmtRequestV2::List { include_exited: true },
            ),
            (
                serde_json::json!({"op": "inspect", "session_ref": sid}),
                MgmtRequestV2::Inspect {
                    session_ref: sid.into(),
                },
            ),
            (
                serde_json::json!({"op": "rename", "session_ref": sid, "name": "gpu-train"}),
                MgmtRequestV2::Rename {
                    session_ref: sid.into(),
                    name: "gpu-train".into(),
                },
            ),
            (
                serde_json::json!({"op": "tag", "session_ref": sid, "tags": ["ml", "prod"]}),
                MgmtRequestV2::Tag {
                    session_ref: sid.into(),
                    tags: vec!["ml".into(), "prod".into()],
                },
            ),
            (
                serde_json::json!({"op": "untag", "session_ref": sid, "tags": ["prod"]}),
                MgmtRequestV2::Untag {
                    session_ref: sid.into(),
                    tags: vec!["prod".into()],
                },
            ),
            (
                serde_json::json!({"op": "set_ttl", "session_ref": sid, "ttl": {"kind": "forever"}}),
                MgmtRequestV2::SetTtl {
                    session_ref: sid.into(),
                    ttl: SessionTtl::Forever,
                },
            ),
            (
                serde_json::json!({"op": "signal", "session_ref": sid, "signal": "TERM"}),
                MgmtRequestV2::Signal {
                    session_ref: sid.into(),
                    signal: SignalKind::Term,
                },
            ),
            (
                serde_json::json!({"op": "detach", "session_ref": sid}),
                MgmtRequestV2::Detach {
                    session_ref: sid.into(),
                },
            ),
            (
                serde_json::json!({"op": "kill", "session_ref": sid, "force": true}),
                MgmtRequestV2::Kill {
                    session_ref: sid.into(),
                    force: true,
                },
            ),
            (
                serde_json::json!({"op": "delete", "session_ref": sid}),
                MgmtRequestV2::Delete {
                    session_ref: sid.into(),
                },
            ),
            (
                serde_json::json!({"op": "peek", "session_ref": sid, "lines": 50}),
                MgmtRequestV2::Peek {
                    session_ref: sid.into(),
                    lines: 50,
                },
            ),
            (
                serde_json::json!({"op": "tail", "session_ref": sid, "lines": 120}),
                MgmtRequestV2::Tail {
                    session_ref: sid.into(),
                    lines: 120,
                },
            ),
            (serde_json::json!({"op": "doctor"}), MgmtRequestV2::Doctor),
        ];

        assert_eq!(canonical_cases.len(), 13);
        for (wire, expected) in canonical_cases {
            let decoded: MgmtRequestV2 = serde_json::from_value(wire.clone())
                .unwrap_or_else(|e| panic!("failed to decode {wire}: {e}"));
            assert_eq!(decoded, expected);
        }

        // Defensive legacy alias compatibility (`session_id`, `include_ended`, `new_name`).
        let legacy_list: MgmtRequestV2 =
            serde_json::from_value(serde_json::json!({"op": "list", "include_ended": true}))
                .unwrap();
        assert_eq!(legacy_list, MgmtRequestV2::List { include_exited: true });

        let legacy_kill: MgmtRequestV2 = serde_json::from_value(
            serde_json::json!({"op": "kill", "session_id": sid, "force": false}),
        )
        .unwrap();
        assert_eq!(
            legacy_kill,
            MgmtRequestV2::Kill {
                session_ref: sid.into(),
                force: false,
            }
        );

        let legacy_rename: MgmtRequestV2 = serde_json::from_value(
            serde_json::json!({"op": "rename", "session_id": sid, "new_name": "renamed"}),
        )
        .unwrap();
        assert_eq!(
            legacy_rename,
            MgmtRequestV2::Rename {
                session_ref: sid.into(),
                name: "renamed".into(),
            }
        );
    }
}
