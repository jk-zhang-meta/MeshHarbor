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
        #[serde(default)]
        include_exited: bool,
    },
    Inspect {
        session_ref: String,
    },
    Rename {
        session_ref: String,
        name: String,
    },
    Tag {
        session_ref: String,
        tags: Vec<String>,
    },
    Untag {
        session_ref: String,
        tags: Vec<String>,
    },
    SetTtl {
        session_ref: String,
        ttl: SessionTtl,
    },
    Signal {
        session_ref: String,
        signal: SignalKind,
    },
    Detach {
        session_ref: String,
    },
    Kill {
        session_ref: String,
        #[serde(default)]
        force: bool,
    },
    Delete {
        session_ref: String,
    },
    Peek {
        session_ref: String,
        #[serde(default = "default_peek_lines")]
        lines: usize,
    },
    Tail {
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
    pub persistence_class: PersistenceClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_kill_mode_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launchd_abandon_pg_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_breakaway_supported: Option<bool>,
    pub catalog_ok: bool,
    pub live_sessions: usize,
    pub detached_sessions: usize,
    pub ring_bytes: usize,
    pub mem_budget_bytes: u64,
    pub hard_caps_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<SessionWarning>,
}

/// Reply envelope for `MgmtRequestV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killed_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctor: Option<HostDoctorInfo>,
}

impl MgmtResponseV2 {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            sessions: Vec::new(),
            session: None,
            warnings: Vec::new(),
            text: None,
            killed_verified: None,
            doctor: None,
        }
    }
}
