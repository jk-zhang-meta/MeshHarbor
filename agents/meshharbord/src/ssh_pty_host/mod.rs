// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — Out-of-process detached PTY session host (`meshharbord ssh-pty-host`).
//!
//! Runs as a separate process outside the daemon's restart/update kill domain
//! (Linux `systemd-run --scope`, non-systemd/macOS `setsid`, Windows staged
//! binary + `spawn_detached_no_inherit` + named Job Object).
//!
//! Security & hygiene invariants:
//! - Dispatched BEFORE clap, logging, config, or instance lock (`exit_if_requested`).
//! - Immediately closes every inherited fd >= 3 and redirects stdio to `/dev/null`
//!   so it NEVER holds the daemon's TUN fd, socket, or instance lock.
//! - Holds ZERO long-lived secrets — only the serialized `SessionDescriptor`,
//!   its HMAC `seal`, and the per-session 32-byte `resume_secret` held in
//!   `zeroize::Zeroizing` strictly to verify mutual `server_proof` on IPC attach.
//! - Frozen `0x00 Terminate` IPC frame works across all future/past daemon versions.
//! - Independently enforces wall+monotonic deadline, detach TTL, and 10 min
//!   orphan TTL (fails closed if the daemon disappears or is downgraded).

pub mod arbiter;
pub mod command_tracker;
pub mod introspect;

#[cfg(feature = "ssh-server")]
use std::ffi::OsStr;
#[cfg(feature = "ssh-server")]
use std::path::PathBuf;
#[cfg(all(unix, feature = "ssh-server"))]
use std::path::Path;
#[cfg(feature = "ssh-server")]
use std::time::{Duration, Instant};

#[cfg(feature = "ssh-server")]
use meshharbor_node_core::pty_resume::{
    DEFAULT_RING_BYTES, ExitStatusInfo, IPC_VERSION, MAX_DATA_CHUNK, NoticeKind, PersistStatus,
    RefuseReason, ReplayKind, RunAsDescriptor, STREAM_STDIN, STREAM_STDOUT, SessionDescriptor,
    SignalKind, TerminateReason, clamp_dims,
    frame::{WireFrame, read_raw_frame, write_raw_frame},
    ipc::{
        AttachStartFrame, HostHelloFrame, HostState, IpcFrame, SpawnErrorFrame, SpawnSpec,
        SpawnedFrame,
    },
    now_unix_ms,
    proof::{verify_server_proof, write_private_file},
    seq::ByteRing,
    v2::{
        terminal::{
            CoalescedOutput, OutputFloodCoalescer, ShellIntegrationState, TerminalEngine,
            VtV2TerminalEngine, suppress_osc52_in_replay,
        },
        types::{AttachRole, PersistenceClass, SessionTtl},
    },
};
#[cfg(feature = "ssh-server")]
use meshharbor_remote_control::stream_v2::{
    AttachmentEpoch, AttachmentFence, CandidateAction, FenceError, StreamRole,
};
#[cfg(feature = "ssh-server")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "ssh-server")]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(feature = "ssh-server")]
use tokio::sync::mpsc;
#[cfg(feature = "ssh-server")]
use zeroize::{Zeroize, Zeroizing};

/// Hidden subcommand name (`meshharbord ssh-pty-host --meta-file <path>`).
pub const SUBCOMMAND: &str = "ssh-pty-host";

/// IPC capability ceiling advertised by this host in `HostHelloFrame::ipc_max`:
/// - `1`: legacy FR-141 host (no `0x16 ResizePx` handler).
/// - `2`: supports `0x16 ResizePx`.
/// - `3`: SSH v2 host (AttachRole/AttachmentFence, VtV2TerminalEngine, zero-dotfile
///        introspection, non-attaching QueryState/Peek/Tail/Signal/SetTtl, flood coalescing).
#[cfg(feature = "ssh-server")]
pub(crate) const HOST_IPC_MAX_RESIZE_PX: u16 = 2;
#[cfg(feature = "ssh-server")]
pub(crate) const HOST_IPC_MAX_V2: u16 = 3;

/// V2 daemon ↔ `ssh-pty-host` IPC extension frame tags (`0x90..=0x9F`, disjoint
/// from frozen `0x00`, wire `0x01..=0x50`, and v1 IPC `0x81..=0x88`).
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_V2_ATTACH_START: u8 = 0x90;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_V2_QUERY_STATE: u8 = 0x91;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_V2_STATE_RESP: u8 = 0x92;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_V2_META_PUSH: u8 = 0x93;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_V2_ATTACHED: u8 = 0x94;

/// Session-arbiter & event-stream IPC frame tags (`0x95..=0x9F`).
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_CONTROL_REQ: u8 = 0x95;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_CONTROL_RESP: u8 = 0x96;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_INPUT_REQ: u8 = 0x97;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_INPUT_ACK: u8 = 0x98;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_HANDOFF_COMMIT: u8 = 0x99;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_EVENT_PUSH: u8 = 0x9A;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_SUBSCRIBE_EVENTS: u8 = 0x9B;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_HANDOFF_QUERY: u8 = 0x9C;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_HANDOFF_QUERY_RESP: u8 = 0x9D;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_NOTIFY_POLICY: u8 = 0x9E;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_RECORDING_QUOTA: u8 = 0x9F;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_HANDOFF_CANCEL: u8 = 0xA0;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_RECORDING_QUOTA_ACK: u8 = 0xA1;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_QUIESCE_CANCEL: u8 = 0xA2;
#[cfg(feature = "ssh-server")]
pub(crate) const IPC_SESSION_HANDOFF_CANCEL_RESP: u8 = 0xA3;

/// Bounded post-exit PTY drain budget (`2,000 ms`) and strictly larger host teardown
/// ceiling headroom (`2,500 ms`) so teardown never drops `ev_rx` prematurely (`Board A F10`).
#[cfg(feature = "ssh-server")]
const PTY_POST_EXIT_DRAIN_BUDGET: Duration = Duration::from_millis(2000);
#[cfg(feature = "ssh-server")]
const TEARDOWN_DRAIN_CEILING_HEADROOM: Duration = Duration::from_millis(2500);

#[cfg(feature = "ssh-server")]
const SESSION_IPC_ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
#[cfg(feature = "ssh-server")]
const SESSION_IPC_ZSTD_THRESHOLD_BYTES: usize = 64 * 1024;
#[cfg(feature = "ssh-server")]
const SESSION_IPC_ZSTD_MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Serialize a session-IPC JSON payload, transparently zstd-compressing payloads above
/// 64 KiB (e.g. wide-terminal `SnapshotFrame` responses) so they stay strictly within
/// `pty_resume::MAX_FRAME_BYTES` (`1 MiB`) without dropping or truncating snapshots.
#[cfg(feature = "ssh-server")]
pub(crate) fn encode_session_ipc_json<T: Serialize>(val: &T) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    if raw.len() > SESSION_IPC_ZSTD_THRESHOLD_BYTES
        && let Ok(compressed) = zstd::bulk::compress(&raw, 1)
        && compressed.len() < raw.len()
    {
        return Ok(compressed);
    }
    Ok(raw)
}

/// Decode a session-IPC JSON payload emitted by [`encode_session_ipc_json`], handling
/// both plain JSON and zstd-compressed frames with a strict bounded decompression cap.
#[cfg(feature = "ssh-server")]
pub(crate) fn decode_session_ipc_json<T: serde::de::DeserializeOwned>(
    body: &[u8],
) -> Result<T, String> {
    if body.starts_with(&SESSION_IPC_ZSTD_MAGIC) {
        use std::io::Read as _;
        let mut decoder =
            zstd::stream::read::Decoder::new(body).map_err(|e| format!("zstd init: {e}"))?;
        let mut raw = Vec::new();
        let cap = SESSION_IPC_ZSTD_MAX_DECOMPRESSED_BYTES as u64;
        decoder
            .by_ref()
            .take(cap.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("zstd decompress: {e}"))?;
        if raw.len() > SESSION_IPC_ZSTD_MAX_DECOMPRESSED_BYTES {
            return Err("session IPC zstd payload exceeded maximum decompressed bound".into());
        }
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    } else {
        serde_json::from_slice(body).map_err(|e| e.to_string())
    }
}

/// Structured session control IPC request forwarded from `meshharbord` to `ssh-pty-host`
/// and executed directly by [`arbiter::SessionArbiter`].
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionControlIpcRequest {
    pub request: meshharbor_node_core::session::SessionControlRequest,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    /// When `true`, also attach a continuation-equivalent [`SnapshotFrame`] to the reply.
    #[serde(default)]
    pub include_snapshot: bool,
}

/// Authoritative reply from [`arbiter::SessionArbiter`] over local IPC.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionControlIpcResponse {
    pub outcome: meshharbor_node_core::session::ControlOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<meshharbor_node_core::session::SnapshotFrame>,
    pub host_incarnation: uuid::Uuid,
    /// Host's authoritative OS-confirmed `written_offset` for the active or granted writer (`Board A F13`).
    #[serde(default)]
    pub confirmed_input_offset: u64,
    /// Active (or grace-retained) writer binding UUID for live `QueryStatus` refresh (`Board C #4`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_binding_id: Option<uuid::Uuid>,
}

/// OS-confirmed input response emitted strictly after low-level `write_once()` advances
/// [`arbiter::SessionArbiter`]'s `written_offset` (`I5`, `I6`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionInputIpcResponse {
    Ack {
        ack: meshharbor_node_core::session::InputAck,
        pty_commit_ms: f64,
    },
    QuiescencePending {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    Fenced,
    WriteInFlight {
        written_offset: u64,
    },
    OutOfOrderGap {
        expected_offset: u64,
        got_offset: u64,
    },
    Failed {
        written_offset: u64,
        detail: String,
    },
}

/// Handoff commit IPC request routed directly into target `ssh-pty-host` [`arbiter::SessionArbiter`].
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHandoffCommitIpcRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_id: Option<uuid::Uuid>,
    pub expected_writer_gen: u64,
    pub recipient_binding_id: uuid::Uuid,
    pub recipient_principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_device_label: Option<String>,
    #[serde(default = "default_handoff_commit_deadline_ms")]
    pub deadline_ms: u32,
}

/// Authoritative per-`handoff_id` status query sent from daemon to `ssh-pty-host` (`Board A F2`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHandoffQueryIpcRequest {
    pub handoff_id: uuid::Uuid,
}

/// Authoritative per-`handoff_id` status reply returned by `ssh-pty-host`.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHandoffQueryIpcResponse {
    pub handoff_id: uuid::Uuid,
    pub outcome: arbiter::HostHandoffOutcome,
    pub host_incarnation: uuid::Uuid,
}

/// Authoritative per-`handoff_id` cancellation/revocation request sent from daemon
/// to `ssh-pty-host` (`Board A F2`, `Board A F7`, `Board C #1`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHandoffCancelIpcRequest {
    pub handoff_id: uuid::Uuid,
    pub reason: String,
    /// When `true` (account transition / epoch disposal), revokes even an already-committed
    /// writer lease for `handoff_id`. When `false` (client `/abort`), reports
    /// `HostHandoffCancelOutcome::AlreadyCommitted` if commit beat abort so CLI adopts it!
    #[serde(default)]
    pub revoke_if_committed: bool,
}

/// Authoritative per-`handoff_id` cancellation reply returned by `ssh-pty-host`
/// (`Board A F2`, `Board C #1`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHandoffCancelIpcResponse {
    pub handoff_id: uuid::Uuid,
    pub outcome: arbiter::HostHandoffCancelOutcome,
    pub host_incarnation: uuid::Uuid,
}

/// Authoritative notification policy update persisted on target `ssh-pty-host` (`Board C P2 #4`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionNotifyPolicyIpcRequest {
    pub policy: meshharbor_node_core::session::NotifyPolicy,
}

/// Dynamic recording byte quota update pushed from daemon `NodeResourceBroker` (`Board A F4`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecordingQuotaIpcRequest {
    pub budget_bytes: u64,
}

/// Explicit host acknowledgement confirming the recorder applied an updated/zero quota (`Board A F4`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecordingQuotaIpcAck {
    pub applied_budget_bytes: u64,
    pub active_recording_state: meshharbor_node_core::session::RecordingState,
}

/// Explicit cancellation request sent when a stream closes while awaiting `QuiescencePending`
/// promotion so closing during delayed promotion never leaves an orphan writer (`Board A F13`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionQuiesceCancelIpcRequest {
    pub writer_gen: u64,
    pub binding_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_id: Option<uuid::Uuid>,
}

#[cfg(feature = "ssh-server")]
const fn default_handoff_commit_deadline_ms() -> u32 {
    meshharbor_node_core::session::DEFAULT_HANDOFF_DEADLINE_MS
}

/// Subscription options sent by daemon monitors or local session streams to receive
/// unsolicited [`SessionHostEventPush`] events from `ssh-pty-host`.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionSubscribeEventsRequest {
    #[serde(default)]
    pub include_output: bool,
    #[serde(default)]
    pub include_snapshot: bool,
    #[serde(default)]
    pub include_directory_events: bool,
    /// Optional prepared handoff recipient binding UUID carried by a subscribed recipient
    /// stream so `ssh-pty-host` associates parked `QuiescencePending` handoffs with this
    /// exact IPC connection and cancels/tombstones on premature disconnect (`Board C #1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_binding_id: Option<uuid::Uuid>,
    /// Optional `handoff_id` associated with `handoff_binding_id` for authoritative
    /// disconnect cancellation (`Board C #1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_id: Option<uuid::Uuid>,
}

/// Unsolicited structured events pushed from `ssh-pty-host` to subscribed daemon
/// monitors and live local streaming viewers.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionHostEventPush {
    CommandBlockCompleted(meshharbor_node_core::session::CommandBlockRecord),
    StateDelta(meshharbor_node_core::session::DirectoryStateDelta),
    ViewerDelta {
        session_id: uuid::Uuid,
        host_incarnation: uuid::Uuid,
        attached_viewers: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        writer_device: Option<String>,
    },
    OutputChunk {
        output_generation: u64,
        start_offset: u64,
        bytes: Vec<u8>,
    },
    /// Explicit signal pushed whenever a slow subscriber's host IPC queue overflowed
    /// so even a dropped final chunk triggers immediate snapshot recovery (`Board A F9`).
    OutputOverflow {
        output_generation: u64,
        head_offset: u64,
    },
    SnapshotReady(meshharbor_node_core::session::SnapshotFrame),
    /// Targeted lease promotion delivered on BOTH immediate handoff commit AND
    /// quiescence-delayed promotion; streams apply it ONLY if `target_binding_id` or
    /// `handoff_id` matches their own pending promotion (`Board A F2`, `F14`, `Board C #5`).
    QuiescencePromoted {
        lease: meshharbor_node_core::session::WriterLease,
        is_handoff_commit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handoff_id: Option<uuid::Uuid>,
        #[serde(default)]
        confirmed_input_offset: u64,
    },
    RecordingUsage {
        session_id: uuid::Uuid,
        disk_bytes: u64,
        recording_state: meshharbor_node_core::session::RecordingState,
    },
    Exited {
        session_id: uuid::Uuid,
        host_incarnation: uuid::Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        exited_at_unix_ms: u64,
        incomplete_drain: bool,
    },
}

/// V2 attach handshake frame forwarded from daemon to `ssh-pty-host`.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AttachStartV2 {
    pub role: AttachRole,
    pub epoch: u64,
    pub candidate_id: [u8; 16],
    pub last_rx: u64,
    pub c2s_next_client: u64,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub xpixel: u16,
    #[serde(default)]
    pub ypixel: u16,
    pub snapshot_allowed: bool,
    pub server_proof: [u8; 32],
}

/// V2 attached reply emitted by `ssh-pty-host` with absolute stream cursor.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedV2Host {
    pub server_proof: [u8; 32],
    pub replay: ReplayKind,
    /// Exact absolute stream offset at which replayed bytes (or snapshot) begin.
    pub replay_base_seq: u64,
    /// Current head byte offset on the host ring.
    pub s2c_head: u64,
    pub gap_bytes: u64,
    /// Strictly `written_offset` (bytes actually written to the PTY fd/pipe).
    pub c2s_acked: u64,
    pub epoch: u64,
    pub role: AttachRole,
}

/// Non-attaching management queries sent from daemon to `ssh-pty-host`.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostQueryV2 {
    QueryMeta,
    Peek { lines: usize },
    Tail { lines: usize },
    SendSignal { signal: SignalKind },
    DetachController,
    UpdateTtl {
        ttl: SessionTtl,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
    },
}

/// Live state / introspection snapshot returned by `IPC_V2_STATE_RESP` and
/// unsolicited `IPC_V2_META_PUSH` updates.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStateRespV2 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fg_cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_integration: Option<ShellIntegrationState>,
    pub meta_revision: u64,
    pub s2c_head: u64,
    pub c2s_acked: u64,
    pub attached_clients: u32,
    pub watcher_clients: u32,
    pub alt_screen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_pid: Option<u32>,
    pub state: HostState,
    pub persistence: PersistenceClass,
    pub ttl: SessionTtl,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// True if bounded post-exit output drain hit timeout, byte cap, or read error (`P1 #15`).
    #[serde(default)]
    pub incomplete_drain: bool,
    /// Active recording state owned by live `MhRecRecorder` (`P1 #6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_state: Option<meshharbor_node_core::session::RecordingState>,
}

/// Bootstrap metadata written by `ssh_persist` to an owner-only temp file and
/// unlinked immediately by the host on startup.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostBootstrapMeta {
    pub endpoint: String,
    pub descriptor_json: Vec<u8>,
    pub seal: [u8; 32],
    #[serde(default)]
    pub scope_unit: Option<String>,
    #[serde(default)]
    pub job_name: Option<String>,
    /// Expected daemon uid allowed to connect via `SO_PEERCRED`/`getpeereid`.
    #[serde(default)]
    pub allowed_uid: Option<u32>,
    /// Expected Windows user/service SID string allowed to connect to the named pipe.
    #[serde(default)]
    pub allowed_sid: Option<String>,
    /// 32-byte per-session resume secret used by `HostCore::handle_attach` to
    /// cryptographically verify `AttachStartFrame::server_proof` BEFORE
    /// preemption, replay, or stdin injection.
    #[serde(default)]
    pub resume_secret: Option<[u8; 32]>,
    /// Optional sessions directory override for `.pipe` marker cleanup on Windows.
    #[serde(default)]
    pub sessions_dir: Option<PathBuf>,
    /// SSH v2 detached/orphan TTL policy (`7d` default, or `forever`).
    #[serde(default)]
    pub v2_ttl: Option<SessionTtl>,
    /// Optional explicit finite expiry timestamp (Unix ms); `None` for `Forever`.
    #[serde(default)]
    pub v2_expires_at_ms: Option<u64>,
    /// Explicit Windows `CREATE_BREAKAWAY_FROM_JOB` outcome reported by spawner.
    /// `Some(false)` forces honest degraded persistence reporting!
    #[serde(default)]
    pub windows_breakaway_ok: Option<bool>,
    /// Fresh host incarnation UUID minted per spawned `ssh-pty-host`.
    #[serde(default)]
    pub host_incarnation: Option<uuid::Uuid>,
    /// Explicit Windows binary staging fallback indicator (`Some(true)` marks
    /// `survives_package_upgrade = Degraded` honestly).
    #[serde(default)]
    pub windows_staging_fallback: Option<bool>,
    /// When `true`, disables local MHRec recording for this session (`RecordingState::Disabled`).
    #[serde(default)]
    pub record_opt_out: bool,
    /// Directory where this session's `MhRecRecorder` stores segments & manifest.
    #[serde(default)]
    pub recording_dir: Option<PathBuf>,
    /// Node-wide local recording blob budget (`0` on `isvoro-hk` -> zero bytes written!).
    #[serde(default)]
    pub local_recording_blob_budget_bytes: u64,
    /// Optional per-session recording cap override.
    #[serde(default)]
    pub recording_session_cap_bytes: Option<u64>,
}

/// Returns `true` when invoked as `<exe> ssh-pty-host ...`.
#[cfg(feature = "ssh-server")]
pub fn requested() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == OsStr::new(SUBCOMMAND))
}

/// Pre-clap dispatch in `main.rs` (mirrors `sftp_builtin::exit_if_requested`).
/// Never touches daemon logs, config, or instance locks.
#[cfg(feature = "ssh-server")]
pub fn exit_if_requested() {
    if !requested() {
        return;
    }

    // 1. Parse `--meta-file <path>` and optional `--breakaway-degraded` BEFORE closing fds.
    let (meta_path, breakaway_degraded) = match parse_host_args() {
        (Some(p), deg) => (p, deg),
        (None, _) => std::process::exit(2),
    };

    // 2. Read & immediately remove bootstrap metadata file.
    let mut meta_bytes = match std::fs::read(&meta_path) {
        Ok(b) => {
            let _ = std::fs::remove_file(&meta_path);
            b
        }
        Err(_) => std::process::exit(3),
    };
    let mut meta: HostBootstrapMeta = match serde_json::from_slice(&meta_bytes) {
        Ok(m) => {
            meta_bytes.zeroize();
            m
        }
        Err(_) => {
            meta_bytes.zeroize();
            std::process::exit(4);
        }
    };
    if breakaway_degraded {
        meta.windows_breakaway_ok = Some(false);
    }

    // 3. Close every inherited fd >= 3, detach stdio to /dev/null, harden dumpable.
    harden_process_before_runtime();

    let code = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => {
            let res = rt.block_on(run_host(meta));
            if res.is_ok() { 0 } else { 1 }
        }
        Err(_) => 1,
    };
    std::process::exit(code);
}

#[cfg(feature = "ssh-server")]
fn parse_host_args() -> (Option<PathBuf>, bool) {
    let mut it = std::env::args_os().skip(2);
    let mut meta_file = None;
    let mut breakaway_degraded = false;
    while let Some(arg) = it.next() {
        if arg == OsStr::new("--meta-file") {
            meta_file = it.next().map(PathBuf::from);
        } else if arg == OsStr::new("--breakaway-degraded") {
            breakaway_degraded = true;
        }
    }
    (meta_file, breakaway_degraded)
}

#[cfg(feature = "ssh-server")]
fn harden_process_before_runtime() {
    #[cfg(unix)]
    {
        // Redirect stdin/stdout/stderr to /dev/null so the host never holds a
        // parent pipe or tty open.
        unsafe {
            let null_path = c"/dev/null";
            let devnull = libc::open(null_path.as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                let _ = libc::dup2(devnull, 0);
                let _ = libc::dup2(devnull, 1);
                let _ = libc::dup2(devnull, 2);
                if devnull > 2 {
                    libc::close(devnull);
                }
            }
        }
        close_inherited_fds_from(3);

        #[cfg(target_os = "linux")]
        unsafe {
            // Prevent non-root ptrace attachment to the session host.
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}

#[cfg(all(unix, feature = "ssh-server"))]
fn close_inherited_fds_from(first_fd: i32) {
    // Fast path on Linux >= 5.9: `SYS_close_range(3, !0, 0)`.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: raw syscall with no pointers; closes inherited fds >= 3.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                first_fd as libc::c_uint,
                libc::c_uint::MAX,
                0 as libc::c_uint,
            )
        };
        if rc == 0 {
            return;
        }
    }

    // Fallback: enumerate `/proc/self/fd` (Linux) or `/dev/fd` (macOS).
    let fd_dir = if Path::new("/proc/self/fd").is_dir() {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    if let Ok(entries) = std::fs::read_dir(fd_dir) {
        let mut to_close = Vec::new();
        for ent in entries.flatten() {
            if let Ok(name) = ent.file_name().into_string()
                && let Ok(fd) = name.parse::<i32>()
                && fd >= first_fd
            {
                to_close.push(fd);
            }
        }
        for fd in to_close {
            unsafe {
                libc::close(fd);
            }
        }
        return;
    }

    // Last resort: bounded scan up to RLIMIT_NOFILE (capped at 4096).
    let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(256, 4096) as i32;
    for fd in first_fd..max_fd {
        unsafe {
            libc::close(fd);
        }
    }
}

/// Truthful persistence reporting for Windows job-breakaway outcomes.
///
/// NEVER reports `PersistStatus::survives()` when `CREATE_BREAKAWAY_FROM_JOB`
/// failed and fell back to spawning inside the daemon's job object!
#[cfg(feature = "ssh-server")]
pub(crate) fn measure_windows_persist_honesty(
    breakaway_ok: bool,
) -> (PersistStatus, PersistenceClass) {
    if breakaway_ok {
        (
            PersistStatus::survives(),
            PersistenceClass::SurvivesDaemonRestart,
        )
    } else {
        let reason = "windows_job_breakaway_failed".to_string();
        (
            PersistStatus::degraded(reason.clone()),
            PersistenceClass::SurvivesNetworkOnly { reason },
        )
    }
}

/// Measure actual OS restart-survival isolation from inside the host process.
#[cfg(feature = "ssh-server")]
fn measure_persist_status(
    scope_unit: Option<&str>,
    windows_breakaway_ok: Option<bool>,
) -> (PersistStatus, PersistenceClass) {
    let _ = windows_breakaway_ok;
    #[cfg(target_os = "linux")]
    {
        if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
            return (
                PersistStatus::degraded("container"),
                PersistenceClass::SurvivesNetworkOnly {
                    reason: "container".into(),
                },
            );
        }
        if let Some(unit) = scope_unit {
            if let Ok(cg) = std::fs::read_to_string("/proc/self/cgroup")
                && cg.contains(unit)
            {
                return (
                    PersistStatus::survives(),
                    PersistenceClass::SurvivesDaemonRestart,
                );
            }
            return (
                PersistStatus::degraded("cgroup_escape_unverified"),
                PersistenceClass::SurvivesNetworkOnly {
                    reason: "cgroup_escape_unverified".into(),
                },
            );
        }
        if !Path::new("/run/systemd/system").exists() {
            return (
                PersistStatus::survives(),
                PersistenceClass::SurvivesDaemonRestart,
            );
        }
        (
            PersistStatus::degraded("systemd_same_cgroup"),
            PersistenceClass::SurvivesNetworkOnly {
                reason: "systemd_same_cgroup".into(),
            },
        )
    }
    #[cfg(target_os = "macos")]
    {
        let _ = scope_unit;
        (
            PersistStatus::survives(),
            PersistenceClass::SurvivesDaemonRestart,
        )
    }
    #[cfg(windows)]
    {
        let _ = scope_unit;
        // Require explicit breakaway confirmation (`Some(true)` or default `None`
        // only when caller did not hit breakaway fallback); `Some(false)` ALWAYS
        // reports degraded honestly!
        measure_windows_persist_honesty(windows_breakaway_ok.unwrap_or(true))
    }
}

/// Exact post-write c2s byte tracker eliminating the `accepted` vs `written` race.
///
/// - `written_offset` advances ONLY after `PtyHandle::write_all` succeeds.
/// - `in_flight_end` tracks bytes currently queued toward the PTY writer so
///   duplicate frames in-flight are not double-written, while a writer failure
///   rolls `in_flight_end` back to `written_offset` so the client's retransmit
///   starting at `c2s_acked == written_offset` is accepted cleanly!
#[cfg(feature = "ssh-server")]
#[derive(Debug, Default, Clone)]
pub(crate) struct C2sWriteTracker {
    written_offset: u64,
    in_flight_end: u64,
}

#[cfg(feature = "ssh-server")]
impl C2sWriteTracker {
    pub(crate) fn new() -> Self {
        Self {
            written_offset: 0,
            in_flight_end: 0,
        }
    }

    pub(crate) fn written_offset(&self) -> u64 {
        self.written_offset
    }

    pub(crate) fn in_flight_end(&self) -> u64 {
        self.in_flight_end
    }

    /// Accept contiguous fresh bytes starting at or before `in_flight_end`
    /// without advancing `written_offset` until `confirm_written` runs!
    pub(crate) fn queue_fresh<'a>(&mut self, seq: u64, data: &'a [u8]) -> (&'a [u8], u64) {
        if data.is_empty() || seq > self.in_flight_end {
            return (&[], self.in_flight_end);
        }
        let end = seq.saturating_add(data.len() as u64);
        if end <= self.in_flight_end {
            return (&[], self.in_flight_end);
        }
        let skip = (self.in_flight_end - seq) as usize;
        let fresh = &data[skip..];
        self.in_flight_end = end;
        (fresh, end)
    }

    /// Commit `written_offset` ONLY AFTER bytes have been actually accepted by
    /// the low-level OS PTY write syscall (supports partial write increments).
    pub(crate) fn confirm_written(&mut self, upto: u64) -> u64 {
        let clamped = upto.min(self.in_flight_end);
        if clamped > self.written_offset {
            self.written_offset = clamped;
        }
        self.written_offset
    }

    /// Commit any partial prefix accepted before an OS write error (`written_upto`)
    /// and roll `in_flight_end` back strictly to the committed `written_offset`
    /// so the already-written prefix is NEVER replayed (`I5`).
    pub(crate) fn rollback_unwritten_after(&mut self, written_upto: u64) -> u64 {
        let committed = self.confirm_written(written_upto);
        self.in_flight_end = committed;
        committed
    }

    /// Roll back unconfirmed in-flight bytes if the PTY write failed before
    /// writing any additional bytes.
    pub(crate) fn rollback_unwritten(&mut self) {
        self.in_flight_end = self.written_offset;
    }
}

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum TerminationPhase {
    Running,
    ExitedPendingAck {
        final_offset: u64,
        status: ExitStatusInfo,
    },
    Closed,
}

#[cfg(feature = "ssh-server")]
enum StdinOp {
    Data {
        conn_id: u64,
        is_session_input: bool,
        input_stream_id: uuid::Uuid,
        base_offset: u64,
        upto: u64,
        started_at: Instant,
        bytes: Vec<u8>,
    },
    Eof,
}

/// Internal signal channel type preserving `SIGQUIT` distinctly from `SIGTERM` (`Board A P2-C`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostProcessSignal {
    Int,
    Term,
    Hup,
    Kill,
    Quit,
}

#[cfg(feature = "ssh-server")]
impl From<SignalKind> for HostProcessSignal {
    fn from(s: SignalKind) -> Self {
        match s {
            SignalKind::Int => Self::Int,
            SignalKind::Term => Self::Term,
            SignalKind::Hup => Self::Hup,
            SignalKind::Kill => Self::Kill,
        }
    }
}

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
struct SessionSubState {
    sub: SessionSubscribeEventsRequest,
    output_overflowed: bool,
    /// Sticky serialized `SessionHostEventPush::Exited` frame retained whenever the
    /// subscriber channel is full so terminal exit is NEVER silently dropped (`Board A F9`).
    pending_exit_body: Option<Vec<u8>>,
}

#[cfg(feature = "ssh-server")]
struct PendingLegacyQuiesceAttach {
    conn_id: u64,
    req: AttachStartV2,
    v2_reply: bool,
    auth: ConnAuthState,
    effective_epoch: u64,
}

#[cfg(feature = "ssh-server")]
struct PendingSessionControlQuiesce {
    conn_id: u64,
    include_snapshot: bool,
    wait_deadline: Option<tokio::time::Instant>,
    writer_gen: u64,
    binding_gen: u64,
    binding_id: Option<uuid::Uuid>,
    blocked_since_ms: u64,
}

/// Tracks the subscribed stream IPC `conn_id` currently waiting on a parked
/// `QuiesceState::Pending` promotion so abrupt stream/IPC teardown cancels the
/// pending grant instead of promoting an orphan writer (`Board A F13`).
#[cfg(feature = "ssh-server")]
struct PendingQuiescenceOwner {
    conn_id: u64,
    writer_gen: u64,
    binding_gen: u64,
    binding_id: Option<uuid::Uuid>,
    handoff_id: Option<uuid::Uuid>,
}

#[cfg(feature = "ssh-server")]
#[derive(Default, Clone, Copy)]
struct ConnAuthState {
    server_nonce: Option<[u8; 32]>,
    client_nonce: Option<[u8; 32]>,
    xpixel: u16,
    ypixel: u16,
}

#[cfg(feature = "ssh-server")]
struct ConnHandle {
    tx: mpsc::Sender<OutboundIpc>,
    reader_cancel: tokio_util::sync::CancellationToken,
    /// Set to `true` once this IPC connection opts into v2/session frames (`0x90..=0x9F`).
    v2_capable: bool,
}

#[cfg(feature = "ssh-server")]
enum InternalEvent {
    PtyOutput(Vec<u8>),
    PtyExited {
        status: ExitStatusInfo,
        drain_status: crate::pty::PtyOutputDrainStatus,
    },
    OsWriteProgress {
        conn_id: u64,
        is_session_input: bool,
        input_stream_id: uuid::Uuid,
        bytes_written: usize,
        finished: bool,
        is_error: bool,
        started_at: Instant,
    },
    StdinWriterClosed,
    ConnDropped(u64),
    ClientFrame { conn_id: u64, frame: IpcFrame },
    ClientRaw { conn_id: u64, frame_type: u8, body: Vec<u8> },
}

#[cfg(feature = "ssh-server")]
enum OutboundIpc {
    Frame(IpcFrame),
    Raw(u8, Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<bool>),
}

#[cfg(feature = "ssh-server")]
struct HostCore {
    descriptor_json: Vec<u8>,
    descriptor: SessionDescriptor,
    host_incarnation: uuid::Uuid,
    arbiter: arbiter::SessionArbiter,
    seal: [u8; 32],
    resume_secret: Option<Zeroizing<[u8; 32]>>,
    persist: PersistStatus,
    persistence: PersistenceClass,
    scope_unit: Option<String>,
    job_name: Option<String>,
    state: HostState,
    termination_phase: TerminationPhase,
    ring: ByteRing,
    vt: VtV2TerminalEngine,
    /// Continuation-equivalent shadow VT engine producing exact `[0, N)` `SnapshotFrame`s (`I7`).
    profile_vt: meshharbor_node_core::session::TerminalProfileEngine,
    /// Bounded `64 KiB` parse slices pending application to `profile_vt` so flood bursts
    /// yield cleanly to control/input frames (`I12`).
    vt_parse_backlog: std::collections::VecDeque<Vec<u8>>,
    flood_coalescer: OutputFloodCoalescer,
    /// Legacy attach parked behind `SessionArbiter`'s universal quiescence barrier (`I6`):
    /// NO 200ms rollback override — stays pending until OS write resolves!
    pending_legacy_quiesce_attach: Option<PendingLegacyQuiesceAttach>,
    /// Session-control IPC call waiting up to `quiesce_wait_ms` for OS write settlement;
    /// if wait elapses, replies `QuiescencePending` while LEAVING arbiter in `QuiesceState::Pending`!
    pending_session_control_quiesce: Option<PendingSessionControlQuiesce>,
    /// Subscribed stream IPC connection owning a parked `QuiescencePending` promotion (`Board A F13`).
    pending_quiescence_owner: Option<PendingQuiescenceOwner>,
    /// Established session-stream IPC connection -> `(writer_gen, binding_gen, binding_id)`
    /// ownership table (`Board A F13`). Populated both on immediate writer lease grants to a
    /// subscribed stream AND atomically when `QuiescencePromoted` clears `pending_quiescence_owner`
    /// (STRICTLY BEFORE publishing promotion), so `handle_conn_dropped(conn_id)` ALWAYS disconnects
    /// the exact promoted binding even if IPC disconnect races delivery!
    established_stream_bindings: std::collections::HashMap<u64, (u64, u64, uuid::Uuid)>,
    /// Bounded set of prepared handoff `recipient_binding_id`s whose subscribed recipient
    /// stream disconnected before promotion completed, preventing orphan handoff promotion
    /// if a commit arrives or settles after the recipient already departed (`Board C #1`).
    disconnected_handoff_bindings: std::collections::HashSet<uuid::Uuid>,
    disconnected_handoff_binding_order: std::collections::VecDeque<uuid::Uuid>,
    /// Explicit counter of subscriber `OutputOverflow` / `Exited` delivery timeouts during shutdown (`Board A F9`).
    shutdown_event_flush_failures: u64,
    /// Active writer lease minted by [`arbiter::SessionArbiter`] for the attached legacy SSH conn.
    legacy_writer_lease: Option<(u64, meshharbor_node_core::session::WriterLease, u64)>,
    /// Monotonic resize sequence counter used for legacy `WireFrame::Resize` bridging.
    legacy_resize_seq: u64,
    /// Highest c2s byte offset accepted into host queue/spillover for the current writer.
    received_offset: u64,
    /// Highest c2s byte offset handed to the single-owner OS writer task.
    queued_offset: u64,
    /// Highest c2s byte offset confirmed by OS `write_once()` via [`arbiter::SessionArbiter`].
    written_offset: u64,
    /// Highest s2c stdout offset acknowledged by the active viewer.
    s2c_acked: u64,
    stdin_eof: bool,
    pty_handle: Option<crate::pty::PtyHandle>,
    /// Bounded non-blocking channel to dedicated single-owner PTY stdin writer task.
    stdin_tx: Option<mpsc::Sender<StdinOp>>,
    /// Spillover queue when an earlier OS write is in flight on the legacy streaming path.
    pending_stdin: std::collections::VecDeque<(u64, u64, Vec<u8>)>,
    sig_tx: Option<mpsc::Sender<HostProcessSignal>>,
    pty_kill_tx: Option<tokio::sync::oneshot::Sender<u32>>,
    pty_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    child_pid: Option<u32>,
    /// Set to `true` the instant `PtyProcess::spawn_with_env` succeeds so we
    /// know with certainty whether a child process was ever created.
    child_ever_spawned: bool,
    exit_status: Option<ExitStatusInfo>,
    /// True if bounded post-exit output drain hit timeout, byte cap, or read error (`P1 #15`).
    incomplete_drain: bool,
    /// Monotonic attachment fence preventing stale epochs & make-before-break self-supersession.
    fence: AttachmentFence,
    /// Active attached controller IPC connection `(conn_id, candidate_id, tx)`.
    active_attach: Option<(u64, [u8; 16], mpsc::Sender<OutboundIpc>)>,
    /// Read-only watcher connections (`AttachRole::Watch`) — never renew writer lease or reset detach TTL.
    watchers: std::collections::HashMap<u64, mpsc::Sender<OutboundIpc>>,
    /// Session-protocol observer connections mapped to arbiter observer UUIDs.
    session_observers: std::collections::HashMap<u64, uuid::Uuid>,
    /// Subscribed IPC connections receiving live [`SessionHostEventPush`] updates.
    session_event_subs: std::collections::HashMap<u64, SessionSubState>,
    /// Sticky serialized `SessionHostEventPush::Exited` frame retained once the host exits
    /// so full-channel or late subscribers always receive terminal exit (`Board A F9`).
    terminal_exit_body: Option<Vec<u8>>,
    /// All currently open daemon IPC control/attach connections.
    conns: std::collections::HashMap<u64, ConnHandle>,
    /// Per-connection attach nonces & pixel geometry received before `AttachStart`.
    conn_auth: std::collections::HashMap<u64, ConnAuthState>,
    /// When the last controller detached (for snapshot offline duration + detach TTL).
    detached_since: Option<Instant>,
    /// When the last daemon connection dropped (for orphan TTL inheriting remaining detach TTL).
    orphan_since: Option<Instant>,
    /// When the child process exited (for exit linger TTL).
    exited_since: Option<Instant>,
    /// Client requested `WireFrame::Terminate`; exit host right after delivering `Exited`.
    terminating_for_client: bool,
    terminating_deadline: Option<Instant>,
    /// SSH v2 session TTL policy (`7d` default, or `forever`).
    ttl: SessionTtl,
    /// Absolute expiry timestamp in Unix ms (`None` when `ttl == SessionTtl::Forever`).
    expires_at_ms: Option<u64>,
    /// Monotonic deadline (`None` when `ttl == SessionTtl::Forever`).
    deadline_at: Option<Instant>,
    deadline_warned: bool,
    /// Effective detached TTL (`None` when `Forever`).
    detach_ttl: Option<Duration>,
    /// Effective orphan TTL inheriting remaining detached TTL (`None` when `Forever`).
    orphan_ttl: Option<Duration>,
    /// Cached zero-dotfile OS + OSC metadata & monotonic revision.
    cached_cwd: Option<String>,
    cached_fg_process: Option<String>,
    cached_fg_cmdline: Option<String>,
    cached_title: Option<String>,
    meta_revision: u64,
    /// Provenance-tagged OSC 133 + OS process-transition command block tracker.
    command_tracker: command_tracker::CommandBlockTracker,
    /// Bounded recent completed command blocks (`<= 100`) buffered until drained by a directory subscriber.
    completed_command_blocks:
        std::collections::VecDeque<meshharbor_node_core::session::CommandBlockRecord>,
    /// Live framed MHRec session recorder governed by policy & node budget (`P1 #6`).
    recorder: Option<crate::mhrec::MhRecRecorder>,
    record_opt_out: bool,
    recording_dir: Option<PathBuf>,
    local_recording_blob_budget_bytes: u64,
    recording_session_cap_bytes: Option<u64>,
    recording_state: meshharbor_node_core::session::RecordingState,
    last_reported_recording_bytes: u64,
    /// Authoritative session notification policy persisted on this host (`Board C P2 #4`).
    notify_policy: meshharbor_node_core::session::NotifyPolicy,
}

#[cfg(feature = "ssh-server")]
impl HostCore {
    fn new(mut meta: HostBootstrapMeta) -> Result<Self, String> {
        let descriptor: SessionDescriptor = serde_json::from_slice(&meta.descriptor_json)
            .map_err(|e| format!("invalid descriptor json: {e}"))?;
        let resume_secret = meta.resume_secret.take().map(Zeroizing::new);
        meta.resume_secret.zeroize();
        let now_ms = now_unix_ms();

        // Resolve SSH v2 TTL (`7d` default or `forever`, NEVER clamped to 10-min orphan kill!).
        let ttl = if let Some(v2_ttl) = meta.v2_ttl {
            v2_ttl
        } else if descriptor.deadline_ms == u64::MAX || descriptor.detach_ttl_ms == u64::MAX {
            SessionTtl::Forever
        } else {
            let secs = (descriptor.detach_ttl_ms / 1000).max(10);
            SessionTtl::DurationSecs(secs)
        };

        let expires_at_ms = match ttl {
            SessionTtl::Forever => None,
            SessionTtl::DurationSecs(secs) => meta.v2_expires_at_ms.or_else(|| {
                if meta.v2_ttl.is_some() {
                    Some(now_ms.saturating_add(secs.saturating_mul(1000)))
                } else if descriptor.deadline_ms > now_ms && descriptor.deadline_ms < u64::MAX {
                    Some(descriptor.deadline_ms)
                } else {
                    Some(now_ms.saturating_add(secs.saturating_mul(1000)))
                }
            }),
        };

        let detach_ttl = ttl.to_ms().map(Duration::from_millis);
        let remaining_detach_ms = SessionTtl::remaining_detach_ttl_ms(expires_at_ms, now_ms);
        let orphan_ttl = SessionTtl::orphan_ttl_ms(remaining_detach_ms).map(Duration::from_millis);
        let deadline_at = remaining_detach_ms.map(|rem| Instant::now() + Duration::from_millis(rem));

        let (persist, persistence) =
            measure_persist_status(meta.scope_unit.as_deref(), meta.windows_breakaway_ok);
        // Only advertise `scope_unit` when we verified our own process actually
        // landed inside that systemd scope cgroup. If `systemd-run` failed and
        // fell back to `setsid`, clear `scope_unit` so the daemon never relies
        // on an inactive unit probe for an unscoped fallback process!
        let effective_scope_unit = if persist.survives_restart {
            meta.scope_unit
        } else {
            None
        };

        let host_incarnation = meta.host_incarnation.unwrap_or_else(uuid::Uuid::new_v4);
        let session_uuid = uuid::Uuid::from_bytes(descriptor.sid.0);
        let agent_oid = descriptor
            .agent_id
            .parse::<meshharbor_id::ObjectId>()
            .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
        let session_key = meshharbor_node_core::session::SessionKey {
            agent_id: agent_oid,
            session_id: session_uuid,
            host_incarnation,
        };
        let arbiter = arbiter::SessionArbiter::new(session_key, 80, 24);
        let initial_recording_state = if meta.record_opt_out {
            meshharbor_node_core::session::RecordingState::Disabled
        } else if meta.local_recording_blob_budget_bytes == 0 {
            meshharbor_node_core::session::RecordingState::Unavailable
        } else {
            meshharbor_node_core::session::RecordingState::Active
        };

        Ok(Self {
            descriptor_json: meta.descriptor_json,
            descriptor,
            host_incarnation,
            arbiter,
            seal: meta.seal,
            resume_secret,
            persist,
            persistence,
            scope_unit: effective_scope_unit,
            job_name: meta.job_name,
            state: HostState::AwaitingSpawn,
            termination_phase: TerminationPhase::Running,
            ring: ByteRing::new(DEFAULT_RING_BYTES),
            vt: VtV2TerminalEngine::new(80, 24, 1000),
            profile_vt: meshharbor_node_core::session::TerminalProfileEngine::new(80, 24),
            vt_parse_backlog: std::collections::VecDeque::new(),
            flood_coalescer: OutputFloodCoalescer::default_30hz(),
            pending_legacy_quiesce_attach: None,
            pending_session_control_quiesce: None,
            pending_quiescence_owner: None,
            established_stream_bindings: std::collections::HashMap::new(),
            disconnected_handoff_bindings: std::collections::HashSet::new(),
            disconnected_handoff_binding_order: std::collections::VecDeque::new(),
            shutdown_event_flush_failures: 0,
            legacy_writer_lease: None,
            legacy_resize_seq: 0,
            received_offset: 0,
            queued_offset: 0,
            written_offset: 0,
            s2c_acked: 0,
            stdin_eof: false,
            pty_handle: None,
            stdin_tx: None,
            pending_stdin: std::collections::VecDeque::new(),
            sig_tx: None,
            pty_kill_tx: None,
            pty_task: None,
            child_pid: None,
            child_ever_spawned: false,
            exit_status: None,
            incomplete_drain: false,
            fence: AttachmentFence::new(),
            active_attach: None,
            watchers: std::collections::HashMap::new(),
            session_observers: std::collections::HashMap::new(),
            session_event_subs: std::collections::HashMap::new(),
            terminal_exit_body: None,
            conns: std::collections::HashMap::new(),
            conn_auth: std::collections::HashMap::new(),
            detached_since: Some(Instant::now()),
            orphan_since: Some(Instant::now()),
            exited_since: None,
            terminating_for_client: false,
            terminating_deadline: None,
            ttl,
            expires_at_ms,
            deadline_at,
            deadline_warned: false,
            detach_ttl,
            orphan_ttl,
            cached_cwd: None,
            cached_fg_process: None,
            cached_fg_cmdline: None,
            cached_title: None,
            meta_revision: 1,
            command_tracker: command_tracker::CommandBlockTracker::new(
                session_uuid,
                host_incarnation,
                None,
            ),
            completed_command_blocks: std::collections::VecDeque::new(),
            recorder: None,
            record_opt_out: meta.record_opt_out,
            recording_dir: meta.recording_dir,
            local_recording_blob_budget_bytes: meta.local_recording_blob_budget_bytes,
            recording_session_cap_bytes: meta.recording_session_cap_bytes,
            recording_state: initial_recording_state,
            last_reported_recording_bytes: 0,
            notify_policy: meshharbor_node_core::session::NotifyPolicy::Default,
        })
    }

    fn init_live_recorder(&mut self, cols: u16, rows: u16, now_ms: u64) {
        if self.record_opt_out {
            self.recorder = None;
            self.recording_state = meshharbor_node_core::session::RecordingState::Disabled;
            return;
        }
        let Some(rec_dir) = self.recording_dir.clone() else {
            return;
        };
        let session_uuid = uuid::Uuid::from_bytes(self.descriptor.sid.0);
        let mut cfg = crate::mhrec::MhRecConfig::standard(
            session_uuid,
            self.host_incarnation,
            cols,
            rows,
            now_ms,
            self.local_recording_blob_budget_bytes,
        );
        if let Some(cap) = self.recording_session_cap_bytes {
            cfg.session_cap_bytes = cap;
        }
        match crate::mhrec::MhRecRecorder::recover_or_open(rec_dir, cfg) {
            Ok((rec, _report)) => {
                self.recording_state = rec.manifest().recording_state;
                self.last_reported_recording_bytes = rec.manifest().total_compressed_bytes;
                self.recorder = Some(rec);
            }
            Err(e) => {
                tracing::warn!(%e, "ssh-pty-host: failed to open MhRecRecorder; marking unavailable");
                self.recorder = None;
                self.recording_state = meshharbor_node_core::session::RecordingState::Unavailable;
            }
        }
    }

    fn make_hello(&self) -> IpcFrame {
        IpcFrame::HostHello(HostHelloFrame {
            ipc_min: IPC_VERSION,
            ipc_max: HOST_IPC_MAX_V2,
            build: env!("CARGO_PKG_VERSION").to_string(),
            descriptor_json: self.descriptor_json.clone(),
            seal: self.seal,
            state: self.state,
            s2c_head: self.ring.head_offset(),
            c2s_next: self.written_offset,
            attached: self.active_attach.is_some() || self.arbiter.active_writer().is_some(),
            child_pid: self.child_pid,
            exit_status: self.exit_status.clone(),
            persist: self.persist.clone(),
            scope_unit: self.scope_unit.clone(),
            job_name: self.job_name.clone(),
            host_incarnation: Some(self.host_incarnation),
            host_pid: Some(std::process::id()),
        })
    }

    fn run_as_from_spec(desc: &RunAsDescriptor) -> crate::exec::RunAs {
        match desc {
            RunAsDescriptor::Daemon => crate::exec::RunAs::Daemon,
            RunAsDescriptor::ConsoleUser => crate::exec::RunAs::ConsoleUser,
            RunAsDescriptor::Named { username, .. } => crate::exec::RunAs::Named(username.clone()),
        }
    }

    fn send_to_conn(&self, conn_id: u64, frame: IpcFrame) {
        if let Some(ch) = self.conns.get(&conn_id) {
            let _ = ch.tx.try_send(OutboundIpc::Frame(frame));
        }
    }

    fn send_raw_to_conn(&self, conn_id: u64, frame_type: u8, body: Vec<u8>) {
        if let Some(ch) = self.conns.get(&conn_id) {
            let _ = ch.tx.try_send(OutboundIpc::Raw(frame_type, body));
        }
    }

    fn disconnect_conn(&mut self, conn_id: u64) {
        self.conn_auth.remove(&conn_id);
        self.watchers.remove(&conn_id);
        self.session_event_subs.remove(&conn_id);
        self.established_stream_bindings.remove(&conn_id);
        if let Some(obs_id) = self.session_observers.remove(&conn_id) {
            self.arbiter.remove_observer(obs_id);
        }
        if let Some(ch) = self.conns.remove(&conn_id) {
            ch.reader_cancel.cancel();
        }
        if self.conns.is_empty() {
            self.enter_orphan_state();
        }
    }

    fn enter_detached_state(&mut self) {
        let now_ms = now_unix_ms();
        self.detached_since = Some(Instant::now());
        self.expires_at_ms = self.ttl.to_ms().map(|ms| now_ms.saturating_add(ms));
        self.detach_ttl = self.ttl.to_ms().map(Duration::from_millis);
        self.deadline_at = self.detach_ttl.map(|d| Instant::now() + d);
        if self.conns.is_empty() {
            self.enter_orphan_state();
        }
    }

    fn enter_orphan_state(&mut self) {
        let now_ms = now_unix_ms();
        self.orphan_since = Some(Instant::now());
        // **Invariant**: Orphaned PTY host inherits remaining detached TTL
        // (`7d` default or `None` for `forever`) — never a hidden 10-min kill!
        let rem_ms = SessionTtl::remaining_detach_ttl_ms(self.expires_at_ms, now_ms)
            .or_else(|| self.ttl.to_ms());
        self.orphan_ttl = SessionTtl::orphan_ttl_ms(rem_ms).map(Duration::from_millis);
    }

    /// Send a wire frame to the active controller AND all read-only watchers.
    /// Saturated watchers are dropped cleanly without affecting the controller;
    /// saturated controller queues drop cleanly so the client replays from `last_rx`.
    fn send_to_active(&mut self, frame: IpcFrame) {
        if let Some((conn_id, cand_id, tx)) = &self.active_attach
            && tx.try_send(OutboundIpc::Frame(frame.clone())).is_err()
        {
            let cid = *conn_id;
            let cand = *cand_id;
            self.active_attach = None;
            self.fence.release_owner(cand);
            self.enter_detached_state();
            self.disconnect_conn(cid);
        }
    }

    fn broadcast_output_frame(&mut self, frame: IpcFrame) {
        self.send_to_active(frame.clone());
        let mut drop_watchers = Vec::new();
        for (&wid, tx) in &self.watchers {
            if tx.try_send(OutboundIpc::Frame(frame.clone())).is_err() {
                drop_watchers.push(wid);
            }
        }
        for wid in drop_watchers {
            self.disconnect_conn(wid);
        }
    }

    /// Apply at most one bounded `64 KiB` slice from `vt_parse_backlog` to
    /// `profile_vt` so flood output yields cleanly to control/input frames (`I12`).
    fn drain_one_vt_slice(&mut self) -> bool {
        let Some(mut front) = self.vt_parse_backlog.pop_front() else {
            return false;
        };
        let cap = meshharbor_node_core::session::DEFAULT_VT_PARSE_SLICE_BYTES;
        if front.len() <= cap {
            self.profile_vt.process(&front);
        } else {
            let taken = self.profile_vt.process_bounded(&front, cap);
            let rest = front.split_off(taken);
            if !rest.is_empty() {
                self.vt_parse_backlog.push_front(rest);
            }
        }
        true
    }

    /// Drain all queued VT parse slices so `profile_vt.applied_offset()` catches
    /// up to exact `ring.head_offset()` right before constructing an immutable
    /// `[0, N)` [`SnapshotFrame`] (`I7`).
    fn flush_vt_backlog(&mut self) {
        while self.drain_one_vt_slice() {}
    }

    /// Construct an immutable continuation-equivalent [`SnapshotFrame`] strictly
    /// at `[0, at_offset)` where `at_offset == profile_vt.applied_offset()` (`I7`).
    fn capture_exact_snapshot(&mut self) -> meshharbor_node_core::session::SnapshotFrame {
        self.flush_vt_backlog();
        self.profile_vt.capture_snapshot()
    }

    /// Ingest raw PTY output bytes with exact `[0, N)` snapshot ordering (`I7`, `I12`),
    /// feed the live `MhRecRecorder` BEFORE feeding `data` into `profile_vt` so mandatory
    /// rotation keyframes capture exact boundary `[0, seq)` WITH `parser_carry` (`Board A F5`),
    /// and stream real output chunks to subscribed local viewers (`P1 #2`, `Board A F9`).
    fn ingest_pty_output(&mut self, data: Vec<u8>, now_ms: u64) {
        if let Some(prev_flushed) = self.flood_coalescer.flush_due(now_ms) {
            self.emit_coalesced(prev_flushed);
        }
        let seq = self.ring.push(&data);

        // Feed live `MhRecRecorder` STRICTLY BEFORE appending `data` to `vt_parse_backlog` /
        // `profile_vt` so any rotation keyframe captures exact boundary `[0, seq)` AND includes
        // `parser_carry` with ZERO duplicated output (`Board A F5`).
        if !data.is_empty() && self.recorder.is_some() {
            let mut rec = self.recorder.take().unwrap();
            let append_res = rec.append_output(
                now_ms,
                now_ms,
                seq,
                &data,
                Some(|expected_off: u64| {
                    let snap = self.capture_exact_snapshot();
                    debug_assert_eq!(
                        snap.at_offset, expected_off,
                        "recording keyframe boundary must equal exact chunk start offset"
                    );
                    // `snap.state` ALREADY includes `parser_carry` verbatim (via `capture_snapshot`
                    // -> `terminal_profile.rs`), so emit `snap.state` strictly ONCE (`Board A F5`)!
                    snap.state.to_vec()
                }),
            );
            match append_res {
                Ok(_) => {
                    let new_state = rec.manifest().recording_state;
                    let new_bytes = rec.manifest().total_compressed_bytes;
                    let changed = new_state != self.recording_state
                        || new_bytes != self.last_reported_recording_bytes;
                    self.recording_state = new_state;
                    self.last_reported_recording_bytes = new_bytes;
                    self.recorder = Some(rec);
                    if changed {
                        let session_id = uuid::Uuid::from_bytes(self.descriptor.sid.0);
                        self.push_session_event(SessionHostEventPush::RecordingUsage {
                            session_id,
                            disk_bytes: new_bytes,
                            recording_state: new_state,
                        });
                    }
                }
                Err(e) => {
                    tracing::warn!(%e, "ssh-pty-host: MhRecRecorder append failed; marking interrupted");
                    self.recording_state = meshharbor_node_core::session::RecordingState::Interrupted;
                    self.recorder = Some(rec);
                }
            }
        }

        self.vt.process(&data);
        for blk in self.command_tracker.feed_pty_output(&data, now_ms) {
            self.record_completed_command_block(blk);
        }
        if !data.is_empty() {
            self.vt_parse_backlog.push_back(data.clone());
            self.drain_one_vt_slice();
        }
        let out_gen = self.profile_vt.output_generation();
        self.arbiter
            .set_output_cursor(out_gen, self.ring.head_offset());

        // Push live output bytes to subscribed local streaming viewers (`P1 #2`, `Board A F9`).
        if !data.is_empty() {
            let mut off = seq;
            for chunk in data.chunks(MAX_DATA_CHUNK) {
                self.push_session_event(SessionHostEventPush::OutputChunk {
                    output_generation: out_gen,
                    start_offset: off,
                    bytes: chunk.to_vec(),
                });
                off = off.saturating_add(chunk.len() as u64);
            }
        }

        if let Some(coalesced) = self.flood_coalescer.ingest(seq, &data, now_ms) {
            self.emit_coalesced(coalesced);
        }
    }

    /// Emit pending explicit `OutputOverflow` notices and sticky terminal `Exited` events
    /// for any subscriber whose IPC queue previously saturated (`Board A F9`).
    fn flush_subscriber_overflow_notices(&mut self) {
        let out_gen = self.profile_vt.output_generation();
        let head_offset = self.ring.head_offset();
        let overflow_body = serde_json::to_vec(&SessionHostEventPush::OutputOverflow {
            output_generation: out_gen,
            head_offset,
        })
        .ok();
        for (&cid, st) in &mut self.session_event_subs {
            let Some(ch) = self.conns.get(&cid) else {
                continue;
            };
            if st.output_overflowed
                && let Some(ref ob) = overflow_body
                && ch
                    .tx
                    .try_send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, ob.clone()))
                    .is_ok()
            {
                st.output_overflowed = false;
            }
            if !st.output_overflowed
                && let Some(ref exit_body) = st.pending_exit_body
                && ch
                    .tx
                    .try_send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, exit_body.clone()))
                    .is_ok()
            {
                st.pending_exit_body = None;
            }
        }
    }

    fn push_session_event(&mut self, event: SessionHostEventPush) {
        self.flush_subscriber_overflow_notices();
        let Ok(body) = encode_session_ipc_json(&event) else {
            return;
        };
        let is_output = matches!(event, SessionHostEventPush::OutputChunk { .. });
        let is_snapshot = matches!(event, SessionHostEventPush::SnapshotReady(_));
        let is_exited = matches!(event, SessionHostEventPush::Exited { .. });
        let is_dir_event = matches!(
            event,
            SessionHostEventPush::CommandBlockCompleted(_)
                | SessionHostEventPush::StateDelta(_)
                | SessionHostEventPush::ViewerDelta { .. }
                | SessionHostEventPush::RecordingUsage { .. }
                | SessionHostEventPush::Exited { .. }
        );
        if is_exited {
            self.terminal_exit_body = Some(body.clone());
        }
        for (&cid, st) in &mut self.session_event_subs {
            let sub = &st.sub;
            let want = if is_output {
                sub.include_output
            } else if is_snapshot {
                sub.include_output || sub.include_snapshot
            } else if is_dir_event {
                sub.include_directory_events || sub.include_output
            } else {
                true
            };
            if want && let Some(ch) = self.conns.get(&cid) {
                if is_output && st.output_overflowed {
                    // Already flagged overflowed; wait for explicit `OutputOverflow` notice
                    // to clear before sending further stale-gap output chunks.
                    continue;
                }
                if is_exited && st.output_overflowed {
                    // Preserve ordering: deliver `OutputOverflow` before `Exited`, keeping
                    // `Exited` sticky so it is guaranteed to deliver once space opens!
                    st.pending_exit_body = Some(body.clone());
                    continue;
                }
                if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = ch
                    .tx
                    .try_send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, body.clone()))
                {
                    if is_output {
                        st.output_overflowed = true;
                    } else if is_exited {
                        // NEVER drop terminal `Exited` on a full subscriber channel (`Board A F9`)!
                        st.pending_exit_body = Some(body.clone());
                    }
                }
            }
        }
    }

    fn emit_viewer_delta_event(&mut self) {
        let session_id = uuid::Uuid::from_bytes(self.descriptor.sid.0);
        let writer_device = self
            .arbiter
            .active_writer()
            .and_then(|w| w.device_label.clone())
            .or_else(|| self.arbiter.active_writer().map(|w| w.principal_id.clone()));
        let attached_viewers =
            u32::from(self.arbiter.active_writer().is_some())
                .saturating_add(self.watchers.len() as u32)
                .saturating_add(self.session_observers.len() as u32);
        self.push_session_event(SessionHostEventPush::ViewerDelta {
            session_id,
            host_incarnation: self.host_incarnation,
            attached_viewers,
            writer_device,
        });
    }

    fn emit_coalesced(&mut self, out: CoalescedOutput) {
        match out {
            CoalescedOutput::Bytes {
                start_seq, data, ..
            } => {
                if self.active_attach.is_none() && self.watchers.is_empty() {
                    return;
                }
                let mut off = start_seq;
                for chunk in data.chunks(MAX_DATA_CHUNK) {
                    self.broadcast_output_frame(IpcFrame::Wire(WireFrame::Data {
                        stream: STREAM_STDOUT,
                        seq: off,
                        bytes: chunk.to_vec(),
                    }));
                    off = off.saturating_add(chunk.len() as u64);
                }
            }
            CoalescedOutput::SnapshotNeeded { end_seq, .. } => {
                if self.active_attach.is_none() && self.watchers.is_empty() {
                    return;
                }
                let max_snap_bytes =
                    meshharbor_node_core::pty_resume::MAX_FRAME_BYTES.saturating_sub(1024);
                let snap = self.capture_exact_snapshot();
                debug_assert_eq!(
                    snap.at_offset, end_seq,
                    "SnapshotFrame at_offset must match exact coalesced end_seq"
                );
                let safe_state = suppress_osc52_in_replay(snap.state.as_ref());
                if safe_state.len() <= max_snap_bytes {
                    self.broadcast_output_frame(IpcFrame::Wire(WireFrame::Snapshot {
                        at_seq: snap.at_offset,
                        alt_screen: snap.terminal_profile.active_is_alternate,
                        cols: snap.cols,
                        rows: snap.rows,
                        bytes: safe_state,
                    }));
                }
            }
        }
    }

    fn active_tx(&self) -> Option<mpsc::Sender<OutboundIpc>> {
        self.active_attach.as_ref().map(|(_, _, tx)| tx.clone())
    }

    fn conn_tx(&self, conn_id: u64) -> Option<mpsc::Sender<OutboundIpc>> {
        self.conns.get(&conn_id).map(|ch| ch.tx.clone())
    }

    fn is_active_conn(&self, conn_id: u64) -> bool {
        self.active_attach
            .as_ref()
            .is_some_and(|(id, _, _)| *id == conn_id)
    }

    fn build_state_resp(&self, ok: bool, error: Option<String>, text: Option<String>) -> HostStateRespV2 {
        let hints = self.vt.metadata_hints();
        HostStateRespV2 {
            ok,
            error,
            cwd: self.cached_cwd.clone().or(hints.cwd),
            fg_process: self.cached_fg_process.clone(),
            fg_cmdline: self.cached_fg_cmdline.clone(),
            title: self.cached_title.clone().or(hints.title),
            shell_integration: hints.shell_integration,
            meta_revision: self.meta_revision,
            s2c_head: self.ring.head_offset(),
            c2s_acked: self.written_offset,
            attached_clients: u32::from(
                self.active_attach.is_some() || self.arbiter.active_writer().is_some(),
            ),
            watcher_clients: (self.watchers.len() + self.session_observers.len()) as u32,
            alt_screen: self.vt.is_alternate_screen(),
            child_pid: self.child_pid,
            state: self.state,
            persistence: self.persistence.clone(),
            ttl: self.ttl,
            expires_at_ms: self.expires_at_ms,
            text,
            incomplete_drain: self.incomplete_drain,
            recording_state: Some(self.recording_state),
        }
    }

    fn record_completed_command_block(
        &mut self,
        block: meshharbor_node_core::session::CommandBlockRecord,
    ) {
        // Record command-block metadata marker inside live `MhRecRecorder` (`P1 #6`).
        if let Some(ref mut rec) = self.recorder
            && let Ok(payload) = serde_json::to_vec(&block)
        {
            let head = self.ring.head_offset();
            let ts = block.finished_at_unix_ms.unwrap_or(block.started_at_unix_ms);
            let _ = rec.append_frame_raw(
                crate::mhrec::FrameKind::CommandMarker,
                block.started_at_unix_ms,
                ts,
                head,
                head,
                &payload,
            );
        }
        let has_dir_sub = self
            .session_event_subs
            .values()
            .any(|st| st.sub.include_directory_events);
        if has_dir_sub {
            self.push_session_event(SessionHostEventPush::CommandBlockCompleted(block));
        } else {
            if self.completed_command_blocks.len() >= 100 {
                self.completed_command_blocks.pop_front();
            }
            self.completed_command_blocks.push_back(block);
        }
    }

    /// Refresh zero-dotfile OS metadata + OSC hints; increments `meta_revision`
    /// and returns `true` whenever any field changed.
    fn refresh_metadata(&mut self) -> bool {
        let os = self
            .child_pid
            .map(introspect::introspect_pty_child)
            .unwrap_or_default();
        if let Some(blk) = self
            .command_tracker
            .observe_process_metadata(&os, now_unix_ms())
        {
            self.record_completed_command_block(blk);
        }
        let hints = self.vt.metadata_hints();
        let (cwd, fg_process, fg_cmdline, title) = introspect::merge_metadata_with_osc(&os, &hints);
        let changed = cwd != self.cached_cwd
            || fg_process != self.cached_fg_process
            || fg_cmdline != self.cached_fg_cmdline
            || title != self.cached_title;
        if changed {
            self.cached_cwd = cwd.clone();
            self.cached_fg_process = fg_process.clone();
            self.cached_fg_cmdline = fg_cmdline;
            self.cached_title = title;
            self.meta_revision = self.meta_revision.saturating_add(1);
            let session_id = uuid::Uuid::from_bytes(self.descriptor.sid.0);
            self.push_session_event(SessionHostEventPush::StateDelta(
                meshharbor_node_core::session::DirectoryStateDelta {
                    session_id,
                    host_incarnation: self.host_incarnation,
                    cwd,
                    fg_process,
                    attachment_state: None,
                    recording_state: Some(self.recording_state),
                    writer_device: self
                        .arbiter
                        .active_writer()
                        .and_then(|w| w.device_label.clone()),
                    updated_at_unix_ms: now_unix_ms(),
                    recording_manifest: self.directory_recording_manifest_snapshot(),
                },
            ));
        }
        changed
    }

    /// Build a bounded in-memory [`DirectoryRecordingManifest`] snapshot from the live
    /// recorder without performing any disk I/O (serialized with all host events).
    fn directory_recording_manifest_snapshot(
        &self,
    ) -> Option<meshharbor_node_core::session::DirectoryRecordingManifest> {
        if self.local_recording_blob_budget_bytes == 0 {
            return Some(meshharbor_node_core::session::DirectoryRecordingManifest {
                completeness: "unavailable".to_string(),
                total_compressed_bytes: 0,
                sha256: String::new(),
                tail_excerpt: String::new(),
                frame_count: 0,
                keyframe_count: 0,
                retained_ranges: Vec::new(),
                gap_markers: Vec::new(),
                unavailable_reason: Some("zero_local_blob_budget".to_string()),
            });
        }
        let rec = self.recorder.as_ref()?;
        let man = rec.manifest();
        let completeness = match man.completeness {
            crate::mhrec::RecordingCompleteness::Complete => "complete",
            crate::mhrec::RecordingCompleteness::Compacted => "compacted",
            crate::mhrec::RecordingCompleteness::Interrupted => "interrupted",
            crate::mhrec::RecordingCompleteness::Unavailable => "unavailable",
        }
        .to_string();
        Some(meshharbor_node_core::session::DirectoryRecordingManifest {
            completeness,
            total_compressed_bytes: man.total_compressed_bytes,
            sha256: man.sha256.clone(),
            tail_excerpt: man.tail_excerpt.clone(),
            frame_count: man.frame_count,
            keyframe_count: man.keyframe_count,
            retained_ranges: man
                .retained_ranges
                .iter()
                .take(16)
                .map(|r| meshharbor_node_core::session::DirectoryRecordingRange {
                    start_offset: r.start_offset,
                    end_offset: r.end_offset,
                    ts_start_ms: r.ts_start_ms,
                    ts_end_ms: r.ts_end_ms,
                })
                .collect(),
            gap_markers: man
                .gap_markers
                .iter()
                .take(32)
                .map(|g| meshharbor_node_core::session::DirectoryRecordingGap {
                    gap_start_offset: g.gap_start_offset,
                    gap_end_offset: g.gap_end_offset,
                    dropped_frames: g.dropped_frames,
                    reason: g.reason.clone(),
                })
                .collect(),
            unavailable_reason: man.unavailable_reason.clone(),
        })
    }

    fn broadcast_meta_push(&self) {
        let resp = self.build_state_resp(true, None, None);
        if let Ok(body) = serde_json::to_vec(&resp) {
            for ch in self.conns.values() {
                if ch.v2_capable {
                    let _ = ch
                        .tx
                        .try_send(OutboundIpc::Raw(IPC_V2_META_PUSH, body.clone()));
                }
            }
        }
    }

    fn handle_query_v2(&mut self, conn_id: u64, query: HostQueryV2) {
        let resp = match query {
            HostQueryV2::QueryMeta => {
                self.refresh_metadata();
                self.build_state_resp(true, None, None)
            }
            HostQueryV2::Peek { lines } => {
                self.refresh_metadata();
                let max_lines = lines.clamp(1, 500);
                let raw = self.vt.contents().unwrap_or_default();
                let all: Vec<&str> = raw.lines().collect();
                let start = all.len().saturating_sub(max_lines);
                let text = all[start..].join("\n");
                self.build_state_resp(true, None, Some(text))
            }
            HostQueryV2::Tail { lines } => {
                self.refresh_metadata();
                let max_lines = lines.clamp(1, 1000);
                let raw_bytes = self
                    .ring
                    .read_from(self.ring.base_offset())
                    .unwrap_or_default();
                let clean = suppress_osc52_in_replay(&raw_bytes);
                let lossy = String::from_utf8_lossy(&clean);
                let all: Vec<&str> = lossy.lines().collect();
                let start = all.len().saturating_sub(max_lines);
                let text = all[start..].join("\n");
                self.build_state_resp(true, None, Some(text))
            }
            HostQueryV2::SendSignal { signal } => {
                if let Some(tx) = &self.sig_tx {
                    let _ = tx.try_send(HostProcessSignal::from(signal));
                    self.build_state_resp(true, None, None)
                } else {
                    self.build_state_resp(false, Some("session process is not running".into()), None)
                }
            }
            HostQueryV2::DetachController => {
                if let Some((old_id, old_cand, old_tx)) = self.active_attach.take() {
                    let _ = old_tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(
                        WireFrame::Notice(NoticeKind::Superseded),
                    )));
                    if let Some((_, lease, _)) = self.legacy_writer_lease.take() {
                        let _ = self.arbiter_dispatch_internal(
                            meshharbor_node_core::session::SessionControlIntent::Detach {
                                writer_gen: lease.writer_gen,
                                binding_gen: lease.binding_gen,
                                binding_id: lease.binding_id,
                            },
                            arbiter::CallerIdentity {
                                principal_id: self.descriptor.principal.clone(),
                                device_label: None,
                            },
                            now_unix_ms(),
                        );
                    }
                    self.fence.release_owner(old_cand);
                    self.enter_detached_state();
                    self.disconnect_conn(old_id);
                    self.meta_revision = self.meta_revision.saturating_add(1);
                    self.emit_viewer_delta_event();
                }
                self.build_state_resp(true, None, None)
            }
            HostQueryV2::UpdateTtl { ttl, expires_at_ms } => {
                let now_ms = now_unix_ms();
                self.ttl = ttl;
                self.expires_at_ms = match ttl {
                    SessionTtl::Forever => None,
                    SessionTtl::DurationSecs(secs) => {
                        expires_at_ms.or_else(|| Some(now_ms.saturating_add(secs.saturating_mul(1000))))
                    }
                };
                self.detach_ttl = ttl.to_ms().map(Duration::from_millis);
                let rem_ms = SessionTtl::remaining_detach_ttl_ms(self.expires_at_ms, now_ms);
                self.deadline_at = rem_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
                self.orphan_ttl = SessionTtl::orphan_ttl_ms(rem_ms).map(Duration::from_millis);
                self.meta_revision = self.meta_revision.saturating_add(1);
                self.build_state_resp(true, None, None)
            }
        };
        if let Ok(body) = serde_json::to_vec(&resp) {
            self.send_raw_to_conn(conn_id, IPC_V2_STATE_RESP, body);
        }
    }

    fn handle_spawn(&mut self, conn_id: u64, spec: SpawnSpec, ev_tx: &mpsc::Sender<InternalEvent>) {
        if self.state != HostState::AwaitingSpawn {
            self.send_to_conn(
                conn_id,
                IpcFrame::SpawnError(SpawnErrorFrame {
                    message: "host already spawned".into(),
                }),
            );
            return;
        }
        let (cols, rows) = clamp_dims(spec.cols, spec.rows);
        self.ring = ByteRing::new((spec.ring_bytes as usize).clamp(64 * 1024, 16 * 1024 * 1024));
        self.vt.resize(cols, rows);
        self.profile_vt.resize(cols, rows, 0);
        let run_as = Self::run_as_from_spec(&spec.run_as);
        let size = crate::pty::WinSize { cols, rows };
        #[cfg(unix)]
        let mut pty = match crate::pty::PtyProcess::spawn_with_env(
            spec.command.as_deref(),
            &spec.term,
            size,
            &run_as,
            &spec.env,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.send_to_conn(
                    conn_id,
                    IpcFrame::SpawnError(SpawnErrorFrame { message: e }),
                );
                return;
            }
        };
        #[cfg(windows)]
        let mut pty = match crate::pty::PtyProcess::spawn_with_env_and_job(
            spec.command.as_deref(),
            &spec.term,
            size,
            &run_as,
            &spec.env,
            self.job_name.as_deref(),
        ) {
            Ok(p) => p,
            Err(e) => {
                self.send_to_conn(
                    conn_id,
                    IpcFrame::SpawnError(SpawnErrorFrame { message: e }),
                );
                return;
            }
        };

        #[cfg(unix)]
        pty.hard_kill_on_drop();

        let pid = pty.child_pid().unwrap_or(0);
        self.child_pid = Some(pid);
        self.child_ever_spawned = true;
        let pty_handle = pty.handle();
        let write_handle = pty_handle.clone();
        self.pty_handle = Some(pty_handle);
        self.state = HostState::Running;
        self.termination_phase = TerminationPhase::Running;
        // Start live `MhRecRecorder` governed by session policy & node budget (`P1 #6`).
        self.init_live_recorder(cols, rows, now_unix_ms());

        // Dedicated single-owner OS writer task (`I5`): executes single low-level
        // `write_once()` (`libc::write` / `WriteFile`) calls and reports exact
        // `bytes_written` IMMEDIATELY on every partial or full write return so
        // `SessionArbiter` advances `written_offset` strictly on OS confirmation!
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(256);
        self.stdin_tx = Some(stdin_tx);
        let ack_tx = ev_tx.clone();
        tokio::spawn(async move {
            while let Some(op) = stdin_rx.recv().await {
                match op {
                    StdinOp::Data {
                        conn_id: cid,
                        is_session_input,
                        input_stream_id,
                        base_offset: _,
                        upto: _,
                        started_at,
                        bytes,
                    } => {
                        if bytes.is_empty() {
                            let _ = ack_tx
                                .send(InternalEvent::OsWriteProgress {
                                    conn_id: cid,
                                    is_session_input,
                                    input_stream_id,
                                    bytes_written: 0,
                                    finished: true,
                                    is_error: false,
                                    started_at,
                                })
                                .await;
                            continue;
                        }
                        let mut written: usize = 0;
                        let mut failed = false;
                        while written < bytes.len() {
                            match write_handle.write_once(&bytes[written..]).await {
                                Ok(0) => {
                                    failed = true;
                                    break;
                                }
                                Ok(n) => {
                                    written = written.saturating_add(n);
                                    let done = written >= bytes.len();
                                    let _ = ack_tx
                                        .send(InternalEvent::OsWriteProgress {
                                            conn_id: cid,
                                            is_session_input,
                                            input_stream_id,
                                            bytes_written: n,
                                            finished: done,
                                            is_error: false,
                                            started_at,
                                        })
                                        .await;
                                }
                                Err(_) => {
                                    failed = true;
                                    break;
                                }
                            }
                        }
                        if failed {
                            let _ = ack_tx
                                .send(InternalEvent::OsWriteProgress {
                                    conn_id: cid,
                                    is_session_input,
                                    input_stream_id,
                                    bytes_written: 0,
                                    finished: true,
                                    is_error: true,
                                    started_at,
                                })
                                .await;
                            break;
                        }
                    }
                    StdinOp::Eof => {
                        break;
                    }
                }
            }
            let _ = ack_tx.send(InternalEvent::StdinWriterClosed).await;
        });

        let (sig_tx, mut sig_rx) = mpsc::channel::<HostProcessSignal>(16);
        self.sig_tx = Some(sig_tx);

        // Spawn reader + waiter task owning `pty` so kill signal & bounded output drain work cleanly.
        let (kill_tx, mut kill_rx) = tokio::sync::oneshot::channel::<u32>();
        self.pty_kill_tx = Some(kill_tx);
        let out_tx = ev_tx.clone();
        let pty_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let exit_code: u32 = loop {
                tokio::select! {
                    biased;
                    grace = &mut kill_rx => {
                        let grace_ms = grace.unwrap_or(1500);
                        #[cfg(unix)]
                        {
                            pty.kill_group();
                            match tokio::time::timeout(
                                Duration::from_millis(u64::from(grace_ms.min(5000))),
                                pty.wait(),
                            ).await {
                                Ok(code) => break code,
                                Err(_) => {
                                    break pty
                                        .terminate_and_wait()
                                        .await
                                        .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
                                }
                            }
                        }
                        #[cfg(windows)]
                        {
                            let _ = grace_ms;
                            break pty
                                .terminate_and_wait()
                                .await
                                .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
                        }
                    }
                    Some(sig) = sig_rx.recv() => {
                        #[cfg(unix)]
                        {
                            let c_sig = match sig {
                                HostProcessSignal::Int => libc::SIGINT,
                                HostProcessSignal::Term => libc::SIGTERM,
                                HostProcessSignal::Hup => libc::SIGHUP,
                                HostProcessSignal::Kill => libc::SIGKILL,
                                HostProcessSignal::Quit => libc::SIGQUIT,
                            };
                            let _ = pty.signal_group(c_sig);
                        }
                        #[cfg(windows)]
                        {
                            match sig {
                                HostProcessSignal::Int => {
                                    let _ = pty.handle().send_ctrl_c();
                                }
                                HostProcessSignal::Term
                                | HostProcessSignal::Hup
                                | HostProcessSignal::Kill => {
                                    break pty
                                        .terminate_and_wait()
                                        .await
                                        .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
                                }
                                HostProcessSignal::Quit => {
                                    // SIGQUIT is unsupported on Windows; never silently map to SIGTERM (`Board A P2-C`).
                                }
                            }
                        }
                    }
                    res = pty.read(&mut buf) => {
                        match res {
                            Ok(0) | Err(_) => {
                                // Keep termination interruptible even AFTER PTY EOF: a child
                                // that closed stdout/stderr before exiting must still respond
                                // immediately to an incoming revoke/terminate escalation.
                                break tokio::select! {
                                    biased;
                                    grace = &mut kill_rx => {
                                        let grace_ms = grace.unwrap_or(1500);
                                        #[cfg(unix)]
                                        {
                                            pty.kill_group();
                                            match tokio::time::timeout(
                                                Duration::from_millis(u64::from(grace_ms.min(5000))),
                                                pty.wait(),
                                            ).await {
                                                Ok(code) => code,
                                                Err(_) => {
                                                    pty.terminate_and_wait()
                                                        .await
                                                        .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?
                                                }
                                            }
                                        }
                                        #[cfg(windows)]
                                        {
                                            let _ = grace_ms;
                                            pty.terminate_and_wait()
                                                .await
                                                .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?
                                        }
                                    }
                                    code = pty.wait() => code,
                                };
                            }
                            Ok(n) => {
                                let send_res = tokio::select! {
                                    biased;
                                    grace = &mut kill_rx => {
                                        let grace_ms = grace.unwrap_or(1500);
                                        #[cfg(unix)]
                                        {
                                            pty.kill_group();
                                            match tokio::time::timeout(
                                                Duration::from_millis(u64::from(grace_ms.min(5000))),
                                                pty.wait(),
                                            ).await {
                                                Ok(code) => break code,
                                                Err(_) => {
                                                    break pty
                                                        .terminate_and_wait()
                                                        .await
                                                        .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
                                                }
                                            }
                                        }
                                        #[cfg(windows)]
                                        {
                                            let _ = grace_ms;
                                            break pty
                                                .terminate_and_wait()
                                                .await
                                                .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
                                        }
                                    }
                                    r = out_tx.send(InternalEvent::PtyOutput(buf[..n].to_vec())) => r,
                                };
                                if send_res.is_err() {
                                    break pty
                                        .terminate_and_wait()
                                        .await
                                        .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
                                }
                            }
                        }
                    }
                }
            };
            // Bounded post-exit output drain integrated into process teardown (`P1 #15`):
            // on Windows 11 24H2+ (non-blocking ClosePseudoConsole) and Unix alike,
            // drain any remaining buffered output up to 2,000 ms / 2 MiB and forward
            // it BEFORE publishing exit, reporting `drain_status` truthfully!
            let (drained, drain_status) = pty
                .drain_until_eof(PTY_POST_EXIT_DRAIN_BUDGET, 2 * 1024 * 1024)
                .await;
            if !drained.is_empty() {
                let _ = out_tx.send(InternalEvent::PtyOutput(drained)).await;
            }
            let _ = out_tx
                .send(InternalEvent::PtyExited {
                    status: ExitStatusInfo::from_ssh_u32(exit_code),
                    drain_status,
                })
                .await;
            Ok(())
        });
        self.pty_task = Some(pty_task);

        self.send_to_conn(conn_id, IpcFrame::Spawned(SpawnedFrame { child_pid: pid }));
    }

    fn make_legacy_attach_v2(&self, conn_id: u64, req: AttachStartFrame) -> AttachStartV2 {
        let mut legacy_cand = [0xAAu8; 16];
        legacy_cand[8..16].copy_from_slice(&conn_id.to_be_bytes());
        let next_epoch = self.fence.current_epoch().next().value();
        let auth_px = self.conn_auth.get(&conn_id).copied().unwrap_or_default();
        AttachStartV2 {
            role: AttachRole::Takeover,
            epoch: next_epoch,
            candidate_id: legacy_cand,
            last_rx: req.last_rx,
            c2s_next_client: req.c2s_next_client,
            cols: req.cols,
            rows: req.rows,
            xpixel: auth_px.xpixel,
            ypixel: auth_px.ypixel,
            snapshot_allowed: req.snapshot_allowed,
            server_proof: req.server_proof,
        }
    }

    fn handle_attach(&mut self, conn_id: u64, req: AttachStartFrame) {
        let req_v2 = self.make_legacy_attach_v2(conn_id, req);
        self.handle_attach_inner(conn_id, req_v2, false);
    }

    fn handle_attach_v2(&mut self, conn_id: u64, req: AttachStartV2) {
        self.handle_attach_inner(conn_id, req, true);
    }

    /// Route all attach attempts directly through [`arbiter::SessionArbiter`];
    /// if an in-flight OS write has not yet resolved, ownership remains
    /// `QuiescencePending` fencing input until the OS writer returns — NEVER
    /// rolling back or promoting on a 200 ms timeout (`P1 #1`, `I6`).
    fn schedule_or_handle_attach(
        &mut self,
        conn_id: u64,
        req: AttachStartV2,
        extended_reply: bool,
    ) {
        self.handle_attach_inner(conn_id, req, extended_reply);
    }

    fn arbiter_dispatch_internal(
        &mut self,
        intent: meshharbor_node_core::session::SessionControlIntent,
        caller: arbiter::CallerIdentity,
        now_ms: u64,
    ) -> meshharbor_node_core::session::ControlOutcome {
        let req = meshharbor_node_core::session::SessionControlRequest {
            protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
            request_id: uuid::Uuid::new_v4(),
            issued_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms.saturating_add(60_000),
            request_digest: [0u8; 32],
            session: self.arbiter.session_key(),
            intent,
        }
        .with_computed_digest();
        let (outcome, effects) = self.arbiter.handle_control(&req, caller, now_ms);
        self.execute_arbiter_effects(effects, now_ms);
        outcome
    }

    fn execute_arbiter_effects(&mut self, effects: Vec<arbiter::ArbiterEffect>, now_ms: u64) {
        for eff in effects {
            match eff {
                arbiter::ArbiterEffect::ResizePty {
                    cols,
                    rows,
                    resize_seq,
                } => {
                    let (cols, rows) = clamp_dims(cols, rows);
                    self.vt.resize(cols, rows);
                    self.profile_vt.resize(cols, rows, resize_seq);
                    if let Some(handle) = &self.pty_handle {
                        let _ = handle.resize(crate::pty::WinSize { cols, rows });
                    }
                    if let Some(ref mut rec) = self.recorder {
                        let head = self.ring.head_offset();
                        let payload = serde_json::json!({ "cols": cols, "rows": rows })
                            .to_string()
                            .into_bytes();
                        let _ = rec.append_frame_raw(
                            crate::mhrec::FrameKind::Resize,
                            now_ms,
                            now_ms,
                            head,
                            head,
                            &payload,
                        );
                    }
                }
                arbiter::ArbiterEffect::SendSignal { sig } => {
                    let mapped = match sig {
                        meshharbor_node_core::session::ProcessSignal::Int => {
                            Some(HostProcessSignal::Int)
                        }
                        meshharbor_node_core::session::ProcessSignal::Term => {
                            Some(HostProcessSignal::Term)
                        }
                        meshharbor_node_core::session::ProcessSignal::Hup => {
                            Some(HostProcessSignal::Hup)
                        }
                        meshharbor_node_core::session::ProcessSignal::Kill => {
                            Some(HostProcessSignal::Kill)
                        }
                        meshharbor_node_core::session::ProcessSignal::Quit => {
                            #[cfg(unix)]
                            {
                                Some(HostProcessSignal::Quit)
                            }
                            #[cfg(not(unix))]
                            {
                                None
                            }
                        }
                        meshharbor_node_core::session::ProcessSignal::Winch => {
                            let (cols, rows) = self.arbiter.current_dimensions();
                            if let Some(handle) = &self.pty_handle {
                                let _ = handle.resize(crate::pty::WinSize { cols, rows });
                            }
                            None
                        }
                    };
                    if let (Some(kind), Some(tx)) = (mapped, &self.sig_tx) {
                        let _ = tx.try_send(kind);
                    }
                }
                arbiter::ArbiterEffect::KillProcess { force } => {
                    // `I6`: Kill NEVER clears `in_flight_os_write` or `QuiescencePending`!
                    self.terminate_child(if force { 0 } else { 1500 });
                }
                arbiter::ArbiterEffect::NotifyIncumbentRevoked { .. } => {
                    if let Some((old_id, _, old_tx)) = self.active_attach.take() {
                        let _ = old_tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(
                            WireFrame::Notice(NoticeKind::Superseded),
                        )));
                        self.legacy_writer_lease = None;
                        self.disconnect_conn(old_id);
                    }
                }
                arbiter::ArbiterEffect::NotifyHandoffRequested { .. } => {}
                arbiter::ArbiterEffect::QuiescencePromoted {
                    lease,
                    is_handoff_commit,
                    handoff_id,
                    confirmed_input_offset,
                } => {
                    self.handle_quiescence_promoted(
                        lease,
                        is_handoff_commit,
                        handoff_id,
                        confirmed_input_offset,
                        now_ms,
                    );
                }
            }
        }
    }

    fn current_active_binding_id(&self) -> Option<uuid::Uuid> {
        self.arbiter.active_writer().map(|w| {
            w.active_binding
                .as_ref()
                .map(|b| b.binding_id)
                .unwrap_or(w.last_binding_id)
        })
    }

    fn record_disconnected_handoff_binding(&mut self, binding_id: uuid::Uuid) {
        if self.disconnected_handoff_bindings.insert(binding_id) {
            while self.disconnected_handoff_binding_order.len() >= 128 {
                if let Some(oldest) = self.disconnected_handoff_binding_order.pop_front() {
                    self.disconnected_handoff_bindings.remove(&oldest);
                }
            }
            self.disconnected_handoff_binding_order
                .push_back(binding_id);
        }
    }

    fn find_subscribed_handoff_recipient(
        &self,
        recipient_binding_id: uuid::Uuid,
        handoff_id: Option<uuid::Uuid>,
    ) -> Option<u64> {
        self.session_event_subs.iter().find_map(|(&cid, st)| {
            let matches_bid = st.sub.handoff_binding_id == Some(recipient_binding_id);
            let matches_hid = handoff_id.is_some_and(|hid| st.sub.handoff_id == Some(hid));
            if matches_bid || matches_hid {
                Some(cid)
            } else {
                None
            }
        })
    }

    fn handle_quiescence_promoted(
        &mut self,
        lease: meshharbor_node_core::session::WriterLease,
        is_handoff_commit: bool,
        handoff_id: Option<uuid::Uuid>,
        confirmed_input_offset: u64,
        now_ms: u64,
    ) {
        let pending_owner = self.pending_quiescence_owner.take();
        // Transfer pending quiescence ownership ATOMICALLY into `established_stream_bindings`
        // STRICTLY BEFORE publishing `QuiescencePromoted` (`Board A F13`, `Board C #1`), so if
        // the promoted stream's IPC connection drops before reading the promotion frame,
        // `handle_conn_dropped` disconnects this exact `(writer_gen, binding_gen, binding_id)`
        // and NEVER leaves an orphan writer binding!
        let promoted_conn_id = pending_owner
            .filter(|o| self.session_event_subs.contains_key(&o.conn_id))
            .map(|o| o.conn_id)
            .or_else(|| {
                self.pending_session_control_quiesce
                    .as_ref()
                    .filter(|p| self.session_event_subs.contains_key(&p.conn_id))
                    .map(|p| p.conn_id)
            })
            .or_else(|| {
                if is_handoff_commit {
                    self.find_subscribed_handoff_recipient(lease.binding_id, handoff_id)
                } else {
                    None
                }
            });

        // If a handoff promoted after its subscribed recipient stream already disconnected,
        // clean up immediately via host cancellation/tombstone instead of leaving an orphan writer!
        if is_handoff_commit
            && promoted_conn_id.is_none()
            && self.disconnected_handoff_bindings.contains(&lease.binding_id)
        {
            if let Some(hid) = handoff_id {
                let (_, _, effects) = self.arbiter.cancel_handoff_transaction_authoritative(
                    hid,
                    "recipient_stream_disconnected",
                    true,
                    now_ms,
                );
                self.execute_arbiter_effects(effects, now_ms);
            } else {
                let _ = self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Disconnect {
                        writer_gen: lease.writer_gen,
                        binding_gen: lease.binding_gen,
                        binding_id: lease.binding_id,
                    },
                    arbiter::CallerIdentity {
                        principal_id: self.descriptor.principal.clone(),
                        device_label: None,
                    },
                    now_ms,
                );
            }
            self.emit_viewer_delta_event();
            return;
        }

        if let Some(owner_cid) = promoted_conn_id {
            self.established_stream_bindings.insert(
                owner_cid,
                (lease.writer_gen, lease.binding_gen, lease.binding_id),
            );
        }
        self.push_session_event(SessionHostEventPush::QuiescencePromoted {
            lease: lease.clone(),
            is_handoff_commit,
            handoff_id,
            confirmed_input_offset,
        });
        if let Some(pending) = self.pending_session_control_quiesce.take() {
            let active_binding_id = Some(lease.binding_id);
            let outcome = if is_handoff_commit {
                meshharbor_node_core::session::ControlOutcome::HandoffCommitted {
                    lease: lease.clone(),
                }
            } else {
                meshharbor_node_core::session::ControlOutcome::Granted {
                    lease: lease.clone(),
                }
            };
            let snapshot = pending
                .include_snapshot
                .then(|| self.capture_exact_snapshot());
            let resp = SessionControlIpcResponse {
                outcome,
                snapshot,
                host_incarnation: self.host_incarnation,
                confirmed_input_offset,
                active_binding_id,
            };
            if let Ok(body) = encode_session_ipc_json(&resp) {
                self.send_raw_to_conn(pending.conn_id, IPC_SESSION_CONTROL_RESP, body);
            }
            self.emit_viewer_delta_event();
            return;
        }
        if let Some(pending) = self.pending_legacy_quiesce_attach.take() {
            self.finish_legacy_attach_with_lease(pending, lease, now_ms);
        }
        self.emit_viewer_delta_event();
    }

    /// Elapsed `quiesce_wait_ms` on a session control request replies
    /// `ControlOutcome::QuiescencePending` while LEAVING `self.arbiter.quiesce_state`
    /// strictly `Pending` so replacement input stays fenced until the OS write resolves!
    fn flush_expired_session_control_quiesce_wait(&mut self) {
        let Some(pending) = self.pending_session_control_quiesce.take() else {
            return;
        };
        let resp = SessionControlIpcResponse {
            outcome: meshharbor_node_core::session::ControlOutcome::QuiescencePending {
                writer_gen: pending.writer_gen,
                binding_gen: pending.binding_gen,
                blocked_since_ms: pending.blocked_since_ms,
            },
            snapshot: None,
            host_incarnation: self.host_incarnation,
            confirmed_input_offset: self.arbiter.active_written_offset(),
            active_binding_id: self.current_active_binding_id(),
        };
        if let Ok(body) = serde_json::to_vec(&resp) {
            self.send_raw_to_conn(pending.conn_id, IPC_SESSION_CONTROL_RESP, body);
        }
    }

    /// Handle OS write progress/completion/error strictly through [`arbiter::SessionArbiter`].
    fn apply_os_write_progress(
        &mut self,
        conn_id: u64,
        is_session_input: bool,
        _input_stream_id: uuid::Uuid,
        bytes_written: usize,
        finished: bool,
        is_error: bool,
        started_at: Instant,
    ) {
        let now_ms = now_unix_ms();
        let report = if is_error {
            self.arbiter.on_os_write_error(bytes_written, now_ms)
        } else {
            self.arbiter
                .on_os_write_progress(bytes_written, finished, now_ms)
        };

        if let Some(ack) = report.ack {
            let legacy_base = self
                .legacy_writer_lease
                .as_ref()
                .filter(|(_, lease, _)| lease.input_stream_id == ack.input_stream_id)
                .map(|(_, _, base)| *base)
                .unwrap_or(0);
            let legacy_written = legacy_base.saturating_add(ack.written_offset);
            if !is_session_input {
                self.written_offset = self.written_offset.max(legacy_written);
            } else {
                self.written_offset = ack.written_offset;
            }
            if is_session_input {
                let pty_commit_ms = started_at.elapsed().as_secs_f64() * 1000.0;
                let msg = if is_error {
                    SessionInputIpcResponse::Failed {
                        written_offset: ack.written_offset,
                        detail: "pty os write failed".into(),
                    }
                } else {
                    SessionInputIpcResponse::Ack { ack, pty_commit_ms }
                };
                if let Ok(body) = serde_json::to_vec(&msg) {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                }
            } else {
                self.send_to_active(IpcFrame::Wire(WireFrame::Ack {
                    stream: STREAM_STDIN,
                    upto: self.written_offset,
                }));
                if !self.is_active_conn(conn_id) {
                    self.send_to_conn(
                        conn_id,
                        IpcFrame::Wire(WireFrame::Ack {
                            stream: STREAM_STDIN,
                            upto: self.written_offset,
                        }),
                    );
                }
            }
        } else if is_session_input && is_error {
            let msg = SessionInputIpcResponse::Failed {
                written_offset: self.arbiter.active_written_offset(),
                detail: "pty os write failed".into(),
            };
            if let Ok(body) = serde_json::to_vec(&msg) {
                self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
            }
        }

        if let Some(promoted) = report.promoted {
            self.execute_arbiter_effects(vec![promoted], now_ms);
        }

        if finished && !is_error && !self.arbiter.is_quiescence_pending() {
            self.drain_pending_stdin();
        }
    }

    fn handle_session_control_ipc(&mut self, conn_id: u64, req: SessionControlIpcRequest) {
        let now_ms = now_unix_ms();

        // Explicit unsupported signal rejection on Windows (`Board A P2-C`):
        // never silently execute `SIGQUIT` as `SIGTERM`.
        #[cfg(not(unix))]
        if matches!(
            req.request.intent,
            meshharbor_node_core::session::SessionControlIntent::Signal {
                sig: meshharbor_node_core::session::ProcessSignal::Quit
            }
        ) {
            let resp = SessionControlIpcResponse {
                outcome: meshharbor_node_core::session::ControlOutcome::Conflict {
                    detail: "SIGQUIT is unsupported on Windows".into(),
                },
                snapshot: None,
                host_incarnation: self.host_incarnation,
                confirmed_input_offset: self.arbiter.active_written_offset(),
                active_binding_id: self.current_active_binding_id(),
            };
            if let Ok(body) = serde_json::to_vec(&resp) {
                self.send_raw_to_conn(conn_id, IPC_SESSION_CONTROL_RESP, body);
            }
            return;
        }

        let quiesce_wait_ms = match &req.request.intent {
            meshharbor_node_core::session::SessionControlIntent::Attach { quiesce_wait_ms }
            | meshharbor_node_core::session::SessionControlIntent::Steal {
                quiesce_wait_ms, ..
            }
            | meshharbor_node_core::session::SessionControlIntent::CommitReconnect {
                quiesce_wait_ms,
                ..
            } => *quiesce_wait_ms,
            _ => 0,
        };
        let requested_binding_id = match &req.request.intent {
            meshharbor_node_core::session::SessionControlIntent::CommitReconnect {
                prepared_binding_id,
                ..
            } => Some(*prepared_binding_id),
            _ => None,
        };
        let is_watch = matches!(
            req.request.intent,
            meshharbor_node_core::session::SessionControlIntent::Watch
        );
        let caller = arbiter::CallerIdentity {
            principal_id: req.principal_id,
            device_label: req.device_label,
        };
        let (outcome, effects) = self.arbiter.handle_control(&req.request, caller, now_ms);
        self.execute_arbiter_effects(effects, now_ms);

        if is_watch
            && matches!(
                outcome,
                meshharbor_node_core::session::ControlOutcome::ObserverAttached { .. }
            )
        {
            let obs_id = uuid::Uuid::new_v4();
            self.arbiter.register_observer(obs_id);
            self.session_observers.insert(conn_id, obs_id);
        }

        if let meshharbor_node_core::session::ControlOutcome::QuiescencePending {
            writer_gen,
            binding_gen,
            ..
        } = outcome
            && self.session_event_subs.contains_key(&conn_id)
        {
            self.pending_quiescence_owner = Some(PendingQuiescenceOwner {
                conn_id,
                writer_gen,
                binding_gen,
                binding_id: requested_binding_id,
                handoff_id: None,
            });
        }

        if let meshharbor_node_core::session::ControlOutcome::QuiescencePending {
            writer_gen,
            binding_gen,
            blocked_since_ms,
        } = outcome
            && quiesce_wait_ms > 0
            && self.arbiter.has_in_flight_os_write()
        {
            if self.pending_session_control_quiesce.is_some() {
                self.flush_expired_session_control_quiesce_wait();
            }
            self.pending_session_control_quiesce = Some(PendingSessionControlQuiesce {
                conn_id,
                include_snapshot: req.include_snapshot,
                wait_deadline: Some(
                    tokio::time::Instant::now() + Duration::from_millis(u64::from(quiesce_wait_ms)),
                ),
                writer_gen,
                binding_gen,
                binding_id: requested_binding_id,
                blocked_since_ms,
            });
            return;
        }

        if matches!(
            req.request.intent,
            meshharbor_node_core::session::SessionControlIntent::Detach { .. }
                | meshharbor_node_core::session::SessionControlIntent::Disconnect { .. }
        ) {
            self.established_stream_bindings.remove(&conn_id);
        }

        if self.session_event_subs.contains_key(&conn_id)
            && let meshharbor_node_core::session::ControlOutcome::Granted { ref lease }
            | meshharbor_node_core::session::ControlOutcome::HandoffCommitted { ref lease } =
                outcome
        {
            self.established_stream_bindings.insert(
                conn_id,
                (lease.writer_gen, lease.binding_gen, lease.binding_id),
            );
        }

        let confirmed_input_offset = match &outcome {
            meshharbor_node_core::session::ControlOutcome::Granted { lease }
            | meshharbor_node_core::session::ControlOutcome::HandoffCommitted { lease } => {
                self.arbiter.written_offset_for(lease.input_stream_id)
            }
            _ => self.arbiter.active_written_offset(),
        };
        let snapshot = req
            .include_snapshot
            .then(|| self.capture_exact_snapshot());
        let resp = SessionControlIpcResponse {
            outcome,
            snapshot,
            host_incarnation: self.host_incarnation,
            confirmed_input_offset,
            active_binding_id: self.current_active_binding_id(),
        };
        if let Ok(body) = encode_session_ipc_json(&resp) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_CONTROL_RESP, body);
        }
        self.emit_viewer_delta_event();
    }

    fn handle_session_handoff_commit_ipc(
        &mut self,
        conn_id: u64,
        req: SessionHandoffCommitIpcRequest,
    ) {
        let now_ms = now_unix_ms();
        let handoff_id = req.handoff_id.unwrap_or_else(uuid::Uuid::new_v4);
        let recipient_caller = arbiter::CallerIdentity {
            principal_id: req.recipient_principal_id.clone(),
            device_label: req.recipient_device_label.clone(),
        };

        let live_recipient_cid =
            self.find_subscribed_handoff_recipient(req.recipient_binding_id, Some(handoff_id));

        // If a subscribed recipient for this exact `recipient_binding_id` already disconnected
        // before commit arrived, fail closed with cancellation tombstone rather than promoting an orphan!
        if live_recipient_cid.is_none()
            && self
                .disconnected_handoff_bindings
                .contains(&req.recipient_binding_id)
        {
            let (_, _, effects) = self.arbiter.cancel_handoff_transaction_authoritative(
                handoff_id,
                "recipient_stream_disconnected",
                true,
                now_ms,
            );
            self.execute_arbiter_effects(effects, now_ms);
            let resp = SessionControlIpcResponse {
                outcome: meshharbor_node_core::session::ControlOutcome::Conflict {
                    detail: "recipient_stream_disconnected".into(),
                },
                snapshot: None,
                host_incarnation: self.host_incarnation,
                confirmed_input_offset: self.arbiter.active_written_offset(),
                active_binding_id: self.current_active_binding_id(),
            };
            if let Ok(body) = encode_session_ipc_json(&resp) {
                self.send_raw_to_conn(conn_id, IPC_SESSION_CONTROL_RESP, body);
            }
            self.emit_viewer_delta_event();
            return;
        }

        let (final_outcome, effects) = self.arbiter.commit_handoff_transaction(
            handoff_id,
            req.expected_writer_gen,
            req.recipient_binding_id,
            recipient_caller,
            now_ms,
        );
        self.execute_arbiter_effects(effects, now_ms);

        // Associate parked `QuiescencePending` handoff with its subscribed recipient stream
        // connection so abrupt recipient disconnect cancels/tombstones before promotion (`Board C #1`)!
        if let meshharbor_node_core::session::ControlOutcome::QuiescencePending {
            writer_gen,
            binding_gen,
            ..
        } = final_outcome
            && let Some(owner_cid) = live_recipient_cid
        {
            self.pending_quiescence_owner = Some(PendingQuiescenceOwner {
                conn_id: owner_cid,
                writer_gen,
                binding_gen,
                binding_id: Some(req.recipient_binding_id),
                handoff_id: Some(handoff_id),
            });
        }

        let confirmed_input_offset = match &final_outcome {
            meshharbor_node_core::session::ControlOutcome::HandoffCommitted { lease } => {
                if let Some(owner_cid) = live_recipient_cid {
                    self.established_stream_bindings.insert(
                        owner_cid,
                        (lease.writer_gen, lease.binding_gen, lease.binding_id),
                    );
                }
                let offset = self.arbiter.written_offset_for(lease.input_stream_id);
                // Immediately notify the matching recipient stream of its committed writer lease
                // (`Board A F14`, `Board C #5`); unrelated viewers/observers ignore non-matching binding_id!
                self.push_session_event(SessionHostEventPush::QuiescencePromoted {
                    lease: lease.clone(),
                    is_handoff_commit: true,
                    handoff_id: Some(handoff_id),
                    confirmed_input_offset: offset,
                });
                offset
            }
            _ => self.arbiter.active_written_offset(),
        };

        let resp = SessionControlIpcResponse {
            outcome: final_outcome,
            snapshot: None,
            host_incarnation: self.host_incarnation,
            confirmed_input_offset,
            active_binding_id: self.current_active_binding_id(),
        };
        if let Ok(body) = encode_session_ipc_json(&resp) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_CONTROL_RESP, body);
        }
        self.emit_viewer_delta_event();
    }

    fn handle_session_handoff_cancel_ipc(
        &mut self,
        conn_id: u64,
        req: SessionHandoffCancelIpcRequest,
    ) {
        let now_ms = now_unix_ms();
        let revoke_if_committed =
            req.revoke_if_committed || req.reason.starts_with("account_epoch_changed");
        let (outcome, _affected, effects) = self
            .arbiter
            .cancel_handoff_transaction_authoritative(
                req.handoff_id,
                &req.reason,
                revoke_if_committed,
                now_ms,
            );
        self.execute_arbiter_effects(effects, now_ms);
        if matches!(
            outcome,
            arbiter::HostHandoffCancelOutcome::Cancelled
                | arbiter::HostHandoffCancelOutcome::SessionExited { .. }
        ) && self
            .pending_quiescence_owner
            .as_ref()
            .is_some_and(|o| o.handoff_id == Some(req.handoff_id))
        {
            self.pending_quiescence_owner = None;
        }
        let resp = SessionHandoffCancelIpcResponse {
            handoff_id: req.handoff_id,
            outcome,
            host_incarnation: self.host_incarnation,
        };
        if let Ok(body) = serde_json::to_vec(&resp) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_HANDOFF_CANCEL_RESP, body);
        }
        self.emit_viewer_delta_event();
    }

    fn handle_session_handoff_query_ipc(
        &self,
        conn_id: u64,
        req: SessionHandoffQueryIpcRequest,
    ) {
        let outcome = self.arbiter.handoff_outcome(req.handoff_id);
        let resp = SessionHandoffQueryIpcResponse {
            handoff_id: req.handoff_id,
            outcome,
            host_incarnation: self.host_incarnation,
        };
        if let Ok(body) = serde_json::to_vec(&resp) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_HANDOFF_QUERY_RESP, body);
        }
    }

    fn handle_session_notify_policy_ipc(
        &mut self,
        conn_id: u64,
        req: SessionNotifyPolicyIpcRequest,
    ) {
        self.notify_policy = req.policy;
        self.meta_revision = self.meta_revision.saturating_add(1);
        let resp = SessionControlIpcResponse {
            outcome: meshharbor_node_core::session::ControlOutcome::Ok,
            snapshot: None,
            host_incarnation: self.host_incarnation,
            confirmed_input_offset: self.arbiter.active_written_offset(),
            active_binding_id: self.current_active_binding_id(),
        };
        if let Ok(body) = encode_session_ipc_json(&resp) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_CONTROL_RESP, body);
        }
    }

    fn handle_session_recording_quota_ipc(
        &mut self,
        conn_id: u64,
        req: SessionRecordingQuotaIpcRequest,
    ) {
        self.local_recording_blob_budget_bytes = req.budget_bytes;
        if let Some(ref mut rec) = self.recorder {
            rec.update_node_blob_budget(req.budget_bytes);
            self.recording_state = rec.manifest().recording_state;
        }
        let ack = SessionRecordingQuotaIpcAck {
            applied_budget_bytes: self.local_recording_blob_budget_bytes,
            active_recording_state: self.recording_state,
        };
        if let Ok(body) = serde_json::to_vec(&ack) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_RECORDING_QUOTA_ACK, body);
        }
    }

    fn handle_session_quiesce_cancel_ipc(
        &mut self,
        conn_id: u64,
        req: SessionQuiesceCancelIpcRequest,
    ) {
        let now_ms = now_unix_ms();
        let _ = self.arbiter.cancel_pending_quiescence_grant(
            req.writer_gen,
            req.binding_gen,
            req.binding_id,
            req.handoff_id,
            now_ms,
        );
        if self
            .pending_quiescence_owner
            .as_ref()
            .is_some_and(|o| o.writer_gen == req.writer_gen && o.binding_gen == req.binding_gen)
        {
            self.pending_quiescence_owner = None;
        }
        if self
            .pending_session_control_quiesce
            .as_ref()
            .is_some_and(|p| p.writer_gen == req.writer_gen && p.binding_gen == req.binding_gen)
        {
            self.pending_session_control_quiesce = None;
        }
        let resp = SessionControlIpcResponse {
            outcome: meshharbor_node_core::session::ControlOutcome::Ok,
            snapshot: None,
            host_incarnation: self.host_incarnation,
            confirmed_input_offset: self.arbiter.active_written_offset(),
            active_binding_id: self.current_active_binding_id(),
        };
        if let Ok(body) = encode_session_ipc_json(&resp) {
            self.send_raw_to_conn(conn_id, IPC_SESSION_CONTROL_RESP, body);
        }
        self.emit_viewer_delta_event();
    }

    /// Tear down a disconnected IPC connection, actively cancelling any pending
    /// `QuiescencePending` promotion owned by `conn_id` so disconnect during delayed
    /// promotion NEVER leaves an orphan writer seat (`Board A F13`)!
    fn handle_conn_dropped(&mut self, conn_id: u64) {
        let dropped_sub = self.session_event_subs.remove(&conn_id);
        let was_subscribed_stream = dropped_sub.is_some();
        self.conn_auth.remove(&conn_id);
        self.watchers.remove(&conn_id);
        if let Some(obs_id) = self.session_observers.remove(&conn_id) {
            self.arbiter.remove_observer(obs_id);
        }
        self.conns.remove(&conn_id);
        if self
            .pending_legacy_quiesce_attach
            .as_ref()
            .is_some_and(|p| p.conn_id == conn_id)
        {
            self.pending_legacy_quiesce_attach = None;
        }
        let now_ms = now_unix_ms();
        if let Some(pending) = self
            .pending_session_control_quiesce
            .take_if(|p| p.conn_id == conn_id)
        {
            let _ = self.arbiter.cancel_pending_quiescence_grant(
                pending.writer_gen,
                pending.binding_gen,
                pending.binding_id,
                None,
                now_ms,
            );
            if self
                .pending_quiescence_owner
                .as_ref()
                .is_some_and(|o| o.conn_id == conn_id)
            {
                self.pending_quiescence_owner = None;
            }
        } else if was_subscribed_stream
            && let Some(owner) = self
                .pending_quiescence_owner
                .take_if(|o| o.conn_id == conn_id)
        {
            let _ = self.arbiter.cancel_pending_quiescence_grant(
                owner.writer_gen,
                owner.binding_gen,
                owner.binding_id,
                owner.handoff_id,
                now_ms,
            );
            if let Some(hid) = owner.handoff_id {
                let (_, _, effects) = self.arbiter.cancel_handoff_transaction_authoritative(
                    hid,
                    "recipient_stream_disconnected",
                    false,
                    now_ms,
                );
                self.execute_arbiter_effects(effects, now_ms);
            }
        }
        let had_established_binding = self.established_stream_bindings.contains_key(&conn_id);
        if !had_established_binding
            && let Some(ref sub_state) = dropped_sub
        {
            if let Some(rbid) = sub_state.sub.handoff_binding_id {
                self.record_disconnected_handoff_binding(rbid);
            }
            if let Some(hid) = sub_state.sub.handoff_id
                && self
                    .arbiter
                    .pending_quiescence_handoff_match(sub_state.sub.handoff_binding_id, Some(hid))
                    .is_some()
            {
                let (_, _, effects) = self.arbiter.cancel_handoff_transaction_authoritative(
                    hid,
                    "recipient_stream_disconnected",
                    false,
                    now_ms,
                );
                self.execute_arbiter_effects(effects, now_ms);
            }
        }
        if let Some((writer_gen, binding_gen, binding_id)) =
            self.established_stream_bindings.remove(&conn_id)
        {
            let _ = self.arbiter_dispatch_internal(
                meshharbor_node_core::session::SessionControlIntent::Disconnect {
                    writer_gen,
                    binding_gen,
                    binding_id,
                },
                arbiter::CallerIdentity {
                    principal_id: self.descriptor.principal.clone(),
                    device_label: None,
                },
                now_unix_ms(),
            );
            self.emit_viewer_delta_event();
        }
        if self
            .active_attach
            .as_ref()
            .is_some_and(|(id, _, _)| *id == conn_id)
        {
            if let Some((_, cand, _)) = self.active_attach.take() {
                self.fence.release_owner(cand);
            }
            if let Some((_, lease, _)) = self.legacy_writer_lease.take() {
                let _ = self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Disconnect {
                        writer_gen: lease.writer_gen,
                        binding_gen: lease.binding_gen,
                        binding_id: lease.binding_id,
                    },
                    arbiter::CallerIdentity {
                        principal_id: self.descriptor.principal.clone(),
                        device_label: None,
                    },
                    now_unix_ms(),
                );
            }
            self.enter_detached_state();
            self.emit_viewer_delta_event();
        }
        if self.conns.is_empty() {
            self.enter_orphan_state();
        }
    }

    fn handle_session_input_ipc(
        &mut self,
        conn_id: u64,
        frame: meshharbor_node_core::session::InputFrame,
    ) {
        let now_ms = now_unix_ms();
        let started_at = Instant::now();
        match self.arbiter.accept_input(&frame, now_ms) {
            arbiter::InputAcceptOutcome::WriteFresh {
                input_stream_id,
                start_offset,
                bytes,
            } => {
                if let Some(tx) = &self.stdin_tx
                    && let Ok(permit) = tx.try_reserve()
                {
                    let upto = start_offset.saturating_add(bytes.len() as u64);
                    self.queued_offset = upto;
                    self.received_offset = self.received_offset.max(upto);
                    permit.send(StdinOp::Data {
                        conn_id,
                        is_session_input: true,
                        input_stream_id,
                        base_offset: start_offset,
                        upto,
                        started_at,
                        bytes: bytes.to_vec(),
                    });
                } else {
                    // Roll back in-flight state via OS write error (0 bytes written) so arbiter stays consistent!
                    let report = self.arbiter.on_os_write_error(0, now_ms);
                    if let Some(promoted) = report.promoted {
                        self.execute_arbiter_effects(vec![promoted], now_ms);
                    }
                    let resp = SessionInputIpcResponse::Failed {
                        written_offset: self.arbiter.written_offset_for(input_stream_id),
                        detail: "pty stdin writer unavailable or saturated".into(),
                    };
                    if let Ok(body) = serde_json::to_vec(&resp) {
                        self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                    }
                }
            }
            arbiter::InputAcceptOutcome::AlreadyAcked(ack) => {
                let resp = SessionInputIpcResponse::Ack {
                    ack,
                    pty_commit_ms: 0.0,
                };
                if let Ok(body) = serde_json::to_vec(&resp) {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                }
            }
            arbiter::InputAcceptOutcome::RejectedQuiescencePending {
                writer_gen,
                binding_gen,
                blocked_since_ms,
            } => {
                let resp = SessionInputIpcResponse::QuiescencePending {
                    writer_gen,
                    binding_gen,
                    blocked_since_ms,
                };
                if let Ok(body) = serde_json::to_vec(&resp) {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                }
            }
            arbiter::InputAcceptOutcome::RejectedFenced => {
                if let Ok(body) = serde_json::to_vec(&SessionInputIpcResponse::Fenced) {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                }
            }
            arbiter::InputAcceptOutcome::RejectedWriteInFlight { written_offset } => {
                let resp = SessionInputIpcResponse::WriteInFlight { written_offset };
                if let Ok(body) = serde_json::to_vec(&resp) {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                }
            }
            arbiter::InputAcceptOutcome::RejectedOutOfOrderGap {
                expected_offset,
                got_offset,
            } => {
                let resp = SessionInputIpcResponse::OutOfOrderGap {
                    expected_offset,
                    got_offset,
                };
                if let Ok(body) = serde_json::to_vec(&resp) {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_INPUT_ACK, body);
                }
            }
        }
    }

    fn handle_session_subscribe_events(&mut self, conn_id: u64, sub: SessionSubscribeEventsRequest) {
        let include_dir = sub.include_directory_events;
        let include_snap = sub.include_snapshot;
        let wants_exit = sub.include_directory_events || sub.include_output;
        let sub_handoff_bid = sub.handoff_binding_id;
        let sub_handoff_id = sub.handoff_id;
        if let Some(rbid) = sub_handoff_bid {
            self.disconnected_handoff_bindings.remove(&rbid);
        }
        self.session_event_subs.insert(
            conn_id,
            SessionSubState {
                sub,
                output_overflowed: false,
                pending_exit_body: wants_exit
                    .then(|| self.terminal_exit_body.clone())
                    .flatten(),
            },
        );
        if self.pending_quiescence_owner.is_none()
            && (sub_handoff_bid.is_some() || sub_handoff_id.is_some())
            && let Some((writer_gen, binding_gen, binding_id, handoff_id)) = self
                .arbiter
                .pending_quiescence_handoff_match(sub_handoff_bid, sub_handoff_id)
        {
            self.pending_quiescence_owner = Some(PendingQuiescenceOwner {
                conn_id,
                writer_gen,
                binding_gen,
                binding_id: Some(binding_id),
                handoff_id,
            });
        }

        if include_dir {
            while let Some(blk) = self.completed_command_blocks.pop_front() {
                if let Ok(body) =
                    serde_json::to_vec(&SessionHostEventPush::CommandBlockCompleted(blk))
                {
                    self.send_raw_to_conn(conn_id, IPC_SESSION_EVENT_PUSH, body);
                }
            }
        }
        if include_snap {
            let snap = self.capture_exact_snapshot();
            if let Ok(body) = encode_session_ipc_json(&SessionHostEventPush::SnapshotReady(snap)) {
                self.send_raw_to_conn(conn_id, IPC_SESSION_EVENT_PUSH, body);
            }
        }
        self.flush_subscriber_overflow_notices();
    }

    fn handle_attach_inner(&mut self, conn_id: u64, req: AttachStartV2, v2_reply: bool) {
        let Some(tx) = self.conn_tx(conn_id) else {
            return;
        };
        let auth = self.conn_auth.remove(&conn_id).unwrap_or_default();

        // Cryptographically verify mutual `server_proof` BEFORE preemption,
        // replay, descriptor state mutation, or stdin injection!
        let proof_ok = match (
            self.resume_secret.as_deref(),
            auth.server_nonce,
            auth.client_nonce,
        ) {
            (Some(secret), Some(server_nonce), Some(client_nonce)) => verify_server_proof(
                secret,
                &self.descriptor.sid,
                &client_nonce,
                &server_nonce,
                &req.server_proof,
            ),
            _ => false,
        };
        if !proof_ok {
            let _ = tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(
                RefuseReason::BadProof,
            ))));
            self.disconnect_conn(conn_id);
            return;
        }

        let stream_role = match req.role {
            AttachRole::Controller => StreamRole::Active,
            AttachRole::Watch => StreamRole::Watcher,
            AttachRole::Takeover => StreamRole::Takeover,
        };
        let action = match self.fence.stage_candidate(
            req.candidate_id,
            AttachmentEpoch::new(req.epoch),
            stream_role,
        ) {
            Ok(act) => act,
            Err(FenceError::ActiveOwnerConflict { .. }) => {
                let _ = tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(
                    RefuseReason::Busy {
                        detail: "session already has an active controller; use --takeover or --watch"
                            .into(),
                    },
                ))));
                self.disconnect_conn(conn_id);
                return;
            }
            Err(FenceError::StaleEpoch { current, presented }) => {
                let _ = tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(
                    RefuseReason::Policy {
                        detail: format!(
                            "stale attachment epoch {presented} (current {current})"
                        ),
                    },
                ))));
                self.disconnect_conn(conn_id);
                return;
            }
            Err(FenceError::CandidateMismatch) => {
                let _ = tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(
                    RefuseReason::Internal {
                        detail: "attachment candidate mismatch".into(),
                    },
                ))));
                self.disconnect_conn(conn_id);
                return;
            }
        };

        let now_ms = now_unix_ms();
        let is_watcher = matches!(action, CandidateAction::AttachedWatcher { .. });
        let caller = arbiter::CallerIdentity {
            principal_id: self.descriptor.principal.clone(),
            device_label: None,
        };

        if is_watcher {
            let _ = self.arbiter_dispatch_internal(
                meshharbor_node_core::session::SessionControlIntent::Watch,
                caller,
                now_ms,
            );
            let effective_epoch = self.fence.current_epoch().value();
            self.finish_legacy_watcher_attach(conn_id, req, v2_reply, effective_epoch, tx);
            self.emit_viewer_delta_event();
            return;
        }

        let Ok(promoted) = self.fence.promote_candidate(req.candidate_id) else {
            self.disconnect_conn(conn_id);
            return;
        };
        let effective_epoch = promoted.value();

        // Preempt prior legacy connection cleanly BEFORE arbitrating ownership.
        let is_same_owner = matches!(action, CandidateAction::SameOwnerStaged { .. });
        if let Some((old_id, _old_cand, old_tx)) = self.active_attach.take()
            && old_id != conn_id
        {
            if matches!(action, CandidateAction::TakeoverStaged { .. }) {
                let _ = old_tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(
                    WireFrame::Notice(NoticeKind::Superseded),
                )));
            } else {
                self.disconnect_conn(old_id);
            }
        }
        self.pending_stdin.clear();

        // Route ownership transfer strictly through `SessionArbiter` (`P1 #1`, `I1..I6`):
        // - `SameOwnerStaged` -> `PrepareReconnect` + `CommitReconnect`
        // - `TakeoverStaged` (or occupied seat) -> `Steal`
        // - Vacant seat -> `Attach`
        let arbiter_outcome = if is_same_owner
            && let Some((_, ref prev_lease, _)) = self.legacy_writer_lease.clone()
        {
            match self.arbiter_dispatch_internal(
                meshharbor_node_core::session::SessionControlIntent::PrepareReconnect {
                    expected_writer_gen: prev_lease.writer_gen,
                    current_binding_gen: prev_lease.binding_gen,
                    current_binding_id: prev_lease.binding_id,
                },
                caller.clone(),
                now_ms,
            ) {
                meshharbor_node_core::session::ControlOutcome::PreparedReconnect {
                    writer_gen,
                    prepared_binding_id,
                    ..
                } => self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::CommitReconnect {
                        expected_writer_gen: writer_gen,
                        prepared_binding_id,
                        quiesce_wait_ms: 500,
                    },
                    caller,
                    now_ms,
                ),
                _ => self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Steal {
                        expected_writer_gen: None,
                        quiesce_wait_ms: 500,
                    },
                    caller,
                    now_ms,
                ),
            }
        } else if matches!(action, CandidateAction::TakeoverStaged { .. })
            || self.arbiter.active_writer().is_some()
            || self.arbiter.is_quiescence_pending()
        {
            if req.role == AttachRole::Controller && !is_same_owner {
                self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Attach {
                        quiesce_wait_ms: 500,
                    },
                    caller,
                    now_ms,
                )
            } else {
                self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Steal {
                        expected_writer_gen: None,
                        quiesce_wait_ms: 500,
                    },
                    caller,
                    now_ms,
                )
            }
        } else {
            self.arbiter_dispatch_internal(
                meshharbor_node_core::session::SessionControlIntent::Attach {
                    quiesce_wait_ms: 500,
                },
                caller,
                now_ms,
            )
        };

        match arbiter_outcome {
            meshharbor_node_core::session::ControlOutcome::Granted { lease }
            | meshharbor_node_core::session::ControlOutcome::HandoffCommitted { lease } => {
                let pending = PendingLegacyQuiesceAttach {
                    conn_id,
                    req,
                    v2_reply,
                    auth,
                    effective_epoch,
                };
                self.finish_legacy_attach_with_lease(pending, lease, now_ms);
                self.emit_viewer_delta_event();
            }
            meshharbor_node_core::session::ControlOutcome::QuiescencePending { .. } => {
                // `I6` Universal Quiescence Barrier: an OS write is STILL in flight!
                // Park replacement attach WITHOUT any 200ms rollback override — ownership
                // stays `QuiescencePending` fencing replacement input until the OS writer
                // actually resolves (`apply_os_write_progress`)!
                self.legacy_writer_lease = None;
                self.pending_legacy_quiesce_attach = Some(PendingLegacyQuiesceAttach {
                    conn_id,
                    req,
                    v2_reply,
                    auth,
                    effective_epoch,
                });
            }
            meshharbor_node_core::session::ControlOutcome::WriterOccupied { .. } => {
                let _ = tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(
                    RefuseReason::Busy {
                        detail: "session already has an active writer; use --takeover or --watch"
                            .into(),
                    },
                ))));
                self.fence.release_owner(req.candidate_id);
                self.disconnect_conn(conn_id);
            }
            other => {
                let _ = tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(
                    RefuseReason::Policy {
                        detail: format!("session arbiter refused attach: {other:?}"),
                    },
                ))));
                self.fence.release_owner(req.candidate_id);
                self.disconnect_conn(conn_id);
            }
        }
    }

    fn finish_legacy_watcher_attach(
        &mut self,
        conn_id: u64,
        req: AttachStartV2,
        v2_reply: bool,
        effective_epoch: u64,
        tx: mpsc::Sender<OutboundIpc>,
    ) {
        let _ = self.flood_coalescer.force_flush();
        let offline_secs = self
            .detached_since
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        let can_replay = self.ring.can_replay_from(req.last_rx);
        let gap_bytes = self.ring.gap_from(req.last_rx);
        let max_snap_bytes = meshharbor_node_core::pty_resume::MAX_FRAME_BYTES.saturating_sub(1024);
        let (replay_kind, snapshot_payload) = if can_replay {
            (ReplayKind::Bytes, None)
        } else if req.snapshot_allowed {
            let exact_snap = self.capture_exact_snapshot();
            let safe_bytes = suppress_osc52_in_replay(exact_snap.state.as_ref());
            if safe_bytes.len() <= max_snap_bytes {
                (ReplayKind::Snapshot, Some((exact_snap, safe_bytes)))
            } else if self.vt.is_healthy()
                && let Some(fallback) = self.vt.snapshot(gap_bytes, offline_secs)
                && fallback.len() <= max_snap_bytes
            {
                (ReplayKind::Snapshot, Some((exact_snap, fallback)))
            } else {
                (ReplayKind::Bytes, None)
            }
        } else {
            (ReplayKind::Bytes, None)
        };
        let replay_base_seq = if let Some((ref snap, _)) = snapshot_payload {
            snap.at_offset
        } else {
            req.last_rx.max(self.ring.base_offset())
        };
        let c2s_acked = self.written_offset;
        let attached_send_ok = if v2_reply {
            let v2_msg = AttachedV2Host {
                server_proof: req.server_proof,
                replay: replay_kind,
                replay_base_seq,
                s2c_head: self.ring.head_offset(),
                gap_bytes,
                c2s_acked,
                epoch: effective_epoch,
                role: req.role,
            };
            serde_json::to_vec(&v2_msg)
                .ok()
                .is_some_and(|body| tx.try_send(OutboundIpc::Raw(IPC_V2_ATTACHED, body)).is_ok())
        } else {
            let attached =
                WireFrame::Attached(meshharbor_node_core::pty_resume::frame::AttachedFrame {
                    server_proof: req.server_proof,
                    replay: replay_kind,
                    gap_bytes,
                    c2s_acked,
                });
            tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(attached)))
                .is_ok()
        };
        if !attached_send_ok {
            self.disconnect_conn(conn_id);
            return;
        }
        if !self.send_attach_replay_frames(&tx, &req, snapshot_payload) {
            self.disconnect_conn(conn_id);
            return;
        }
        if let Some(status) = &self.exit_status
            && tx
                .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Exited(
                    status.clone(),
                ))))
                .is_err()
        {
            self.disconnect_conn(conn_id);
            return;
        }
        self.watchers.insert(conn_id, tx);
        self.meta_revision = self.meta_revision.saturating_add(1);
    }

    fn finish_legacy_attach_with_lease(
        &mut self,
        pending: PendingLegacyQuiesceAttach,
        lease: meshharbor_node_core::session::WriterLease,
        now_ms: u64,
    ) {
        let conn_id = pending.conn_id;
        let req = pending.req;
        let v2_reply = pending.v2_reply;
        let auth = pending.auth;
        let effective_epoch = pending.effective_epoch;
        let Some(tx) = self.conn_tx(conn_id) else {
            let _ = self.arbiter_dispatch_internal(
                meshharbor_node_core::session::SessionControlIntent::Detach {
                    writer_gen: lease.writer_gen,
                    binding_gen: lease.binding_gen,
                    binding_id: lease.binding_id,
                },
                arbiter::CallerIdentity {
                    principal_id: self.descriptor.principal.clone(),
                    device_label: None,
                },
                now_ms,
            );
            return;
        };

        let _ = self.flood_coalescer.force_flush();
        let offline_secs = self
            .detached_since
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        self.detached_since = None;
        self.orphan_since = None;

        let (cols, rows) = clamp_dims(req.cols, req.rows);
        let can_replay = self.ring.can_replay_from(req.last_rx);
        let gap_bytes = self.ring.gap_from(req.last_rx);
        let max_snap_bytes = meshharbor_node_core::pty_resume::MAX_FRAME_BYTES.saturating_sub(1024);
        let (replay_kind, snapshot_payload) = if can_replay {
            (ReplayKind::Bytes, None)
        } else if req.snapshot_allowed {
            let exact_snap = self.capture_exact_snapshot();
            let safe_bytes = suppress_osc52_in_replay(exact_snap.state.as_ref());
            if safe_bytes.len() <= max_snap_bytes {
                (ReplayKind::Snapshot, Some((exact_snap, safe_bytes)))
            } else if self.vt.is_healthy()
                && let Some(fallback) = self.vt.snapshot(gap_bytes, offline_secs)
                && fallback.len() <= max_snap_bytes
            {
                (ReplayKind::Snapshot, Some((exact_snap, fallback)))
            } else {
                (ReplayKind::Bytes, None)
            }
        } else {
            (ReplayKind::Bytes, None)
        };

        let replay_base_seq = if let Some((ref snap, _)) = snapshot_payload {
            snap.at_offset
        } else {
            req.last_rx.max(self.ring.base_offset())
        };

        // Reconcile the legacy monotonic byte stream cursor to exact OS-committed `written_offset`:
        // `SessionArbiter` assigns a fresh `input_stream_id` per `writer_gen` (starting at offset 0),
        // while keeping `legacy_stream_base = self.written_offset` preserves exact cumulative
        // `c2s_acked` continuity for legacy clients!
        let arbiter_stream_written = self.arbiter.written_offset_for(lease.input_stream_id);
        let legacy_stream_base = if arbiter_stream_written == 0 {
            self.written_offset
        } else {
            self.written_offset.saturating_sub(arbiter_stream_written)
        };
        self.queued_offset = self.written_offset;
        self.received_offset = self.written_offset;
        let c2s_acked = self.written_offset;

        let attached_send_ok = if v2_reply {
            let v2_msg = AttachedV2Host {
                server_proof: req.server_proof,
                replay: replay_kind,
                replay_base_seq,
                s2c_head: self.ring.head_offset(),
                gap_bytes,
                c2s_acked,
                epoch: effective_epoch,
                role: req.role,
            };
            serde_json::to_vec(&v2_msg)
                .ok()
                .is_some_and(|body| tx.try_send(OutboundIpc::Raw(IPC_V2_ATTACHED, body)).is_ok())
        } else {
            let attached =
                WireFrame::Attached(meshharbor_node_core::pty_resume::frame::AttachedFrame {
                    server_proof: req.server_proof,
                    replay: replay_kind,
                    gap_bytes,
                    c2s_acked,
                });
            tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(attached)))
                .is_ok()
        };
        if !attached_send_ok {
            self.disconnect_conn(conn_id);
            self.fence.release_owner(req.candidate_id);
            self.enter_detached_state();
            return;
        }

        let snap_alt = snapshot_payload
            .as_ref()
            .map(|(s, _)| s.terminal_profile.active_is_alternate)
            .unwrap_or(false);
        if !self.send_attach_replay_frames(&tx, &req, snapshot_payload) {
            self.disconnect_conn(conn_id);
            self.fence.release_owner(req.candidate_id);
            self.enter_detached_state();
            return;
        }
        if snap_alt && let Some(handle) = &self.pty_handle {
            let tweak = if cols > 2 { cols - 1 } else { cols + 1 };
            let _ = handle.resize(crate::pty::WinSize { cols: tweak, rows });
        }

        // Route controller geometry change through `SessionArbiter::Resize` (`P1 #1`, `P1 #6`)!
        let xp = if req.xpixel > 0 { req.xpixel } else { auth.xpixel };
        let yp = if req.ypixel > 0 { req.ypixel } else { auth.ypixel };
        self.legacy_resize_seq = self.legacy_resize_seq.saturating_add(1);
        let _ = self.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Resize {
                writer_gen: lease.writer_gen,
                binding_gen: lease.binding_gen,
                binding_id: lease.binding_id,
                resize_seq: self.legacy_resize_seq,
                cols,
                rows,
            },
            arbiter::CallerIdentity {
                principal_id: self.descriptor.principal.clone(),
                device_label: None,
            },
            now_ms,
        );
        if (xp > 0 || yp > 0)
            && let Some(handle) = &self.pty_handle
        {
            let _ = handle.resize_with_pixels(crate::pty::WinSize { cols, rows }, xp, yp);
        }

        if let Some(status) = &self.exit_status
            && tx
                .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Exited(
                    status.clone(),
                ))))
                .is_err()
        {
            self.disconnect_conn(conn_id);
            self.fence.release_owner(req.candidate_id);
            self.enter_detached_state();
            return;
        }

        self.active_attach = Some((conn_id, req.candidate_id, tx));
        self.legacy_writer_lease = Some((conn_id, lease, legacy_stream_base));
        self.meta_revision = self.meta_revision.saturating_add(1);
    }

    fn send_attach_replay_frames(
        &self,
        tx: &mpsc::Sender<OutboundIpc>,
        req: &AttachStartV2,
        snapshot_payload: Option<(meshharbor_node_core::session::SnapshotFrame, Vec<u8>)>,
    ) -> bool {
        match snapshot_payload {
            Some((exact_snap, bytes)) => {
                let alt = exact_snap.terminal_profile.active_is_alternate;
                tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Snapshot {
                    at_seq: exact_snap.at_offset,
                    alt_screen: alt,
                    cols: exact_snap.cols,
                    rows: exact_snap.rows,
                    bytes,
                })))
                .is_ok()
            }
            None => {
                let start = req.last_rx.max(self.ring.base_offset());
                if let Some(missed) = self.ring.read_from(start) {
                    let is_replaying_history = start < self.ring.head_offset();
                    let replay_bytes = if is_replaying_history {
                        suppress_osc52_in_replay(&missed)
                    } else {
                        missed
                    };
                    let total_orig_end = self.ring.head_offset();
                    let mut seq = start;
                    let total_chunks = replay_bytes.chunks(MAX_DATA_CHUNK).len();
                    for (idx, chunk) in replay_bytes.chunks(MAX_DATA_CHUNK).enumerate() {
                        let send_seq = if idx + 1 == total_chunks
                            && seq.saturating_add(chunk.len() as u64) < total_orig_end
                        {
                            total_orig_end.saturating_sub(chunk.len() as u64)
                        } else {
                            seq
                        };
                        if tx
                            .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Data {
                                stream: STREAM_STDOUT,
                                seq: send_seq,
                                bytes: chunk.to_vec(),
                            })))
                            .is_err()
                        {
                            return false;
                        }
                        seq = send_seq.saturating_add(chunk.len() as u64);
                    }
                }
                true
            }
        }
    }

    fn submit_legacy_stdin_via_arbiter(&mut self, conn_id: u64, seq: u64, bytes: &[u8]) {
        // NOTE (`Board A F15`): `self.stdin_eof` rejects NEW arrivals in `handle_wire`, NOT
        // previously queued entries draining out of `self.pending_stdin`!
        if self.arbiter.is_quiescence_pending() {
            self.send_to_conn(
                conn_id,
                IpcFrame::Wire(WireFrame::Ack {
                    stream: STREAM_STDIN,
                    upto: self.written_offset,
                }),
            );
            return;
        }
        let Some((lease_conn, lease, base)) = self.legacy_writer_lease.clone() else {
            self.send_to_conn(
                conn_id,
                IpcFrame::Wire(WireFrame::Ack {
                    stream: STREAM_STDIN,
                    upto: self.written_offset,
                }),
            );
            return;
        };
        if lease_conn != conn_id {
            return;
        }
        if bytes.is_empty() {
            self.send_to_conn(
                conn_id,
                IpcFrame::Wire(WireFrame::Ack {
                    stream: STREAM_STDIN,
                    upto: self.written_offset,
                }),
            );
            return;
        }
        let end_seq = seq.saturating_add(bytes.len() as u64);
        if end_seq <= base {
            self.send_to_conn(
                conn_id,
                IpcFrame::Wire(WireFrame::Ack {
                    stream: STREAM_STDIN,
                    upto: self.written_offset,
                }),
            );
            return;
        }
        let (rel_off, rel_slice): (u64, &[u8]) = if seq < base {
            let skip = (base - seq) as usize;
            (0, &bytes[skip..])
        } else {
            (seq - base, bytes)
        };

        let frame = meshharbor_node_core::session::InputFrame {
            session: self.arbiter.session_key(),
            writer_gen: lease.writer_gen,
            binding_gen: lease.binding_gen,
            binding_id: lease.binding_id,
            input_stream_id: lease.input_stream_id,
            offset: rel_off,
            bytes: bytes::Bytes::copy_from_slice(rel_slice),
        };
        let now_ms = now_unix_ms();
        match self.arbiter.accept_input(&frame, now_ms) {
            arbiter::InputAcceptOutcome::WriteFresh {
                input_stream_id,
                start_offset,
                bytes: fresh,
            } => {
                if let Some(tx) = &self.stdin_tx
                    && let Ok(permit) = tx.try_reserve()
                {
                    let upto = base
                        .saturating_add(start_offset)
                        .saturating_add(fresh.len() as u64);
                    self.queued_offset = self.queued_offset.max(upto);
                    self.received_offset = self.received_offset.max(upto);
                    permit.send(StdinOp::Data {
                        conn_id,
                        is_session_input: false,
                        input_stream_id,
                        base_offset: base.saturating_add(start_offset),
                        upto,
                        started_at: Instant::now(),
                        bytes: fresh.to_vec(),
                    });
                } else {
                    let report = self.arbiter.on_os_write_error(0, now_ms);
                    if let Some(promoted) = report.promoted {
                        self.execute_arbiter_effects(vec![promoted], now_ms);
                    }
                    if self.pending_stdin.len() < 256 {
                        self.pending_stdin.push_back((conn_id, seq, bytes.to_vec()));
                    } else {
                        self.send_to_conn(
                            conn_id,
                            IpcFrame::Wire(WireFrame::Ack {
                                stream: STREAM_STDIN,
                                upto: self.written_offset,
                            }),
                        );
                    }
                }
            }
            arbiter::InputAcceptOutcome::AlreadyAcked(_) => {
                self.send_to_conn(
                    conn_id,
                    IpcFrame::Wire(WireFrame::Ack {
                        stream: STREAM_STDIN,
                        upto: self.written_offset,
                    }),
                );
            }
            arbiter::InputAcceptOutcome::RejectedWriteInFlight { .. } => {
                if self.pending_stdin.len() < 256 {
                    self.pending_stdin.push_back((conn_id, seq, bytes.to_vec()));
                } else {
                    self.send_to_conn(
                        conn_id,
                        IpcFrame::Wire(WireFrame::Ack {
                            stream: STREAM_STDIN,
                            upto: self.written_offset,
                        }),
                    );
                }
            }
            arbiter::InputAcceptOutcome::RejectedQuiescencePending { .. }
            | arbiter::InputAcceptOutcome::RejectedFenced
            | arbiter::InputAcceptOutcome::RejectedOutOfOrderGap { .. } => {
                self.send_to_conn(
                    conn_id,
                    IpcFrame::Wire(WireFrame::Ack {
                        stream: STREAM_STDIN,
                        upto: self.written_offset,
                    }),
                );
            }
        }
    }

    fn handle_wire(&mut self, conn_id: u64, wf: WireFrame) -> bool {
        let is_active = self.is_active_conn(conn_id);
        match wf {
            WireFrame::Hello(h) => {
                self.conn_auth.entry(conn_id).or_default().server_nonce = Some(h.server_nonce);
            }
            WireFrame::Attach(a) => {
                let st = self.conn_auth.entry(conn_id).or_default();
                st.client_nonce = Some(a.client_nonce);
                st.xpixel = a.xpixel;
                st.ypixel = a.ypixel;
            }
            WireFrame::Data { stream, seq, bytes } if stream == STREAM_STDIN && is_active => {
                // Reject NEW stdin arrivals after EOF while allowing previously queued
                // entries in `self.pending_stdin` to drain completely (`Board A F15`).
                if self.stdin_tx.is_none() || self.stdin_eof {
                    self.send_to_conn(
                        conn_id,
                        IpcFrame::Wire(WireFrame::Ack {
                            stream: STREAM_STDIN,
                            upto: self.written_offset,
                        }),
                    );
                } else if self.pending_stdin.is_empty() {
                    self.submit_legacy_stdin_via_arbiter(conn_id, seq, &bytes);
                } else if self.pending_stdin.len() < 256 {
                    self.pending_stdin.push_back((conn_id, seq, bytes));
                    self.drain_pending_stdin();
                } else {
                    self.send_to_conn(
                        conn_id,
                        IpcFrame::Wire(WireFrame::Ack {
                            stream: STREAM_STDIN,
                            upto: self.written_offset,
                        }),
                    );
                }
            }
            WireFrame::Ack { stream, upto } if stream == STREAM_STDOUT && is_active => {
                self.s2c_acked = self.s2c_acked.max(upto);
            }
            WireFrame::ExitAck if is_active => {
                if matches!(
                    self.termination_phase,
                    TerminationPhase::ExitedPendingAck { .. }
                ) {
                    self.termination_phase = TerminationPhase::Closed;
                    return true;
                }
            }
            WireFrame::Resize { cols, rows } if is_active => {
                if let Some((_, lease, _)) = self.legacy_writer_lease.clone() {
                    self.legacy_resize_seq = self.legacy_resize_seq.saturating_add(1);
                    let _ = self.arbiter_dispatch_internal(
                        meshharbor_node_core::session::SessionControlIntent::Resize {
                            writer_gen: lease.writer_gen,
                            binding_gen: lease.binding_gen,
                            binding_id: lease.binding_id,
                            resize_seq: self.legacy_resize_seq,
                            cols,
                            rows,
                        },
                        arbiter::CallerIdentity {
                            principal_id: self.descriptor.principal.clone(),
                            device_label: None,
                        },
                        now_unix_ms(),
                    );
                }
            }
            WireFrame::ResizePx {
                cols,
                rows,
                xpixel,
                ypixel,
            } if is_active => {
                if let Some((_, lease, _)) = self.legacy_writer_lease.clone() {
                    self.legacy_resize_seq = self.legacy_resize_seq.saturating_add(1);
                    let _ = self.arbiter_dispatch_internal(
                        meshharbor_node_core::session::SessionControlIntent::Resize {
                            writer_gen: lease.writer_gen,
                            binding_gen: lease.binding_gen,
                            binding_id: lease.binding_id,
                            resize_seq: self.legacy_resize_seq,
                            cols,
                            rows,
                        },
                        arbiter::CallerIdentity {
                            principal_id: self.descriptor.principal.clone(),
                            device_label: None,
                        },
                        now_unix_ms(),
                    );
                    if let Some(handle) = &self.pty_handle {
                        let (cols, rows) = clamp_dims(cols, rows);
                        let _ = handle.resize_with_pixels(
                            crate::pty::WinSize { cols, rows },
                            xpixel,
                            ypixel,
                        );
                    }
                }
            }
            WireFrame::Signal { signal } if is_active => {
                let sig = match signal {
                    SignalKind::Int => meshharbor_node_core::session::ProcessSignal::Int,
                    SignalKind::Term => meshharbor_node_core::session::ProcessSignal::Term,
                    SignalKind::Hup => meshharbor_node_core::session::ProcessSignal::Hup,
                    SignalKind::Kill => meshharbor_node_core::session::ProcessSignal::Kill,
                };
                let _ = self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Signal { sig },
                    arbiter::CallerIdentity {
                        principal_id: self.descriptor.principal.clone(),
                        device_label: None,
                    },
                    now_unix_ms(),
                );
            }
            WireFrame::Eof { stream } if stream == STREAM_STDIN && is_active => {
                self.stdin_eof = true;
                self.drain_pending_stdin();
            }
            WireFrame::Ping { t_ms } => {
                self.send_to_conn(conn_id, IpcFrame::Wire(WireFrame::Pong { t_ms }));
            }
            WireFrame::Detach if is_active => {
                if let Some((_, cand, _)) = self.active_attach.take() {
                    self.fence.release_owner(cand);
                }
                if let Some((_, lease, _)) = self.legacy_writer_lease.take() {
                    let _ = self.arbiter_dispatch_internal(
                        meshharbor_node_core::session::SessionControlIntent::Detach {
                            writer_gen: lease.writer_gen,
                            binding_gen: lease.binding_gen,
                            binding_id: lease.binding_id,
                        },
                        arbiter::CallerIdentity {
                            principal_id: self.descriptor.principal.clone(),
                            device_label: None,
                        },
                        now_unix_ms(),
                    );
                }
                self.enter_detached_state();
                self.meta_revision = self.meta_revision.saturating_add(1);
                self.emit_viewer_delta_event();
                self.push_session_event(SessionHostEventPush::StateDelta(
                    meshharbor_node_core::session::DirectoryStateDelta {
                        session_id: uuid::Uuid::from_bytes(self.descriptor.sid.0),
                        host_incarnation: self.host_incarnation,
                        cwd: self.cached_cwd.clone(),
                        fg_process: self.cached_fg_process.clone(),
                        attachment_state: Some(
                            meshharbor_node_core::session::AttachmentState::Detached,
                        ),
                        recording_state: Some(self.recording_state),
                        writer_device: None,
                        updated_at_unix_ms: now_unix_ms(),
                        recording_manifest: self.directory_recording_manifest_snapshot(),
                    },
                ));
            }
            WireFrame::Terminate if is_active => {
                if let Some(status) = self.exit_status.clone() {
                    self.termination_phase = TerminationPhase::Closed;
                    self.send_to_active(IpcFrame::Wire(WireFrame::Exited(status)));
                    return true;
                }
                self.terminating_for_client = true;
                self.terminating_deadline = Some(Instant::now() + Duration::from_secs(2));
                let _ = self.arbiter_dispatch_internal(
                    meshharbor_node_core::session::SessionControlIntent::Kill { force: false },
                    arbiter::CallerIdentity {
                        principal_id: self.descriptor.principal.clone(),
                        device_label: None,
                    },
                    now_unix_ms(),
                );
            }
            _ => {}
        }
        false
    }

    fn drain_pending_stdin(&mut self) {
        // Keep draining previously accepted entries in exact FIFO order until an OS write is
        // in flight, quiescence is pending, or the queue empties — even after `stdin_eof` is set (`Board A F15`).
        while !self.arbiter.has_in_flight_os_write() && !self.arbiter.is_quiescence_pending() {
            let Some((conn_id, seq, bytes)) = self.pending_stdin.pop_front() else {
                break;
            };
            let len_before = self.pending_stdin.len();
            self.submit_legacy_stdin_via_arbiter(conn_id, seq, &bytes);
            if self.pending_stdin.len() > len_before {
                // Re-queued because stdin channel was momentarily saturated; stop spinning.
                break;
            }
        }
        self.try_close_stdin_on_eof();
    }

    fn try_close_stdin_on_eof(&mut self) {
        if self.stdin_eof
            && self.pending_stdin.is_empty()
            && !self.arbiter.has_in_flight_os_write()
        {
            let sent = if let Some(tx) = &self.stdin_tx
                && let Ok(permit) = tx.try_reserve()
            {
                permit.send(StdinOp::Eof);
                true
            } else {
                false
            };
            if sent {
                self.stdin_tx = None;
            }
        }
    }

    fn terminate_child(&mut self, grace_ms: u32) {
        self.stdin_tx = None;
        self.pending_stdin.clear();
        self.sig_tx = None;
        if let Some(kill_tx) = self.pty_kill_tx.take() {
            let _ = kill_tx.send(grace_ms);
        }
        self.pty_handle = None;
    }

    fn should_expire(&mut self) -> Option<TerminateReason> {
        let now = Instant::now();
        let wall_now = now_unix_ms();

        // Finite expiry check ONLY when `ttl` is finite (`SessionTtl::Forever` NEVER expires!).
        if self.ttl != SessionTtl::Forever {
            if let Some(dl) = self.deadline_at
                && now >= dl
            {
                return Some(TerminateReason::Expired);
            }
            if let Some(exp_ms) = self.expires_at_ms
                && wall_now >= exp_ms
            {
                return Some(TerminateReason::Expired);
            }
            if !self.deadline_warned
                && let Some(dl) = self.deadline_at
                && dl.saturating_duration_since(now) <= Duration::from_secs(60)
            {
                self.deadline_warned = true;
                let in_ms = dl.saturating_duration_since(now).as_millis() as u64;
                self.send_to_active(IpcFrame::Wire(WireFrame::Notice(
                    NoticeKind::DeadlineSoon { in_ms },
                )));
            }
        }

        // Orphan TTL inherits remaining detached TTL (`None` for `Forever`!).
        if let Some(since) = self.orphan_since
            && self.conns.is_empty()
            && let Some(orphan_ttl) = self.orphan_ttl
            && since.elapsed() >= orphan_ttl
        {
            return Some(TerminateReason::OrphanTimeout);
        }

        // Detach TTL when no controller is attached (`None` for `Forever`!).
        if let Some(since) = self.detached_since
            && self.active_attach.is_none()
            && let Some(detach_ttl) = self.detach_ttl
            && since.elapsed() >= detach_ttl
        {
            return Some(TerminateReason::DetachTimeout);
        }

        // Post-exit linger cap (max 5 min after child exits without client ACK).
        if let Some(since) = self.exited_since
            && since.elapsed() >= Duration::from_secs(300)
        {
            return Some(TerminateReason::Shutdown);
        }

        // AwaitingSpawn timeout: if daemon never sent Spawn within 15 s, exit.
        if self.state == HostState::AwaitingSpawn
            && self
                .detached_since
                .is_some_and(|s| s.elapsed() >= Duration::from_secs(15))
        {
            return Some(TerminateReason::OrphanTimeout);
        }

        None
    }
}

#[cfg(feature = "ssh-server")]
async fn run_host(meta: HostBootstrapMeta) -> Result<(), String> {
    let endpoint = meta.endpoint.clone();
    let allowed_uid = meta.allowed_uid;
    #[cfg(windows)]
    let allowed_sid = meta.allowed_sid.clone();
    #[cfg(windows)]
    let sessions_dir_override = meta.sessions_dir.clone();
    let mut core = HostCore::new(meta)?;
    #[cfg(windows)]
    let sid_for_cleanup = core.descriptor.sid;

    let (ev_tx, mut ev_rx) = mpsc::channel::<InternalEvent>(256);
    let (new_conn_tx, mut new_conn_rx) =
        mpsc::channel::<(u64, mpsc::Sender<OutboundIpc>, tokio_util::sync::CancellationToken)>(16);
    let conn_shutdown = tokio_util::sync::CancellationToken::new();

    #[cfg(unix)]
    let listener_task = {
        let ep = endpoint.clone();
        let ev_tx = ev_tx.clone();
        let new_conn_tx = new_conn_tx.clone();
        let conn_shutdown = conn_shutdown.clone();
        let listener = bind_unix_socket(&ep)?;
        tokio::spawn(async move {
            let mut next_id: u64 = 1;
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        if !verify_unix_peer(&stream, allowed_uid) {
                            continue;
                        }
                        let conn_id = next_id;
                        next_id += 1;
                        let (out_tx, out_rx) = mpsc::channel::<OutboundIpc>(512);
                        let reader_cancel = conn_shutdown.child_token();
                        if new_conn_tx
                            .send((conn_id, out_tx, reader_cancel.clone()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let ev_tx = ev_tx.clone();
                        let shutdown = conn_shutdown.clone();
                        tokio::spawn(pump_ipc_conn(
                            conn_id,
                            stream,
                            out_rx,
                            ev_tx,
                            shutdown,
                            reader_cancel,
                        ));
                    }
                    Err(e) => {
                        if conn_shutdown.is_cancelled() {
                            break;
                        }
                        tracing::warn!(%e, "ssh-pty-host: transient unix accept error; retrying");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        })
    };

    #[cfg(windows)]
    let listener_task = {
        let ep = endpoint.clone();
        let ev_tx = ev_tx.clone();
        let new_conn_tx = new_conn_tx.clone();
        let conn_shutdown = conn_shutdown.clone();
        let _ = allowed_uid;
        let (pipe_sddl, allowed_sids) = build_pipe_security_sddl(allowed_sid.as_deref())?;
        tokio::spawn(async move {
            let mut next_id: u64 = 1;
            let mut first = true;
            loop {
                let server = match create_hardened_named_pipe(&ep, &pipe_sddl, first) {
                    Ok(s) => {
                        first = false;
                        s
                    }
                    Err(e) => {
                        tracing::error!(%e, "ssh-pty-host: failed to create hardened named pipe");
                        break;
                    }
                };
                if server.connect().await.is_err() {
                    continue;
                }
                if !verify_windows_pipe_peer(&server, &allowed_sids) {
                    tracing::warn!("ssh-pty-host: rejected unauthorized named-pipe client");
                    drop(server);
                    continue;
                }
                let conn_id = next_id;
                next_id += 1;
                let (out_tx, out_rx) = mpsc::channel::<OutboundIpc>(512);
                let reader_cancel = conn_shutdown.child_token();
                if new_conn_tx
                    .send((conn_id, out_tx, reader_cancel.clone()))
                    .await
                    .is_err()
                {
                    break;
                }
                let ev_tx = ev_tx.clone();
                let shutdown = conn_shutdown.clone();
                tokio::spawn(pump_ipc_conn(
                    conn_id,
                    server,
                    out_rx,
                    ev_tx,
                    shutdown,
                    reader_cancel,
                ));
            }
        })
    };

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut flood_tick = tokio::time::interval(Duration::from_millis(33));
    flood_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut meta_tick_count: u64 = 0;
    let mut exit_wait_budget = Duration::from_millis(2000);
    let mut flush_terminal_frame = false;
    let mut terminate_ack_tx: Option<mpsc::Sender<OutboundIpc>> = None;
    let mut pending_shutdown_exit = false;
    let mut pending_shutdown_deadline: Option<tokio::time::Instant> = None;

    loop {
        let is_flooding = core.flood_coalescer.is_flooding();
        let has_vt_backlog = !core.vt_parse_backlog.is_empty();
        // Optional `quiesce_wait_ms` wait for session-control RPC reply ONLY:
        // when it elapses, replies `ControlOutcome::QuiescencePending` while LEAVING
        // `SessionArbiter` in `QuiesceState::Pending` fencing input until OS write resolves!
        let session_quiesce_reply_deadline = core
            .pending_session_control_quiesce
            .as_ref()
            .and_then(|p| p.wait_deadline);
        tokio::select! {
            biased;
            _ = async {
                match pending_shutdown_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            }, if pending_shutdown_deadline.is_some() => {
                // Forced teardown deadline elapsed before PTY drain completed:
                // explicitly record `incomplete_drain = true`, mark recorder Interrupted,
                // flush buffered output, and emit terminal Exited before exiting (`Board A F10`)!
                if core.state != HostState::Exited {
                    if let Some(flushed) = core.flood_coalescer.force_flush() {
                        core.emit_coalesced(flushed);
                    }
                    core.flush_vt_backlog();
                    core.incomplete_drain = true;
                    if let Some(ref mut rec) = core.recorder {
                        rec.mark_interrupted();
                        let _ = rec.finalize();
                        core.recording_state = rec.manifest().recording_state;
                    }
                    let session_id = uuid::Uuid::from_bytes(core.descriptor.sid.0);
                    core.push_session_event(SessionHostEventPush::Exited {
                        session_id,
                        host_incarnation: core.host_incarnation,
                        exit_code: None,
                        exited_at_unix_ms: now_unix_ms(),
                        incomplete_drain: true,
                    });
                }
                break;
            }
            _ = async {
                match session_quiesce_reply_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            }, if session_quiesce_reply_deadline.is_some() => {
                core.flush_expired_session_control_quiesce_wait();
            }
            Some((conn_id, out_tx, reader_cancel)) = new_conn_rx.recv() => {
                core.orphan_since = None;
                let hello = core.make_hello();
                let _ = out_tx.try_send(OutboundIpc::Frame(hello));
                core.conns.insert(conn_id, ConnHandle { tx: out_tx, reader_cancel, v2_capable: false });
            }
            Some(ev) = ev_rx.recv() => {
                match ev {
                    InternalEvent::PtyOutput(data) => {
                        let now_ms = now_unix_ms();
                        core.ingest_pty_output(data, now_ms);
                    }
                    InternalEvent::PtyExited { status, drain_status } => {
                        if let Some(flushed) = core.flood_coalescer.force_flush() {
                            core.emit_coalesced(flushed);
                        }
                        core.flush_vt_backlog();
                        core.incomplete_drain = drain_status.is_incomplete();
                        if core.incomplete_drain {
                            tracing::warn!(
                                sid = %core.descriptor.sid.short_hex(),
                                ?drain_status,
                                "ssh-pty-host: post-exit PTY output drain was incomplete"
                            );
                            if let Some(ref mut rec) = core.recorder {
                                rec.mark_interrupted();
                            }
                        }
                        if let Some(ref mut rec) = core.recorder {
                            let _ = rec.finalize();
                            core.recording_state = rec.manifest().recording_state;
                        }
                        core.arbiter.mark_exited(status.code);
                        core.state = HostState::Exited;
                        core.child_pid = None;
                        core.exit_status = Some(status.clone());
                        core.exited_since = Some(Instant::now());
                        core.pty_handle = None;
                        core.stdin_tx = None;
                        core.sig_tx = None;
                        let final_offset = core.ring.head_offset();
                        core.termination_phase = if core.terminating_for_client {
                            TerminationPhase::Closed
                        } else {
                            TerminationPhase::ExitedPendingAck {
                                final_offset,
                                status: status.clone(),
                            }
                        };
                        let session_id = uuid::Uuid::from_bytes(core.descriptor.sid.0);
                        core.push_session_event(SessionHostEventPush::Exited {
                            session_id,
                            host_incarnation: core.host_incarnation,
                            exit_code: status.code,
                            exited_at_unix_ms: now_unix_ms(),
                            incomplete_drain: core.incomplete_drain,
                        });
                        core.broadcast_output_frame(IpcFrame::Wire(WireFrame::Exited(status)));
                        if core.terminating_for_client || pending_shutdown_exit {
                            if core.terminating_for_client {
                                flush_terminal_frame = true;
                            }
                            break;
                        }
                    }
                    InternalEvent::OsWriteProgress {
                        conn_id,
                        is_session_input,
                        input_stream_id,
                        bytes_written,
                        finished,
                        is_error,
                        started_at,
                    } => {
                        // Advance `written_offset` STRICTLY via `SessionArbiter` after OS `write_once`!
                        core.apply_os_write_progress(
                            conn_id,
                            is_session_input,
                            input_stream_id,
                            bytes_written,
                            finished,
                            is_error,
                            started_at,
                        );
                    }
                    InternalEvent::StdinWriterClosed => {
                        // OS writer thread exited (pipe EOF/EBADF): resolve any in-flight write cleanly!
                        let now_ms = now_unix_ms();
                        let report = core.arbiter.on_os_write_error(0, now_ms);
                        if let Some(promoted) = report.promoted {
                            core.execute_arbiter_effects(vec![promoted], now_ms);
                        }
                        core.stdin_tx = None;
                        core.pending_stdin.clear();
                    }
                    InternalEvent::ConnDropped(conn_id) => {
                        core.handle_conn_dropped(conn_id);
                    }
                    InternalEvent::ClientFrame { conn_id, frame } => {
                        match frame {
                            IpcFrame::Terminate(t) => {
                                // Strictly exceed grace + PTY post-exit drain budget (`2,000 ms`) (`Board A F10`).
                                exit_wait_budget = Duration::from_millis(u64::from(
                                    t.grace_ms.min(5000),
                                )) + TEARDOWN_DRAIN_CEILING_HEADROOM;
                                terminate_ack_tx = core.conn_tx(conn_id);
                                if core.state == HostState::Exited || core.pty_task.is_none() {
                                    break;
                                }
                                // Initiate PTY shutdown WITHOUT breaking out of `ev_rx` so drained
                                // PTY output and `PtyExited { drain_status }` reach host state,
                                // recorder, and viewers before finalization (`Board A F10`).
                                core.terminate_child(t.grace_ms);
                                pending_shutdown_exit = true;
                                pending_shutdown_deadline =
                                    Some(tokio::time::Instant::now() + exit_wait_budget);
                            }
                            IpcFrame::Ping { t_ms } => {
                                core.send_to_conn(conn_id, IpcFrame::Pong { t_ms });
                            }
                            IpcFrame::DaemonDetaching(d) => {
                                core.broadcast_output_frame(IpcFrame::Wire(WireFrame::Notice(
                                    NoticeKind::TargetRestarting {
                                        reason: d.reason,
                                        eta_ms: d.eta_ms,
                                        to_version: d.to_version,
                                    },
                                )));
                                core.enter_orphan_state();
                            }
                            IpcFrame::Spawn(spec) => {
                                core.handle_spawn(conn_id, spec, &ev_tx);
                                if core.refresh_metadata() {
                                    core.broadcast_meta_push();
                                }
                            }
                            IpcFrame::AttachStart(req) => {
                                let req_v2 = core.make_legacy_attach_v2(conn_id, req);
                                core.schedule_or_handle_attach(conn_id, req_v2, false);
                            }
                            IpcFrame::Wire(wf) => {
                                let should_exit = core.handle_wire(conn_id, wf);
                                if should_exit {
                                    flush_terminal_frame = true;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    InternalEvent::ClientRaw { conn_id, frame_type, body } => {
                        if let Some(ch) = core.conns.get_mut(&conn_id) {
                            ch.v2_capable = true;
                        }
                        match frame_type {
                            IPC_V2_ATTACH_START => {
                                if let Ok(req) = serde_json::from_slice::<AttachStartV2>(&body) {
                                    core.schedule_or_handle_attach(conn_id, req, true);
                                }
                            }
                            IPC_V2_QUERY_STATE => {
                                if let Ok(q) = serde_json::from_slice::<HostQueryV2>(&body) {
                                    core.handle_query_v2(conn_id, q);
                                }
                            }
                            IPC_SESSION_CONTROL_REQ => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionControlIpcRequest>(&body)
                                {
                                    core.handle_session_control_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_INPUT_REQ => {
                                if let Ok(frame) = serde_json::from_slice::<
                                    meshharbor_node_core::session::InputFrame,
                                >(&body)
                                {
                                    core.handle_session_input_ipc(conn_id, frame);
                                }
                            }
                            IPC_SESSION_HANDOFF_COMMIT => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionHandoffCommitIpcRequest>(&body)
                                {
                                    core.handle_session_handoff_commit_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_HANDOFF_CANCEL => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionHandoffCancelIpcRequest>(&body)
                                {
                                    core.handle_session_handoff_cancel_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_HANDOFF_QUERY => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionHandoffQueryIpcRequest>(&body)
                                {
                                    core.handle_session_handoff_query_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_NOTIFY_POLICY => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionNotifyPolicyIpcRequest>(&body)
                                {
                                    core.handle_session_notify_policy_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_RECORDING_QUOTA => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionRecordingQuotaIpcRequest>(&body)
                                {
                                    core.handle_session_recording_quota_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_QUIESCE_CANCEL => {
                                if let Ok(req) =
                                    serde_json::from_slice::<SessionQuiesceCancelIpcRequest>(&body)
                                {
                                    core.handle_session_quiesce_cancel_ipc(conn_id, req);
                                }
                            }
                            IPC_SESSION_SUBSCRIBE_EVENTS => {
                                if let Ok(sub) =
                                    serde_json::from_slice::<SessionSubscribeEventsRequest>(&body)
                                {
                                    core.handle_session_subscribe_events(conn_id, sub);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ = flood_tick.tick(), if is_flooding => {
                if let Some(flushed) = core.flood_coalescer.flush_due(now_unix_ms()) {
                    core.emit_coalesced(flushed);
                }
                core.flush_subscriber_overflow_notices();
            }
            _ = tokio::task::yield_now(), if has_vt_backlog => {
                core.drain_one_vt_slice();
            }
            _ = tick.tick() => {
                core.flush_subscriber_overflow_notices();
                let _ = core.arbiter.expire_timeouts(now_unix_ms());
                if let Some(flushed) = core.flood_coalescer.flush_due(now_unix_ms()) {
                    core.emit_coalesced(flushed);
                }
                meta_tick_count = meta_tick_count.saturating_add(1);
                let introspect_cadence = if core.active_attach.is_some() { 2 } else { 5 };
                if core.state == HostState::Running
                    && meta_tick_count.is_multiple_of(introspect_cadence)
                    && core.refresh_metadata()
                {
                    core.broadcast_meta_push();
                }
                if !pending_shutdown_exit
                    && core.terminating_deadline.is_some_and(|d| Instant::now() >= d)
                {
                    // Client terminate grace elapsed: force-terminate child while keeping
                    // `ev_rx` draining strictly longer than PTY_POST_EXIT_DRAIN_BUDGET (`Board A F10`).
                    flush_terminal_frame = true;
                    exit_wait_budget = TEARDOWN_DRAIN_CEILING_HEADROOM;
                    if core.state == HostState::Exited || core.pty_task.is_none() {
                        break;
                    }
                    core.terminate_child(0);
                    pending_shutdown_exit = true;
                    pending_shutdown_deadline =
                        Some(tokio::time::Instant::now() + exit_wait_budget);
                }
                if !pending_shutdown_exit && core.should_expire().is_some() {
                    exit_wait_budget =
                        Duration::from_millis(1500) + TEARDOWN_DRAIN_CEILING_HEADROOM;
                    if core.state == HostState::Exited || core.pty_task.is_none() {
                        break;
                    }
                    core.terminate_child(1500);
                    pending_shutdown_exit = true;
                    pending_shutdown_deadline =
                        Some(tokio::time::Instant::now() + exit_wait_budget);
                }
            }
        }
    }

    // Bounded shutdown flush preserving STRICT `OutputOverflow`-before-`Exited` ordering
    // and explicitly logging/recording any subscriber timeout failures (`Board A F9`).
    let _ = flush_shutdown_session_events(&mut core, Duration::from_millis(200)).await;

    if let Some(ref mut rec) = core.recorder {
        if core.incomplete_drain {
            rec.mark_interrupted();
        }
        let _ = rec.finalize();
    }

    let active_tx_for_flush = core.active_tx();
    // Keep `listener_task` bound until AFTER `pty_task` is confirmed reaped so
    // no second revoke can observe a premature ConnectionRefused/NotFound while
    // the child is still exiting. Drop `ev_rx` first so a saturated output queue
    // never blocks `pty_task` from reaching termination/reap.
    drop(ev_rx);

    // Ensure the child PTY process group is terminated and reaped solely by
    // `pty_task` (which owns the child handle, eliminating all numeric-PID
    // reuse races!) BEFORE sending positive termination confirmation or tearing
    // down the listener.
    let mut reaped_child = core.state == HostState::Exited;
    if let Some(mut pty_task) = core.pty_task.take() {
        if core.state != HostState::Exited && core.pty_kill_tx.is_some() {
            core.terminate_child(500);
        }
        let reap_wait = exit_wait_budget.max(Duration::from_secs(10));
        match tokio::time::timeout(reap_wait, &mut pty_task).await {
            Ok(Ok(Ok(()))) => {
                core.child_pid = None;
                core.state = HostState::Exited;
                reaped_child = true;
            }
            Ok(Ok(Err(reap_err))) => {
                listener_task.abort();
                conn_shutdown.cancel();
                return Err(reap_err);
            }
            Ok(Err(join_err)) => {
                listener_task.abort();
                conn_shutdown.cancel();
                return Err(format!(
                    "child PTY waiter task panicked before confirming reap: {join_err}"
                ));
            }
            Err(_) => {
                listener_task.abort();
                conn_shutdown.cancel();
                return Err("child PTY process could not be reaped within escalation budget".into());
            }
        }
    }

    // Write a private reap-confirmation marker STRICTLY AFTER `pty_task` has
    // positively reaped a spawned child PTY. If the host never spawned any
    // child process at all (`!child_ever_spawned`, e.g. cancelled before Spawn),
    // write a distinct `.nochild` marker (NEVER `.reaped`) so the daemon can
    // confirm zero child exists and reclaim the admission slot without leaking!
    if reaped_child {
        let reaped_marker = crate::ssh_persist::reaped_marker_path(&endpoint, &core.descriptor.sid);
        let _ = write_private_file(&reaped_marker, core.descriptor.sid.to_hex().as_bytes());
    } else if !core.child_ever_spawned {
        let nochild_marker =
            crate::ssh_persist::nochild_marker_path(&endpoint, &core.descriptor.sid);
        let _ = write_private_file(&nochild_marker, core.descriptor.sid.to_hex().as_bytes());
    }

    let final_status = core.exit_status.clone().unwrap_or(ExitStatusInfo {
        code: Some(143),
        signal: Some("SIGKILL".into()),
    });

    async fn flush_writer_acked(tx: &mpsc::Sender<OutboundIpc>, frame: Option<IpcFrame>) -> bool {
        if let Some(f) = frame
            && tokio::time::timeout(Duration::from_secs(1), tx.send(OutboundIpc::Frame(f)))
                .await
                .is_err()
        {
            return false;
        }
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<bool>();
        if tokio::time::timeout(Duration::from_secs(1), tx.send(OutboundIpc::Flush(ack_tx)))
            .await
            .is_err()
        {
            return false;
        }
        matches!(
            tokio::time::timeout(Duration::from_secs(1), ack_rx).await,
            Ok(Ok(true))
        )
    }

    // Positively confirm child reap to the daemon caller that sent
    // `IpcFrame::Terminate` BEFORE tearing down the listener or socket.
    if let Some(ref tx) = terminate_ack_tx {
        let _ = flush_writer_acked(
            tx,
            Some(IpcFrame::Wire(WireFrame::Exited(final_status.clone()))),
        )
        .await;
    }

    // Deliver & explicitly flush `WireFrame::Exited` to the active viewer when
    // exiting for client termination or normal exit (always enqueueing via async
    // send so an earlier full-queue `try_send` drop cannot lose terminal delivery).
    let mut delivery_err: Option<String> = None;
    if flush_terminal_frame {
        if let Some(ref tx) = active_tx_for_flush {
            if !flush_writer_acked(
                tx,
                Some(IpcFrame::Wire(WireFrame::Exited(final_status))),
            )
            .await
            {
                delivery_err = Some("failed to flush terminal Exited frame to viewer".into());
            }
        }
    }

    listener_task.abort();
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&endpoint);
    }
    #[cfg(windows)]
    {
        let sdir = sessions_dir_override.unwrap_or_else(|| {
            crate::ssh_persist::sessions_dir_for(&crate::ssh_persist::state_dir())
        });
        let marker = sdir.join(format!("{}.pipe", sid_for_cleanup.to_hex()));
        let _ = std::fs::remove_file(marker);
    }
    conn_shutdown.cancel();
    if let Some(err) = delivery_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(feature = "ssh-server")]
async fn flush_shutdown_session_events(core: &mut HostCore, per_frame_timeout: Duration) -> usize {
    let out_gen = core.profile_vt.output_generation();
    let head_offset = core.ring.head_offset();
    let overflow_body = serde_json::to_vec(&SessionHostEventPush::OutputOverflow {
        output_generation: out_gen,
        head_offset,
    })
    .ok();
    let mut failures = 0usize;
    for (&cid, st) in &mut core.session_event_subs {
        let Some(ch) = core.conns.get(&cid) else {
            continue;
        };
        if st.output_overflowed {
            if let Some(ref ob) = overflow_body {
                match tokio::time::timeout(
                    per_frame_timeout,
                    ch.tx.send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, ob.clone())),
                )
                .await
                {
                    Ok(Ok(())) => {
                        st.output_overflowed = false;
                    }
                    Ok(Err(_)) => {
                        failures += 1;
                        core.shutdown_event_flush_failures =
                            core.shutdown_event_flush_failures.saturating_add(1);
                        tracing::warn!(
                            conn_id = cid,
                            "ssh-pty-host: subscriber channel closed before shutdown OutputOverflow flush"
                        );
                        continue;
                    }
                    Err(_) => {
                        failures += 1;
                        core.shutdown_event_flush_failures =
                            core.shutdown_event_flush_failures.saturating_add(1);
                        tracing::warn!(
                            conn_id = cid,
                            timeout_ms = per_frame_timeout.as_millis() as u64,
                            "ssh-pty-host: timed out flushing OutputOverflow before Exited during shutdown"
                        );
                        continue;
                    }
                }
            }
        }
        if !st.output_overflowed
            && let Some(exit_body) = st.pending_exit_body.take()
        {
            match tokio::time::timeout(
                per_frame_timeout,
                ch.tx.send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, exit_body)),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    failures += 1;
                    core.shutdown_event_flush_failures =
                        core.shutdown_event_flush_failures.saturating_add(1);
                    tracing::warn!(
                        conn_id = cid,
                        "ssh-pty-host: subscriber channel closed before shutdown Exited flush"
                    );
                }
                Err(_) => {
                    failures += 1;
                    core.shutdown_event_flush_failures =
                        core.shutdown_event_flush_failures.saturating_add(1);
                    tracing::warn!(
                        conn_id = cid,
                        timeout_ms = per_frame_timeout.as_millis() as u64,
                        "ssh-pty-host: timed out flushing sticky Exited event during shutdown"
                    );
                }
            }
        }
    }
    failures
}

#[cfg(all(test, feature = "ssh-server"))]
pub(crate) async fn run_host_for_test(meta: HostBootstrapMeta) -> Result<(), String> {
    run_host(meta).await
}

#[cfg(feature = "ssh-server")]
async fn pump_ipc_conn<S>(
    conn_id: u64,
    stream: S,
    mut out_rx: mpsc::Receiver<OutboundIpc>,
    ev_tx: mpsc::Sender<InternalEvent>,
    shutdown: tokio_util::sync::CancellationToken,
    reader_cancel: tokio_util::sync::CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer_shutdown = shutdown.clone();
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        loop {
            tokio::select! {
                _ = writer_shutdown.cancelled() => break,
                maybe = out_rx.recv() => {
                    let Some(msg) = maybe else { break };
                    match msg {
                        OutboundIpc::Frame(frame) => {
                            if frame.write_to(&mut wr).await.is_err() {
                                break;
                            }
                        }
                        OutboundIpc::Raw(ty, body) => {
                            if write_raw_frame(&mut wr, ty, &body).await.is_err() {
                                break;
                            }
                        }
                        OutboundIpc::Flush(ack_tx) => {
                            let ok = wr.flush().await.is_ok();
                            let _ = ack_tx.send(ok);
                            if !ok {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = reader_cancel.cancelled() => break,
            res = read_raw_frame(&mut rd) => {
                match res {
                    Ok(Some((ty, body))) if (0x90..=0xAF).contains(&ty) => {
                        if ev_tx
                            .send(InternalEvent::ClientRaw {
                                conn_id,
                                frame_type: ty,
                                body,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Some((ty, body))) => {
                        match IpcFrame::decode_parts(ty, &body) {
                            Ok(frame) => {
                                if ev_tx
                                    .send(InternalEvent::ClientFrame { conn_id, frame })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    // Do NOT abort the writer immediately while a terminal frame (e.g. Exited)
    // may still be flushing to the client; wait briefly for clean drain/shutdown.
    let mut writer = writer;
    if tokio::time::timeout(Duration::from_millis(600), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
    let _ = ev_tx.send(InternalEvent::ConnDropped(conn_id)).await;
}

#[cfg(all(unix, feature = "ssh-server"))]
fn bind_unix_socket(path: &str) -> Result<tokio::net::UnixListener, String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _ = std::fs::remove_file(p);
    // Bind under umask(077) so the socket inode is NEVER world-accessible even
    // for a microsecond between bind(2) and chmod(2).
    let prev = unsafe { libc::umask(0o077) };
    let res = tokio::net::UnixListener::bind(p);
    unsafe {
        libc::umask(prev);
    }
    res.map_err(|e| format!("bind uds {path}: {e}"))
}

#[cfg(all(unix, feature = "ssh-server"))]
fn verify_unix_peer(stream: &tokio::net::UnixStream, allowed_uid: Option<u32>) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let peer_uid = cred.uid();
    let my_uid = unsafe { libc::geteuid() };
    peer_uid == 0 || peer_uid == my_uid || allowed_uid.is_some_and(|u| peer_uid == u)
}

#[cfg(all(windows, feature = "ssh-server"))]
fn canonicalize_windows_sid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("S-1-")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::PSID;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSidToSidW,
    };

    let wide: Vec<u16> = trimmed.encode_utf16().chain(Some(0)).collect();
    let mut psid: PSID = std::ptr::null_mut();
    // SAFETY: NUL-terminated UTF-16 SID string; out pointer initialized above.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
        return None;
    }
    let mut out_wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: `psid` is a valid SID allocated by ConvertStringSidToSidW.
    let ok = unsafe { ConvertSidToStringSidW(psid, &mut out_wide) } != 0 && !out_wide.is_null();
    let result = if ok {
        let mut len = 0usize;
        // SAFETY: `out_wide` is NUL-terminated on success.
        while unsafe { *out_wide.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: slice length computed up to NUL terminator.
        let slice = unsafe { std::slice::from_raw_parts(out_wide, len) };
        let s = String::from_utf16(slice).ok();
        // SAFETY: `out_wide` allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(out_wide as *mut _) };
        s
    } else {
        None
    };
    // SAFETY: `psid` allocated by ConvertStringSidToSidW.
    unsafe { LocalFree(psid as *mut _) };
    result
}

#[cfg(all(windows, feature = "ssh-server"))]
fn build_pipe_security_sddl(allowed_sid: Option<&str>) -> Result<(String, Vec<String>), String> {
    let host_sid = meshharbor_node_core::pty_resume::proof::current_process_user_sid_string()
        .map_err(|e| format!("resolve host process SID: {e}"))?;
    let mut allowed = vec![host_sid.clone()];

    if let Some(raw_allowed) = allowed_sid {
        let canonical = canonicalize_windows_sid(raw_allowed)
            .ok_or_else(|| "invalid allowed_sid for named pipe ACL".to_string())?;
        if !allowed.iter().any(|s| s == &canonical) {
            allowed.push(canonical);
        }
    }

    if (crate::win_identity::process_is_local_system() || allowed_sid == Some("S-1-5-18"))
        && !allowed.iter().any(|s| s == "S-1-5-18")
    {
        allowed.push("S-1-5-18".to_string());
    }

    // Protected DACL (`D:P`) blocks inherited ACEs (Everyone / Users) and
    // grants GENERIC_ALL strictly to the explicit allowed SIDs.
    let mut sddl = format!("O:{host_sid}D:P");
    for sid in &allowed {
        sddl.push_str(&format!("(A;;GA;;;{sid})"));
    }
    Ok((sddl, allowed))
}

#[cfg(all(windows, feature = "ssh-server"))]
fn create_hardened_named_pipe(
    ep: &str,
    sddl: &str,
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated UTF-16 SDDL; `sd` receives a LocalAlloc'd SD on success.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(std::io::Error::last_os_error());
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.reject_remote_clients(true);
    if first {
        opts.first_pipe_instance(true);
    }

    // SAFETY: `sa` and `sd` remain valid and aligned for the synchronous `CreateNamedPipeW` call.
    let res = unsafe {
        opts.create_with_security_attributes_raw(ep, &mut sa as *mut _ as *mut core::ffi::c_void)
    };
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe { LocalFree(sd as *mut _) };
    res
}

#[cfg(all(windows, feature = "ssh-server"))]
fn verify_windows_pipe_peer(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
    allowed_sids: &[String],
) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut client_pid: u32 = 0;
    // SAFETY: `pipe` holds a valid connected named pipe handle.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut client_pid) } == 0
        || client_pid == 0
    {
        return false;
    }

    // SAFETY: opening peer PID strictly for token SID inspection.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) };
    if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
        return false;
    }

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `proc_handle` is a valid process handle.
    let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) } != 0
        && !token.is_null();
    // SAFETY: done with `proc_handle`.
    unsafe { CloseHandle(proc_handle) };
    if !tok_ok {
        return false;
    }

    let mut needed: u32 = 0;
    // SAFETY: size query on valid token handle.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        unsafe { CloseHandle(token) };
        return false;
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        )
    } != 0;
    // SAFETY: done with token handle.
    unsafe { CloseHandle(token) };
    if !ok || buf.len() < std::mem::size_of::<TOKEN_USER>() {
        return false;
    }

    // SAFETY: `buf` is at least `TOKEN_USER` bytes and populated by `GetTokenInformation(TokenUser)`.
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_wide: *mut u16 = std::ptr::null_mut();
    // SAFETY: `user.User.Sid` points inside `buf`.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_wide) } == 0 || sid_wide.is_null() {
        return false;
    }
    let mut len = 0usize;
    // SAFETY: `sid_wide` is NUL-terminated.
    while unsafe { *sid_wide.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(sid_wide, len) };
    let peer_sid = String::from_utf16(slice).ok();
    // SAFETY: `sid_wide` allocated by `ConvertSidToStringSidW`.
    unsafe { LocalFree(sid_wide as *mut _) };

    peer_sid.is_some_and(|sid| allowed_sids.iter().any(|allowed| allowed == &sid))
}

#[cfg(all(test, feature = "ssh-server"))]
mod tests {
    use super::*;
    use meshharbor_node_core::pty_resume::{
        PROTO_VERSION, SessionId, SessionMode,
        frame::{AttachFrame, HelloFrame},
        proof::compute_server_proof,
    };

    fn test_descriptor(sid: SessionId) -> SessionDescriptor {
        let now = now_unix_ms();
        SessionDescriptor {
            sid,
            org_id: "org-1".into(),
            agent_id: "agent-1".into(),
            principal: "user-1".into(),
            grant_id: None,
            client_key_fp: "SHA256:client".into(),
            host_key_fp: "SHA256:host".into(),
            run_as: RunAsDescriptor::Daemon,
            mode: SessionMode::Pty,
            cmd_digest: None,
            created_ms: now,
            deadline_ms: now + 60_000,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: Some(now),
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "deadbeef".into(),
            epoch: 1,
        }
    }

    fn make_test_core(secret: [u8; 32]) -> HostCore {
        let sid = SessionId::generate();
        let desc = test_descriptor(sid);
        let desc_json = serde_json::to_vec(&desc).unwrap();
        let meta = HostBootstrapMeta {
            endpoint: "/tmp/unused.sock".into(),
            descriptor_json: desc_json,
            seal: [7u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: None,
            allowed_sid: None,
            resume_secret: Some(secret),
            sessions_dir: None,
            v2_ttl: None,
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: None,
            windows_staging_fallback: None,
            record_opt_out: true,
            recording_dir: None,
            local_recording_blob_budget_bytes: 0,
            recording_session_cap_bytes: None,
        };
        let mut core = HostCore::new(meta).unwrap();
        core.state = HostState::Running;
        core
    }

    fn insert_conn(core: &mut HostCore, conn_id: u64) -> (mpsc::Receiver<OutboundIpc>, tokio_util::sync::CancellationToken) {
        let (tx, rx) = mpsc::channel(32);
        let cancel = tokio_util::sync::CancellationToken::new();
        core.conns.insert(
            conn_id,
            ConnHandle {
                tx,
                reader_cancel: cancel.clone(),
                v2_capable: true,
            },
        );
        (rx, cancel)
    }

    #[test]
    fn host_rejects_bad_server_proof_before_preemption_or_replay() {
        let secret = [0x42u8; 32];
        let mut core = make_test_core(secret);
        let s_nonce = [0x11u8; 32];
        let c_nonce = [0x22u8; 32];

        // Legitimate viewer attached on conn 1.
        let (mut rx1, cancel1) = insert_conn(&mut core, 1);
        core.handle_wire(
            1,
            WireFrame::Hello(HelloFrame {
                proto_max: PROTO_VERSION,
                server_nonce: s_nonce,
                caps: vec![],
            }),
        );
        core.handle_wire(
            1,
            WireFrame::Attach(AttachFrame {
                session_id: core.descriptor.sid,
                client_nonce: c_nonce,
                proof: [0u8; 32],
                last_rx: 0,
                last_rx_stderr: 0,
                c2s_next: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            }),
        );
        let valid_proof = compute_server_proof(&secret, &core.descriptor.sid, &c_nonce, &s_nonce);
        core.ring.push(b"secret-output");
        core.handle_attach(
            1,
            AttachStartFrame {
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                snapshot_allowed: false,
                server_proof: valid_proof,
            },
        );
        assert!(core.is_active_conn(1));
        assert!(!cancel1.is_cancelled());
        // Drain conn 1's initial Attached + Data frames.
        while rx1.try_recv().is_ok() {}

        // Rogue conn 2 attempts attach with wrong proof.
        let (mut rx2, cancel2) = insert_conn(&mut core, 2);
        core.handle_wire(
            2,
            WireFrame::Hello(HelloFrame {
                proto_max: PROTO_VERSION,
                server_nonce: [0x33u8; 32],
                caps: vec![],
            }),
        );
        core.handle_wire(
            2,
            WireFrame::Attach(AttachFrame {
                session_id: core.descriptor.sid,
                client_nonce: [0x44u8; 32],
                proof: [0u8; 32],
                last_rx: 0,
                last_rx_stderr: 0,
                c2s_next: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            }),
        );
        core.handle_attach(
            2,
            AttachStartFrame {
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                snapshot_allowed: false,
                server_proof: [0x99u8; 32],
            },
        );

        // Must NOT preempt conn 1 or emit Superseded!
        assert!(core.is_active_conn(1));
        assert!(!core.is_active_conn(2));
        assert!(rx1.try_recv().is_err());
        assert!(cancel2.is_cancelled());

        // Conn 2 receives only Refused(BadProof), never Attached or Data!
        match rx2.try_recv().unwrap() {
            OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(RefuseReason::BadProof))) => {}
            _ => panic!("expected Refused(BadProof)"),
        }
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn written_offset_ack_and_exited_pending_ack_state_machine() {
        let secret = [0x55u8; 32];
        let mut core = make_test_core(secret);
        let (mut rx1, _c1) = insert_conn(&mut core, 1);
        let s_nonce = [0x11u8; 32];
        let c_nonce = [0x22u8; 32];
        core.handle_wire(
            1,
            WireFrame::Hello(HelloFrame {
                proto_max: PROTO_VERSION,
                server_nonce: s_nonce,
                caps: vec![],
            }),
        );
        core.handle_wire(
            1,
            WireFrame::Attach(AttachFrame {
                session_id: core.descriptor.sid,
                client_nonce: c_nonce,
                proof: [0u8; 32],
                last_rx: 0,
                last_rx_stderr: 0,
                c2s_next: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            }),
        );
        let proof = compute_server_proof(&secret, &core.descriptor.sid, &c_nonce, &s_nonce);
        core.handle_attach(
            1,
            AttachStartFrame {
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                snapshot_allowed: false,
                server_proof: proof,
            },
        );
        while rx1.try_recv().is_ok() {}

        let (stdin_tx, mut stdin_rx) = mpsc::channel(8);
        core.stdin_tx = Some(stdin_tx);

        // Queue stdin bytes: queued_offset advances, written_offset stays 0!
        assert!(!core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 0,
                bytes: b"echo hi\n".to_vec(),
            },
        ));
        assert_eq!(core.queued_offset, 8);
        assert_eq!(core.written_offset, 0);
        let in_flight_stream = match stdin_rx.try_recv().unwrap() {
            StdinOp::Data { input_stream_id, .. } => input_stream_id,
            _ => panic!("expected StdinOp::Data"),
        };

        // Reattaching BEFORE OS write resolution enters `QuiescencePending` (I6):
        // ownership stays fenced until the OS writer returns, then reports c2s_acked == 0!
        let s2 = [0x77u8; 32];
        let c2 = [0x88u8; 32];
        core.handle_wire(
            1,
            WireFrame::Hello(HelloFrame {
                proto_max: PROTO_VERSION,
                server_nonce: s2,
                caps: vec![],
            }),
        );
        core.handle_wire(
            1,
            WireFrame::Attach(AttachFrame {
                session_id: core.descriptor.sid,
                client_nonce: c2,
                proof: [0u8; 32],
                last_rx: 0,
                last_rx_stderr: 0,
                c2s_next: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            }),
        );
        let proof2 = compute_server_proof(&secret, &core.descriptor.sid, &c2, &s2);
        core.handle_attach(
            1,
            AttachStartFrame {
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                snapshot_allowed: false,
                server_proof: proof2,
            },
        );
        assert!(core.arbiter.is_quiescence_pending());
        assert!(rx1.try_recv().is_err());

        // OS write resolves with error (0 bytes accepted) -> arbiter promotes with c2s_acked == 0!
        core.apply_os_write_progress(1, false, in_flight_stream, 0, true, true, Instant::now());
        // Drain the error Ack (0) followed by Attached (c2s_acked == 0).
        let mut saw_attached = None;
        while let Ok(msg) = rx1.try_recv() {
            if let OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Attached(a))) = msg {
                saw_attached = Some(a.c2s_acked);
            }
        }
        assert_eq!(saw_attached, Some(0));

        // Now test ExitedPendingAck -> ExitAck -> Closed!
        core.state = HostState::Exited;
        let final_off = core.ring.push(b"done\n");
        let st = ExitStatusInfo::from_code(0);
        core.termination_phase = TerminationPhase::ExitedPendingAck {
            final_offset: final_off + 5,
            status: st.clone(),
        };
        // Normal Ack must NOT close the host before ExitAck arrives.
        assert!(!core.handle_wire(
            1,
            WireFrame::Ack {
                stream: STREAM_STDOUT,
                upto: final_off + 5,
            },
        ));
        assert!(matches!(
            core.termination_phase,
            TerminationPhase::ExitedPendingAck { .. }
        ));
        // ExitAck transitions cleanly to Closed and tells run_host to exit.
        assert!(core.handle_wire(1, WireFrame::ExitAck));
        assert_eq!(core.termination_phase, TerminationPhase::Closed);
    }

    #[test]
    fn host_hello_advertises_resize_px_ipc_capability() {
        let core = make_test_core([0x11u8; 32]);
        let IpcFrame::HostHello(hello) = core.make_hello() else {
            panic!("expected HostHello");
        };
        assert_eq!(hello.ipc_min, IPC_VERSION);
        assert!(hello.ipc_max >= HOST_IPC_MAX_RESIZE_PX);
        assert!(hello.ipc_max >= HOST_IPC_MAX_V2);
    }

    #[test]
    fn c2s_acked_post_write_invariant_and_rollback_on_failure() {
        let mut tracker = C2sWriteTracker::new();
        assert_eq!(tracker.written_offset(), 0);

        // Queueing bytes into PTY writer MUST NOT advance written_offset!
        let (fresh, end) = tracker.queue_fresh(0, b"echo hi\n");
        assert_eq!(fresh, b"echo hi\n");
        assert_eq!(end, 8);
        assert_eq!(tracker.in_flight_end(), 8);
        assert_eq!(tracker.written_offset(), 0);

        // Duplicate while in-flight is not double-queued.
        let (dup, _) = tracker.queue_fresh(0, b"echo hi\n");
        assert!(dup.is_empty());

        // Simulate PTY write failure -> rollback lets client retransmit from c2s_acked == 0!
        tracker.rollback_unwritten();
        assert_eq!(tracker.written_offset(), 0);
        assert_eq!(tracker.in_flight_end(), 0);
        let (retried, end2) = tracker.queue_fresh(0, b"echo hi\n");
        assert_eq!(retried, b"echo hi\n");
        assert_eq!(end2, 8);
        assert_eq!(tracker.written_offset(), 0);

        // Confirm write ONLY AFTER write_all succeeded.
        assert_eq!(tracker.confirm_written(8), 8);
        assert_eq!(tracker.written_offset(), 8);
    }

    #[test]
    fn make_before_break_same_candidate_does_not_self_supersede_and_watcher_is_readonly() {
        let secret = [0x61u8; 32];
        let mut core = make_test_core(secret);
        let cand_a = [0xA1u8; 16];
        let cand_b = [0xB2u8; 16];
        let cand_w = [0xC3u8; 16];

        let attach_v2 = |core: &mut HostCore,
                         conn_id: u64,
                         role: AttachRole,
                         epoch: u64,
                         cand: [u8; 16]| {
            let s_nonce = [conn_id as u8; 32];
            let c_nonce = [(conn_id as u8).wrapping_add(50); 32];
            core.handle_wire(
                conn_id,
                WireFrame::Hello(HelloFrame {
                    proto_max: PROTO_VERSION,
                    server_nonce: s_nonce,
                    caps: vec![],
                }),
            );
            core.handle_wire(
                conn_id,
                WireFrame::Attach(AttachFrame {
                    session_id: core.descriptor.sid,
                    client_nonce: c_nonce,
                    proof: [0u8; 32],
                    last_rx: 0,
                    last_rx_stderr: 0,
                    c2s_next: 0,
                    cols: 80,
                    rows: 24,
                    xpixel: 0,
                    ypixel: 0,
                }),
            );
            let proof = compute_server_proof(&secret, &core.descriptor.sid, &c_nonce, &s_nonce);
            core.handle_attach_v2(
                conn_id,
                AttachStartV2 {
                    role,
                    epoch,
                    candidate_id: cand,
                    last_rx: 0,
                    c2s_next_client: 0,
                    cols: 80,
                    rows: 24,
                    xpixel: 0,
                    ypixel: 0,
                    snapshot_allowed: true,
                    server_proof: proof,
                },
            );
        };

        // 1. Controller A attaches on conn 1 at epoch 1.
        let (mut rx1, _c1) = insert_conn(&mut core, 1);
        attach_v2(&mut core, 1, AttachRole::Controller, 1, cand_a);
        assert!(core.is_active_conn(1));
        while rx1.try_recv().is_ok() {}

        // 2. Same owner A performs make-before-break candidate dial on conn 2:
        //    MUST promote conn 2 WITHOUT sending Notice::Superseded to conn 1!
        let (mut rx2, _c2) = insert_conn(&mut core, 2);
        attach_v2(&mut core, 2, AttachRole::Controller, 1, cand_a);
        assert!(core.is_active_conn(2));
        while let Ok(msg) = rx1.try_recv() {
            assert!(
                !matches!(
                    msg,
                    OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Notice(NoticeKind::Superseded)))
                ),
                "same candidate_id make-before-break must NEVER self-supersede!"
            );
        }
        let attached_raw = rx2.try_recv().expect("conn 2 receives AttachedV2");
        assert!(matches!(attached_raw, OutboundIpc::Raw(IPC_V2_ATTACHED, _)));

        // 3. Distinct owner B with role=Controller is refused Busy (does not steal).
        let (mut rx3, _c3) = insert_conn(&mut core, 3);
        attach_v2(&mut core, 3, AttachRole::Controller, 5, cand_b);
        assert!(core.is_active_conn(2));
        assert!(matches!(
            rx3.try_recv().unwrap(),
            OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Refused(RefuseReason::Busy { .. })))
        ));

        // 4. Watcher joins read-only without disturbing active controller or accepting stdin.
        let (mut rx4, _c4) = insert_conn(&mut core, 4);
        attach_v2(&mut core, 4, AttachRole::Watch, 0, cand_w);
        assert!(core.is_active_conn(2));
        assert!(core.watchers.contains_key(&4));
        assert!(matches!(
            rx4.try_recv().unwrap(),
            OutboundIpc::Raw(IPC_V2_ATTACHED, _)
        ));

        // 5. Distinct owner B with role=Takeover DOES supersede controller A cleanly.
        let (mut rx5, _c5) = insert_conn(&mut core, 5);
        attach_v2(&mut core, 5, AttachRole::Takeover, 10, cand_b);
        assert!(core.is_active_conn(5));
        let mut saw_superseded = false;
        while let Ok(msg) = rx2.try_recv() {
            if matches!(
                msg,
                OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Notice(NoticeKind::Superseded)))
            ) {
                saw_superseded = true;
            }
        }
        assert!(saw_superseded, "explicit Takeover must emit Superseded to old controller");
        assert!(matches!(
            rx5.try_recv().unwrap(),
            OutboundIpc::Raw(IPC_V2_ATTACHED, _)
        ));
    }

    #[test]
    fn orphan_ttl_inherits_7d_and_forever_without_hidden_10m_kill() {
        let sid = SessionId::generate();
        let desc = test_descriptor(sid);
        let desc_json = serde_json::to_vec(&desc).unwrap();

        // 7-day finite session inherits ~7d orphan TTL (NEVER 600s!).
        let seven_days_secs = meshharbor_node_core::pty_resume::v2::DEFAULT_DETACH_TTL_SECS;
        let meta_7d = HostBootstrapMeta {
            endpoint: "/tmp/test-7d.sock".into(),
            descriptor_json: desc_json.clone(),
            seal: [1u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: None,
            allowed_sid: None,
            resume_secret: Some([2u8; 32]),
            sessions_dir: None,
            v2_ttl: Some(SessionTtl::DurationSecs(seven_days_secs)),
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: None,
            windows_staging_fallback: None,
            record_opt_out: true,
            recording_dir: None,
            local_recording_blob_budget_bytes: 0,
            recording_session_cap_bytes: None,
        };
        let core_7d = HostCore::new(meta_7d).unwrap();
        let orphan_7d = core_7d.orphan_ttl.expect("finite orphan TTL");
        assert!(
            orphan_7d >= Duration::from_secs(seven_days_secs - 5),
            "7d session orphan_ttl must inherit full 7d, got {orphan_7d:?}"
        );

        // Forever session has NO orphan TTL and NEVER expires!
        let meta_forever = HostBootstrapMeta {
            endpoint: "/tmp/test-forever.sock".into(),
            descriptor_json: desc_json,
            seal: [1u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: None,
            allowed_sid: None,
            resume_secret: Some([2u8; 32]),
            sessions_dir: None,
            v2_ttl: Some(SessionTtl::Forever),
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: None,
            windows_staging_fallback: None,
            record_opt_out: true,
            recording_dir: None,
            local_recording_blob_budget_bytes: 0,
            recording_session_cap_bytes: None,
        };
        let mut core_forever = HostCore::new(meta_forever).unwrap();
        core_forever.state = HostState::Running;
        assert_eq!(core_forever.orphan_ttl, None);
        assert_eq!(core_forever.detach_ttl, None);
        assert_eq!(core_forever.deadline_at, None);
        assert_eq!(core_forever.should_expire(), None);
    }

    #[test]
    fn windows_breakaway_honesty_never_reports_survives_when_breakaway_failed() {
        let (ok_p, ok_c) = measure_windows_persist_honesty(true);
        assert!(ok_p.survives_restart);
        assert_eq!(ok_c, PersistenceClass::SurvivesDaemonRestart);

        let (deg_p, deg_c) = measure_windows_persist_honesty(false);
        assert!(!deg_p.survives_restart);
        assert_eq!(deg_p.reason.as_deref(), Some("windows_job_breakaway_failed"));
        assert_eq!(
            deg_c,
            PersistenceClass::SurvivesNetworkOnly {
                reason: "windows_job_breakaway_failed".into()
            }
        );
    }

    #[test]
    fn takeover_with_unconfirmed_stdin_bytes_never_slices_new_controller_echo() {
        let secret = [0x71u8; 32];
        let mut core = make_test_core(secret);
        let cand_a = [0x1Au8; 16];
        let cand_b = [0x2Bu8; 16];

        let (stdin_tx, mut stdin_rx) = mpsc::channel(16);
        core.stdin_tx = Some(stdin_tx);

        let prep_attach = |core: &mut HostCore,
                           conn_id: u64,
                           role: AttachRole,
                           epoch: u64,
                           cand: [u8; 16]| {
            let s_nonce = [conn_id as u8; 32];
            let c_nonce = [(conn_id as u8).wrapping_add(77); 32];
            core.handle_wire(
                conn_id,
                WireFrame::Hello(HelloFrame {
                    proto_max: PROTO_VERSION,
                    server_nonce: s_nonce,
                    caps: vec![],
                }),
            );
            core.handle_wire(
                conn_id,
                WireFrame::Attach(AttachFrame {
                    session_id: core.descriptor.sid,
                    client_nonce: c_nonce,
                    proof: [0u8; 32],
                    last_rx: 0,
                    last_rx_stderr: 0,
                    c2s_next: 0,
                    cols: 80,
                    rows: 24,
                    xpixel: 0,
                    ypixel: 0,
                }),
            );
            let proof = compute_server_proof(&secret, &core.descriptor.sid, &c_nonce, &s_nonce);
            AttachStartV2 {
                role,
                epoch,
                candidate_id: cand,
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
                snapshot_allowed: false,
                server_proof: proof,
            }
        };

        // 1. Controller 1 attaches on conn 1 at epoch 1.
        let (mut rx1, _c1) = insert_conn(&mut core, 1);
        let req1 = prep_attach(&mut core, 1, AttachRole::Controller, 1, cand_a);
        core.handle_attach_v2(1, req1);
        while rx1.try_recv().is_ok() {}

        // 2. Controller 1 writes 3 unconfirmed bytes ("abc") — NOT yet confirmed by OS write!
        assert!(!core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 0,
                bytes: b"abc".to_vec(),
            },
        ));
        assert!(core.arbiter.has_in_flight_os_write());
        assert_eq!(core.written_offset, 0);
        let stream1 = match stdin_rx.try_recv().unwrap() {
            StdinOp::Data {
                input_stream_id,
                upto,
                bytes,
                ..
            } => {
                assert_eq!(upto, 3);
                assert_eq!(bytes, b"abc");
                input_stream_id
            }
            _ => panic!("expected StdinOp::Data"),
        };

        // 3. Controller 2 takes over while those 3 bytes remain unresolved!
        //    Under SessionArbiter I6, ownership stays QuiescencePending fencing input
        //    until OS write actually resolves (NO 200ms rollback override!).
        let (mut rx2, _c2) = insert_conn(&mut core, 2);
        let req2 = prep_attach(&mut core, 2, AttachRole::Takeover, 2, cand_b);
        core.handle_attach_v2(2, req2);
        assert!(core.arbiter.is_quiescence_pending());
        assert!(rx2.try_recv().is_err());

        // OS write resolves with error (0 bytes written) -> arbiter promotes Controller 2 with c2s_acked == 0!
        core.apply_os_write_progress(1, false, stream1, 0, true, true, Instant::now());
        assert!(!core.arbiter.is_quiescence_pending());
        let attached_v2: AttachedV2Host = match rx2.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_V2_ATTACHED, body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("expected AttachedV2Host, got {:?}", std::mem::discriminant(&other)),
        };
        assert_eq!(attached_v2.c2s_acked, 0);

        // 4. Controller 2 rebases to c2s_acked (0) and writes `echo\n` -> MUST land 100% intact (NOT `o\n`)!
        assert!(!core.handle_wire(
            2,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: attached_v2.c2s_acked,
                bytes: b"echo\n".to_vec(),
            },
        ));
        match stdin_rx.try_recv().unwrap() {
            StdinOp::Data {
                conn_id,
                input_stream_id,
                upto,
                bytes,
                ..
            } => {
                assert_eq!(conn_id, 2);
                assert_ne!(input_stream_id, stream1);
                assert_eq!(upto, 5);
                assert_eq!(
                    bytes, b"echo\n",
                    "full `echo\\n` must land intact, never sliced to `o\\n`"
                );
            }
            _ => panic!("expected StdinOp::Data for controller 2"),
        }
    }

    #[test]
    fn partial_write_mid_buffer_error_commits_prefix_and_never_replays() {
        let mut tracker = C2sWriteTracker::new();
        let (fresh, end) = tracker.queue_fresh(0, b"0123456789");
        assert_eq!(fresh, b"0123456789");
        assert_eq!(end, 10);
        assert_eq!(tracker.written_offset(), 0);

        // OS write_once writes 4 bytes, then 2 more bytes and fails with EIO mid-buffer!
        assert_eq!(tracker.confirm_written(4), 4);
        assert_eq!(tracker.rollback_unwritten_after(6), 6);
        assert_eq!(tracker.written_offset(), 6);
        assert_eq!(tracker.in_flight_end(), 6);

        // Client retransmits [0..10): ONLY [6..10) is queued, ZERO replay of [0..6)!
        let (retry_fresh, retry_end) = tracker.queue_fresh(0, b"0123456789");
        assert_eq!(retry_fresh, b"6789");
        assert_eq!(retry_end, 10);
        assert_eq!(tracker.confirm_written(10), 10);
    }

    #[test]
    fn flood_coalescer_snapshot_captures_exact_prefix_before_applying_new_window_bytes() {
        let secret = [0x81u8; 32];
        let mut core = make_test_core(secret);
        let (mut rx1, _c1) = insert_conn(&mut core, 1);
        let s_nonce = [0x11u8; 32];
        let c_nonce = [0x22u8; 32];
        core.handle_wire(
            1,
            WireFrame::Hello(HelloFrame {
                proto_max: PROTO_VERSION,
                server_nonce: s_nonce,
                caps: vec![],
            }),
        );
        core.handle_wire(
            1,
            WireFrame::Attach(AttachFrame {
                session_id: core.descriptor.sid,
                client_nonce: c_nonce,
                proof: [0u8; 32],
                last_rx: 0,
                last_rx_stderr: 0,
                c2s_next: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            }),
        );
        let proof = compute_server_proof(&secret, &core.descriptor.sid, &c_nonce, &s_nonce);
        core.handle_attach(
            1,
            AttachStartFrame {
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                snapshot_allowed: true,
                server_proof: proof,
            },
        );
        while rx1.try_recv().is_ok() {}

        // Trigger flood overflow inside window starting at t=1000.
        core.flood_coalescer = OutputFloodCoalescer::new(33, 1024, 4096);
        let chunk_a = vec![b'A'; 5000];
        core.ingest_pty_output(chunk_a.clone(), 1000);
        assert!(core.flood_coalescer.is_flooding());

        // New chunk B arrives AFTER window elapsed (t=1050):
        // Snapshot for window 1 MUST be captured at at_seq == 5000 (strictly BEFORE applying chunk B)!
        let chunk_b = b"\x1b[2J\x1b[1;1HAFTER-CUT-MARKER".to_vec();
        core.ingest_pty_output(chunk_b.clone(), 1050);

        let mut saw_snap = None;
        while let Ok(msg) = rx1.try_recv() {
            if let OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Snapshot {
                at_seq, bytes, ..
            })) = msg
            {
                saw_snap = Some((at_seq, bytes));
            }
        }
        let (snap_at_seq, snap_bytes) = saw_snap.expect("expected exact [0, 5000) snapshot");
        assert_eq!(
            snap_at_seq, 5000,
            "snapshot offset MUST equal end of flushed window (5000), NOT 5000 + chunk_b.len()"
        );

        // Verify snapshot reflects ONLY [0, 5000) (contains 'A', does NOT contain AFTER-CUT-MARKER),
        // and applying chunk_b after snap_bytes converges identically to uninterrupted [chunk_a + chunk_b]!
        let mut restored = meshharbor_node_core::session::TerminalProfileEngine::new(80, 24);
        restored.process(&snap_bytes);
        assert!(
            !restored.plain_text().contains("AFTER-CUT-MARKER"),
            "snapshot at 5000 must NOT leak bytes from >= 5000!"
        );
        restored.process(&chunk_b);

        let mut uninterrupted = meshharbor_node_core::session::TerminalProfileEngine::new(80, 24);
        uninterrupted.process(&chunk_a);
        uninterrupted.process(&chunk_b);
        assert_eq!(restored.profile(), uninterrupted.profile());
    }

    #[tokio::test]
    async fn takeover_drains_in_flight_stdin_before_publishing_new_controller_offset() {
        let secret = [0x72u8; 32];
        let mut core = make_test_core(secret);
        let cand_a = [0x3Au8; 16];
        let cand_b = [0x4Bu8; 16];

        let (stdin_tx, mut stdin_rx) = mpsc::channel(16);
        core.stdin_tx = Some(stdin_tx);

        let prep_attach = |core: &mut HostCore,
                           conn_id: u64,
                           role: AttachRole,
                           epoch: u64,
                           cand: [u8; 16]| {
            let s_nonce = [conn_id as u8; 32];
            let c_nonce = [(conn_id as u8).wrapping_add(88); 32];
            core.handle_wire(
                conn_id,
                WireFrame::Hello(HelloFrame {
                    proto_max: PROTO_VERSION,
                    server_nonce: s_nonce,
                    caps: vec![],
                }),
            );
            core.handle_wire(
                conn_id,
                WireFrame::Attach(AttachFrame {
                    session_id: core.descriptor.sid,
                    client_nonce: c_nonce,
                    proof: [0u8; 32],
                    last_rx: 0,
                    last_rx_stderr: 0,
                    c2s_next: 0,
                    cols: 80,
                    rows: 24,
                    xpixel: 0,
                    ypixel: 0,
                }),
            );
            let proof = compute_server_proof(&secret, &core.descriptor.sid, &c_nonce, &s_nonce);
            AttachStartV2 {
                role,
                epoch,
                candidate_id: cand,
                last_rx: 0,
                c2s_next_client: 0,
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
                snapshot_allowed: false,
                server_proof: proof,
            }
        };

        let (mut rx1, _c1) = insert_conn(&mut core, 1);
        let req1 = prep_attach(&mut core, 1, AttachRole::Controller, 1, cand_a);
        core.schedule_or_handle_attach(1, req1, true);
        while rx1.try_recv().is_ok() {}

        // Controller 1 writes 3 bytes now in flight.
        assert!(!core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 0,
                bytes: b"xyz".to_vec(),
            },
        ));
        let stream1 = match stdin_rx.try_recv().unwrap() {
            StdinOp::Data {
                input_stream_id,
                upto,
                bytes,
                ..
            } => {
                assert_eq!(bytes, b"xyz");
                assert_eq!(upto, 3);
                input_stream_id
            }
            _ => panic!("expected StdinOp::Data"),
        };

        // Controller 2 requests Takeover while those 3 bytes are draining -> arbiter enters QuiescencePending!
        let (mut rx2, _c2) = insert_conn(&mut core, 2);
        let req2 = prep_attach(&mut core, 2, AttachRole::Takeover, 2, cand_b);
        core.schedule_or_handle_attach(2, req2, true);
        assert!(core.arbiter.is_quiescence_pending());
        assert!(core.pending_legacy_quiesce_attach.is_some());
        assert!(
            rx2.try_recv().is_err(),
            "AttachedV2 must NOT be published until in-flight writes finish draining"
        );

        // Once writer finishes those 3 bytes and reports OS progress, Takeover completes with c2s_acked == 3!
        core.apply_os_write_progress(1, false, stream1, 3, true, false, Instant::now());
        assert!(core.pending_legacy_quiesce_attach.is_none());
        assert!(!core.arbiter.is_quiescence_pending());
        let attached_v2: AttachedV2Host = match rx2.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_V2_ATTACHED, body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("expected AttachedV2Host, got {:?}", std::mem::discriminant(&other)),
        };
        assert_eq!(attached_v2.c2s_acked, 3);

        // Controller 2 rebases to 3 and writes `echo\n` -> full 5 bytes arrive intact!
        assert!(!core.handle_wire(
            2,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: attached_v2.c2s_acked,
                bytes: b"echo\n".to_vec(),
            },
        ));
        match stdin_rx.try_recv().unwrap() {
            StdinOp::Data { bytes, upto, .. } => {
                assert_eq!(bytes, b"echo\n");
                assert_eq!(upto, 8);
            }
            _ => panic!("expected StdinOp::Data"),
        }
    }

    #[tokio::test]
    async fn live_host_arbiter_quiescence_wait_expiry_fences_input_and_wires_recorder_and_command_blocks() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("live-host-rec");
        let sid = SessionId::generate();
        let desc = test_descriptor(sid);
        let inc = uuid::Uuid::new_v4();
        let meta = HostBootstrapMeta {
            endpoint: "/tmp/unused-live.sock".into(),
            descriptor_json: serde_json::to_vec(&desc).unwrap(),
            seal: [9u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: None,
            allowed_sid: None,
            resume_secret: Some([0x33u8; 32]),
            sessions_dir: None,
            v2_ttl: None,
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: Some(inc),
            windows_staging_fallback: None,
            record_opt_out: false,
            recording_dir: Some(rec_dir.clone()),
            local_recording_blob_budget_bytes: 16 * 1024 * 1024,
            recording_session_cap_bytes: None,
        };
        let mut core = HostCore::new(meta).unwrap();
        core.state = HostState::Running;
        core.init_live_recorder(80, 24, now_unix_ms());
        let (stdin_tx, mut stdin_rx) = mpsc::channel(16);
        core.stdin_tx = Some(stdin_tx);

        // Verify HostHello carries exact host_incarnation and host_pid (`P1 #11`, `P2 #6`).
        let IpcFrame::HostHello(hello) = core.make_hello() else {
            panic!("expected HostHello");
        };
        assert_eq!(hello.host_incarnation, Some(inc));
        assert_eq!(hello.host_pid, Some(std::process::id()));

        // Subscribe daemon event monitor (`P1 #4`).
        let (mut sub_rx, _sub_c) = insert_conn(&mut core, 100);
        core.handle_session_subscribe_events(
            100,
            SessionSubscribeEventsRequest {
                include_output: false,
                include_snapshot: false,
                include_directory_events: true,
                ..Default::default()
            },
        );

        // Attach Writer 1 via IPC_SESSION_CONTROL_REQ -> SessionArbiter grants writer_gen = 1.
        let (mut rx1, _c1) = insert_conn(&mut core, 1);
        let now = now_unix_ms();
        let attach_req = meshharbor_node_core::session::SessionControlRequest {
            protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
            request_id: uuid::Uuid::new_v4(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            request_digest: [0u8; 32],
            session: core.arbiter.session_key(),
            intent: meshharbor_node_core::session::SessionControlIntent::Attach {
                quiesce_wait_ms: 50,
            },
        }
        .with_computed_digest();
        core.handle_session_control_ipc(
            1,
            SessionControlIpcRequest {
                request: attach_req,
                principal_id: "alice".into(),
                device_label: Some("desktop".into()),
                include_snapshot: false,
            },
        );
        let lease1 = match rx1.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_SESSION_CONTROL_RESP, body) => {
                let resp: SessionControlIpcResponse = serde_json::from_slice(&body).unwrap();
                match resp.outcome {
                    meshharbor_node_core::session::ControlOutcome::Granted { lease } => lease,
                    other => panic!("expected Granted, got {other:?}"),
                }
            }
            _ => panic!("expected IPC_SESSION_CONTROL_RESP"),
        };

        // Writer 1 submits input -> OS write is now IN FLIGHT!
        core.handle_session_input_ipc(
            1,
            meshharbor_node_core::session::InputFrame {
                session: core.arbiter.session_key(),
                writer_gen: lease1.writer_gen,
                binding_gen: lease1.binding_gen,
                binding_id: lease1.binding_id,
                input_stream_id: lease1.input_stream_id,
                offset: 0,
                bytes: bytes::Bytes::from_static(b"ls\n"),
            },
        );
        assert!(stdin_rx.try_recv().is_ok());

        // Writer 2 steals while Writer 1's OS write is blocked -> enters QuiescencePending!
        let (mut rx2, _c2) = insert_conn(&mut core, 2);
        let steal_req = meshharbor_node_core::session::SessionControlRequest {
            protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
            request_id: uuid::Uuid::new_v4(),
            issued_at_unix_ms: now + 1,
            expires_at_unix_ms: now + 60_000,
            request_digest: [0u8; 32],
            session: core.arbiter.session_key(),
            intent: meshharbor_node_core::session::SessionControlIntent::Steal {
                expected_writer_gen: Some(lease1.writer_gen),
                quiesce_wait_ms: 50,
            },
        }
        .with_computed_digest();
        core.handle_session_control_ipc(
            2,
            SessionControlIpcRequest {
                request: steal_req,
                principal_id: "alice".into(),
                device_label: Some("cli".into()),
                include_snapshot: false,
            },
        );
        // Simulate `quiesce_wait_ms` expiring BEFORE OS write resolves:
        core.flush_expired_session_control_quiesce_wait();
        let (pending_wg, pending_bg) = match rx2.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_SESSION_CONTROL_RESP, body) => {
                let resp: SessionControlIpcResponse = serde_json::from_slice(&body).unwrap();
                match resp.outcome {
                    meshharbor_node_core::session::ControlOutcome::QuiescencePending {
                        writer_gen,
                        binding_gen,
                        ..
                    } => (writer_gen, binding_gen),
                    other => panic!("expected QuiescencePending, got {other:?}"),
                }
            }
            _ => panic!("expected IPC_SESSION_CONTROL_RESP"),
        };
        assert!(
            core.arbiter.is_quiescence_pending(),
            "elapsed quiesce wait MUST leave arbiter QuiescencePending fencing input!"
        );

        // Input from replacement writer MUST be rejected as QuiescencePending!
        core.handle_session_input_ipc(
            2,
            meshharbor_node_core::session::InputFrame {
                session: core.arbiter.session_key(),
                writer_gen: pending_wg,
                binding_gen: pending_bg,
                binding_id: uuid::Uuid::new_v4(),
                input_stream_id: uuid::Uuid::new_v4(),
                offset: 0,
                bytes: bytes::Bytes::from_static(b"must-be-fenced\n"),
            },
        );
        match rx2.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_SESSION_INPUT_ACK, body) => {
                let resp: SessionInputIpcResponse = serde_json::from_slice(&body).unwrap();
                assert!(matches!(resp, SessionInputIpcResponse::QuiescencePending { .. }));
            }
            _ => panic!("expected QuiescencePending input rejection"),
        }

        // Now OS write finishes -> arbiter promotes Writer 2 cleanly!
        core.apply_os_write_progress(
            1,
            true,
            lease1.input_stream_id,
            3,
            true,
            false,
            Instant::now(),
        );
        assert!(!core.arbiter.is_quiescence_pending());
        assert_eq!(core.arbiter.current_writer_gen(), 2);

        // Feed PTY output containing OSC 133 command block -> MhRecRecorder writes frames AND
        // daemon event subscriber receives CommandBlockCompleted (`P1 #4`, `P1 #6`)!
        core.ingest_pty_output(
            b"\x1b]633;E;echo ok\x07\x1b]133;C\x07ok\r\n\x1b]133;D;0\x07".to_vec(),
            now + 500,
        );
        let mut saw_cmd_block = false;
        while let Ok(msg) = sub_rx.try_recv() {
            if let OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, body) = msg
                && let Ok(SessionHostEventPush::CommandBlockCompleted(blk)) =
                    serde_json::from_slice(&body)
            {
                assert_eq!(blk.command_text.as_deref(), Some("echo ok"));
                assert_eq!(blk.exit_code, Some(0));
                saw_cmd_block = true;
            }
        }
        assert!(saw_cmd_block, "completed CommandBlock MUST be delivered to event subscriber");
        let rec = core.recorder.as_mut().expect("live MhRecRecorder active");
        rec.finalize().unwrap();
        assert!(rec.manifest().frame_count >= 2, "MhRecRecorder must record output + command marker");
    }

    fn sample_desc() -> SessionDescriptor {
        test_descriptor(SessionId::generate())
    }

    fn sample_meta(desc: &SessionDescriptor) -> HostBootstrapMeta {
        HostBootstrapMeta {
            endpoint: "/tmp/unused-test.sock".into(),
            descriptor_json: serde_json::to_vec(desc).unwrap(),
            seal: [7u8; 32],
            scope_unit: None,
            job_name: None,
            allowed_uid: None,
            allowed_sid: None,
            resume_secret: Some([0x22u8; 32]),
            sessions_dir: None,
            v2_ttl: None,
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: Some(uuid::Uuid::new_v4()),
            windows_staging_fallback: None,
            record_opt_out: false,
            recording_dir: None,
            local_recording_blob_budget_bytes: 16 * 1024 * 1024,
            recording_session_cap_bytes: None,
        }
    }

    #[test]
    fn recording_rotation_keyframe_captures_exact_pre_chunk_boundary_with_parser_carry() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("rec-f5");
        let desc = sample_desc();
        let mut meta = sample_meta(&desc);
        meta.recording_dir = Some(rec_dir.clone());
        meta.local_recording_blob_budget_bytes = 64 * 1024;
        let mut core = HostCore::new(meta).unwrap();

        // Configure tight rotation caps so a tail rotation happens cleanly on chunk 3!
        let session_uuid = uuid::Uuid::from_bytes(desc.sid.0);
        let mut cfg = crate::mhrec::MhRecConfig::standard(
            session_uuid,
            core.host_incarnation,
            80,
            24,
            1_700_000_000_000,
            64 * 1024,
        );
        cfg.session_cap_bytes = 1350;
        cfg.head_cap_bytes = 400;
        cfg.reserved_publication_headroom_bytes = 150;
        cfg.tail_segment_target_bytes = 350;
        let (rec, _) = crate::mhrec::MhRecRecorder::recover_or_open(rec_dir.clone(), cfg).unwrap();
        core.recorder = Some(rec);

        let t0 = 1_700_000_001_000u64;
        // Fill head + multiple tail segments with incompressible pseudo-random printable lines
        // so rotation triggers reliably, ending the chunk right before rotation with an
        // unfinished CSI sequence (`\x1b[31`) that the rotated boundary chunk completes (`mBOUNDARY_MARKER`)!
        for i in 0..12u64 {
            let mut line = Vec::new();
            for j in 0..220u64 {
                line.push(b'A' + (((i * 37 + j * 13 + (j * j)) % 26) as u8));
            }
            line.extend_from_slice(b"\r\n");
            core.ingest_pty_output(line, t0 + i * 10);
        }
        // Feed unfinished escape sequence `\x1b[31` right before triggering rotation.
        core.ingest_pty_output(b"\x1b[31".to_vec(), t0 + 500);
        let before_boundary = core.ring.head_offset();

        // Trigger rotation with a boundary chunk that finishes `\x1b[31m` and prints a unique token!
        let mut trigger = b"mUNIQUE_BOUNDARY_TOKEN_999:".to_vec();
        for j in 0..420u64 {
            trigger.push(b'a' + (((j * 19 + j * j * 3) % 26) as u8));
        }
        core.ingest_pty_output(trigger, t0 + 600);

        let rec = core.recorder.as_mut().unwrap();
        rec.finalize().unwrap();
        assert!(
            rec.manifest().keyframe_count >= 1,
            "expected at least one rotation keyframe; got manifest {:?}",
            rec.manifest()
        );

        // Verify the rotation keyframe at `before_boundary` does NOT contain `UNIQUE_BOUNDARY_TOKEN_999`
        // AND ends with exact parser carry `\x1b[31`, so replay never duplicates the boundary chunk!
        let mhrec_exp = crate::mhrec::export::export_mhrec(&rec_dir).unwrap();
        let mut off = 0usize;
        let mut boundary_kf_bytes: Option<Vec<u8>> = None;
        let mut token_occurrences = 0usize;
        while off < mhrec_exp.bytes.len() {
            let (frame, consumed) =
                crate::mhrec::SealedFrame::decode_from_slice(&mhrec_exp.bytes[off..]).unwrap();
            off += consumed;
            let plain = frame.decompress().unwrap();
            if plain
                .windows(b"UNIQUE_BOUNDARY_TOKEN_999".len())
                .any(|w| w == b"UNIQUE_BOUNDARY_TOKEN_999")
            {
                token_occurrences += 1;
            }
            if frame.header.frame_kind == crate::mhrec::FrameKind::Keyframe
                && frame.header.raw_offset_start == before_boundary
            {
                boundary_kf_bytes = Some(plain);
            }
        }
        assert_eq!(
            token_occurrences, 1,
            "boundary output chunk MUST appear strictly once (never duplicated inside keyframe!)"
        );
        if let Some(kf) = boundary_kf_bytes {
            assert!(
                kf.ends_with(b"\x1b[31"),
                "keyframe at boundary must include unfinished CSI parser_carry; tail={:?}",
                &kf[kf.len().saturating_sub(16)..]
            );
            assert!(
                !kf.ends_with(b"\x1b[31\x1b[31"),
                "keyframe must NOT duplicate parser_carry (`Board A F5`)!"
            );
        }
    }

    #[test]
    fn rotation_keyframe_continuation_equivalence_across_split_utf8_and_split_csi_without_duplication() {
        use meshharbor_node_core::session::TerminalProfileEngine;

        let make_core_and_rec = |rec_dir: &Path| {
            let desc = sample_desc();
            let mut meta = sample_meta(&desc);
            meta.recording_dir = Some(rec_dir.to_path_buf());
            meta.local_recording_blob_budget_bytes = 64 * 1024;
            let mut core = HostCore::new(meta).unwrap();
            let session_uuid = uuid::Uuid::from_bytes(desc.sid.0);
            let mut cfg = crate::mhrec::MhRecConfig::standard(
                session_uuid,
                core.host_incarnation,
                80,
                24,
                1_700_000_000_000,
                64 * 1024,
            );
            cfg.session_cap_bytes = 3600;
            cfg.head_cap_bytes = 600;
            cfg.reserved_publication_headroom_bytes = 200;
            cfg.tail_segment_target_bytes = 450;
            let (rec, _) =
                crate::mhrec::MhRecRecorder::recover_or_open(rec_dir.to_path_buf(), cfg).unwrap();
            core.recorder = Some(rec);
            core
        };

        let verify_split_case = |label: &str, prefix_split: &[u8], suffix_split: &[u8]| {
            let tmp = tempfile::tempdir().unwrap();
            let rec_dir = tmp.path().join(label);
            let mut core = make_core_and_rec(&rec_dir);
            let mut reference = TerminalProfileEngine::new(80, 24);
            let t0 = 1_700_000_001_000u64;

            let mut i = 0u64;
            // Fill head + multiple tail segments right up to the rotation threshold (just below active_cap = 3400)
            // so the post-prefix_split trigger chunk is GUARANTEED to evict an oldest tail segment and write
            // a mandatory rotation keyframe at exact `before_boundary` with ample remaining keyframe budget!
            while i < 80 {
                let mut line = Vec::new();
                for j in 0..160u64 {
                    let b = ((i.wrapping_mul(131) ^ j.wrapping_mul(73) ^ (j * j)) % 26) as u8;
                    line.push(b'A' + b);
                }
                line.extend_from_slice(b"\r\n");
                reference.process(&line);
                core.ingest_pty_output(line, t0 + i * 10);
                i += 1;
                let rec_m = core.recorder.as_ref().unwrap().manifest();
                if rec_m.total_compressed_bytes >= 3050 {
                    break;
                }
            }
            reference.process(prefix_split);
            core.ingest_pty_output(prefix_split.to_vec(), t0 + 1000);
            let before_boundary = core.ring.head_offset();

            let mut trigger = suffix_split.to_vec();
            trigger.extend_from_slice(b"OK_TAIL:");
            let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;
            for _ in 0..460u64 {
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                trigger.push(b'!' + ((lcg >> 33) % 90) as u8);
            }
            reference.process(&trigger);
            core.ingest_pty_output(trigger.clone(), t0 + 1100);
            core.flush_vt_backlog();
            core.recorder.as_mut().unwrap().finalize().unwrap();

            let mhrec_exp = crate::mhrec::export::export_mhrec(&rec_dir).unwrap();
            let mut off = 0usize;
            let mut boundary_kf: Option<Vec<u8>> = None;
            while off < mhrec_exp.bytes.len() {
                let (frame, consumed) =
                    crate::mhrec::SealedFrame::decode_from_slice(&mhrec_exp.bytes[off..]).unwrap();
                off += consumed;
                if frame.header.frame_kind == crate::mhrec::FrameKind::Keyframe
                    && frame.header.raw_offset_start == before_boundary
                {
                    boundary_kf = Some(frame.decompress().unwrap());
                }
            }
            let kf = boundary_kf.expect("rotation keyframe at split boundary must exist");
            let mut doubled = Vec::with_capacity(prefix_split.len() * 2);
            doubled.extend_from_slice(prefix_split);
            doubled.extend_from_slice(prefix_split);
            assert!(
                !kf.ends_with(&doubled),
                "{label}: keyframe duplicated parser_carry!"
            );

            // Reconstruct from keyframe + post-boundary tail and assert exact cell-for-cell equivalence!
            let mut replay = TerminalProfileEngine::new(80, 24);
            replay.process(&kf);
            replay.process(&trigger);
            let ref_snap = reference.capture_snapshot();
            let rep_snap = replay.capture_snapshot();
            assert_eq!(
                rep_snap.state, ref_snap.state,
                "{label}: cell-for-cell restoration after keyframe+tail must match continuous reference"
            );
            assert_eq!(rep_snap.parser_carry, ref_snap.parser_carry);
        };

        // Case 1: Split 3-byte Chinese UTF-8 character "中" (`[0xE4, 0xB8, 0xAD]`) across rotation boundary!
        verify_split_case("split-utf8", &[0xE4, 0xB8], &[0xAD, b'!']);
        // Case 2: Split CSI color escape sequence (`\x1b[31mRED`) across rotation boundary!
        verify_split_case("split-csi", b"\x1b[3", b"1mRED");
    }

    #[test]
    fn sticky_exited_event_never_drops_on_full_subscriber_channel() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();

        // Capacity-1 subscriber channel: fill it before pushing Exited!
        let (tx, mut rx) = mpsc::channel::<OutboundIpc>(1);
        let cancel = tokio_util::sync::CancellationToken::new();
        core.conns.insert(
            77,
            ConnHandle {
                tx: tx.clone(),
                reader_cancel: cancel,
                v2_capable: true,
            },
        );
        core.handle_session_subscribe_events(
            77,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: true,
                ..Default::default()
            },
        );

        // Saturate the 1-slot subscriber channel with a dummy frame.
        tx.try_send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, b"{}".to_vec()))
            .unwrap();

        // Push terminal Exited while channel is FULL -> MUST stay sticky!
        let sid = uuid::Uuid::from_bytes(desc.sid.0);
        core.push_session_event(SessionHostEventPush::Exited {
            session_id: sid,
            host_incarnation: core.host_incarnation,
            exit_code: Some(0),
            exited_at_unix_ms: 123_456,
            incomplete_drain: false,
        });
        assert!(
            core.session_event_subs
                .get(&77)
                .unwrap()
                .pending_exit_body
                .is_some(),
            "Exited event must remain sticky when subscriber channel is full"
        );

        // Drain the blocking item and flush -> sticky Exited MUST be delivered intact!
        let _ = rx.try_recv().unwrap();
        core.flush_subscriber_overflow_notices();
        let delivered = rx.try_recv().expect("sticky Exited must flush once space opens");
        match delivered {
            OutboundIpc::Raw(tag, body) => {
                assert_eq!(tag, IPC_SESSION_EVENT_PUSH);
                let ev: SessionHostEventPush = serde_json::from_slice(&body).unwrap();
                assert!(matches!(
                    ev,
                    SessionHostEventPush::Exited {
                        exit_code: Some(0),
                        ..
                    }
                ));
            }
            _ => panic!("expected Raw IPC_SESSION_EVENT_PUSH"),
        }
        assert!(
            core.session_event_subs
                .get(&77)
                .unwrap()
                .pending_exit_body
                .is_none()
        );
    }

    #[test]
    fn teardown_drain_ceiling_exceeds_pty_post_exit_drain_budget() {
        assert!(
            TEARDOWN_DRAIN_CEILING_HEADROOM > PTY_POST_EXIT_DRAIN_BUDGET,
            "teardown wait ceiling must strictly exceed PTY post-exit drain budget (`Board A F10`)"
        );
    }

    #[test]
    fn legacy_stdin_eof_drains_all_queued_entries_in_order_and_rejects_post_eof_arrivals() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(16);
        core.stdin_tx = Some(stdin_tx);

        let (tx1, _rx1) = mpsc::channel::<OutboundIpc>(32);
        let cancel1 = tokio_util::sync::CancellationToken::new();
        core.conns.insert(
            1,
            ConnHandle {
                tx: tx1.clone(),
                reader_cancel: cancel1,
                v2_capable: true,
            },
        );
        let now = now_unix_ms();
        let attach_out = core.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            },
            arbiter::CallerIdentity {
                principal_id: desc.principal.clone(),
                device_label: None,
            },
            now,
        );
        let lease = match attach_out {
            meshharbor_node_core::session::ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        core.active_attach = Some((1, [1u8; 16], tx1));
        core.legacy_writer_lease = Some((1, lease.clone(), 0));

        // Send 3 chunks while chunk 1 is still in flight -> chunks 2 and 3 queue in `pending_stdin`.
        core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 0,
                bytes: b"aaa".to_vec(),
            },
        );
        core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 3,
                bytes: b"bbb".to_vec(),
            },
        );
        core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 6,
                bytes: b"ccc".to_vec(),
            },
        );
        // Client immediately sends EOF while chunks 2 & 3 are still queued!
        core.handle_wire(1, WireFrame::Eof { stream: STREAM_STDIN });
        // Post-EOF new arrival MUST be rejected (not queued)!
        core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 9,
                bytes: b"ddd".to_vec(),
            },
        );

        let mut written_ops: Vec<Vec<u8>> = Vec::new();
        let mut saw_eof = false;
        while let Ok(op) = stdin_rx.try_recv() {
            match op {
                StdinOp::Data {
                    conn_id,
                    is_session_input,
                    input_stream_id,
                    bytes,
                    started_at,
                    ..
                } => {
                    let n = bytes.len();
                    written_ops.push(bytes);
                    core.apply_os_write_progress(
                        conn_id,
                        is_session_input,
                        input_stream_id,
                        n,
                        true,
                        false,
                        started_at,
                    );
                }
                StdinOp::Eof => {
                    saw_eof = true;
                }
            }
        }
        assert_eq!(
            written_ops,
            vec![b"aaa".to_vec(), b"bbb".to_vec(), b"ccc".to_vec()],
            "all pre-EOF queued entries must drain in exact order; post-EOF 'ddd' must be rejected"
        );
        assert!(saw_eof, "StdinOp::Eof must be sent once pre-EOF queue drains completely");
    }

    #[test]
    fn subscriber_ipc_overflow_emits_explicit_output_overflow_notification_when_space_opens() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();
        // Tiny capacity-1 subscriber channel to deterministically trigger IPC overflow!
        let (sub_tx, mut sub_rx) = mpsc::channel::<OutboundIpc>(1);
        core.conns.insert(
            5,
            ConnHandle {
                tx: sub_tx,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.handle_session_subscribe_events(
            5,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: false,
                ..Default::default()
            },
        );
        let now = now_unix_ms();
        // First chunk fills the 1-slot channel; second (final!) chunk overflows!
        core.ingest_pty_output(b"chunk-1".to_vec(), now);
        core.ingest_pty_output(b"chunk-2-final".to_vec(), now + 1);
        assert!(core.session_event_subs.get(&5).unwrap().output_overflowed);

        // Drain the 1st chunk to open capacity, then tick flush -> explicit `OutputOverflow` arrives!
        let first = sub_rx.try_recv().unwrap();
        assert!(matches!(first, OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, _)));
        core.flush_subscriber_overflow_notices();
        assert!(!core.session_event_subs.get(&5).unwrap().output_overflowed);
        match sub_rx.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, body) => {
                let ev: SessionHostEventPush = serde_json::from_slice(&body).unwrap();
                assert!(
                    matches!(ev, SessionHostEventPush::OutputOverflow { head_offset, .. } if head_offset == 20),
                    "expected OutputOverflow at head_offset 20, got {ev:?}"
                );
            }
            _ => panic!("expected explicit OutputOverflow push"),
        }
    }

    #[tokio::test]
    async fn shutdown_flush_delivers_output_overflow_strictly_before_exited_and_records_timeouts() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();
        // Capacity-2 channel: 1 slot pre-filled, drained asynchronously so shutdown flush
        // MUST emit OutputOverflow strictly BEFORE Exited!
        let (sub_tx, mut sub_rx) = mpsc::channel::<OutboundIpc>(1);
        core.conns.insert(
            9,
            ConnHandle {
                tx: sub_tx,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.handle_session_subscribe_events(
            9,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: true,
                ..Default::default()
            },
        );
        let now = now_unix_ms();
        core.ingest_pty_output(b"fill-slot".to_vec(), now);
        core.ingest_pty_output(b"overflow-chunk".to_vec(), now + 1);
        assert!(core.session_event_subs.get(&9).unwrap().output_overflowed);

        let sid = uuid::Uuid::from_bytes(desc.sid.0);
        core.push_session_event(SessionHostEventPush::Exited {
            session_id: sid,
            host_incarnation: core.host_incarnation,
            exit_code: Some(0),
            exited_at_unix_ms: now + 2,
            incomplete_drain: true,
        });
        assert!(core.session_event_subs.get(&9).unwrap().pending_exit_body.is_some());

        // Consumer drains items sequentially on a background task while shutdown flush runs!
        let consumer = tokio::spawn(async move {
            let mut events = Vec::new();
            for _ in 0..3 {
                if let Some(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, body)) = sub_rx.recv().await {
                    if let Ok(ev) = decode_session_ipc_json::<SessionHostEventPush>(&body) {
                        events.push(ev);
                    }
                }
            }
            events
        });

        let failures = flush_shutdown_session_events(&mut core, Duration::from_millis(250)).await;
        assert_eq!(failures, 0);
        assert_eq!(core.shutdown_event_flush_failures, 0);

        let events = consumer.await.unwrap();
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0], SessionHostEventPush::OutputChunk { .. }));
        assert!(
            matches!(events[1], SessionHostEventPush::OutputOverflow { .. }),
            "shutdown flush MUST deliver OutputOverflow strictly BEFORE Exited; got {:?}",
            events
        );
        assert!(
            matches!(
                events[2],
                SessionHostEventPush::Exited {
                    incomplete_drain: true,
                    ..
                }
            ),
            "Exited must follow OutputOverflow preserving incomplete_drain; got {:?}",
            events
        );

        // Part B: Permanently blocked subscriber MUST record explicit timeout failure!
        let (stuck_tx, _stuck_rx) = mpsc::channel::<OutboundIpc>(1);
        stuck_tx
            .try_send(OutboundIpc::Raw(IPC_SESSION_EVENT_PUSH, b"{}".to_vec()))
            .unwrap();
        core.conns.insert(
            10,
            ConnHandle {
                tx: stuck_tx,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.handle_session_subscribe_events(
            10,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: true,
                ..Default::default()
            },
        );
        core.session_event_subs.get_mut(&10).unwrap().output_overflowed = true;
        core.session_event_subs.get_mut(&10).unwrap().pending_exit_body = Some(b"{}".to_vec());
        let stuck_failures =
            flush_shutdown_session_events(&mut core, Duration::from_millis(20)).await;
        assert_eq!(stuck_failures, 1);
        assert_eq!(core.shutdown_event_flush_failures, 1);
    }

    #[test]
    fn recording_quota_ipc_emits_explicit_ack_and_conn_drop_cancels_pending_quiescence() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();
        let (tx1, mut rx1) = mpsc::channel::<OutboundIpc>(16);
        let (tx2, _rx2) = mpsc::channel::<OutboundIpc>(16);
        core.conns.insert(
            1,
            ConnHandle {
                tx: tx1,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.conns.insert(
            2,
            ConnHandle {
                tx: tx2,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.handle_session_subscribe_events(
            2,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: false,
                ..Default::default()
            },
        );

        // 1. Recording quota IPC MUST emit explicit `IPC_SESSION_RECORDING_QUOTA_ACK` (`Board A F4`)!
        core.handle_session_recording_quota_ipc(
            1,
            SessionRecordingQuotaIpcRequest { budget_bytes: 0 },
        );
        match rx1.try_recv().expect("expected quota ACK frame") {
            OutboundIpc::Raw(tag, body) => {
                assert_eq!(tag, IPC_SESSION_RECORDING_QUOTA_ACK);
                let ack: SessionRecordingQuotaIpcAck = serde_json::from_slice(&body).unwrap();
                assert_eq!(ack.applied_budget_bytes, 0);
            }
            _ => panic!("expected Raw IPC_SESSION_RECORDING_QUOTA_ACK"),
        }

        // 2. Conn 2 attaches while an OS write is in flight -> enters QuiescencePending,
        //    then disconnects abruptly (`handle_conn_dropped(2)`) -> MUST cancel arbiter grant (`Board A F13`)!
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(4);
        core.stdin_tx = Some(stdin_tx);
        let now = now_unix_ms();
        let skey = core.arbiter.session_key();
        let att1 = core.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            arbiter::CallerIdentity {
                principal_id: desc.principal.clone(),
                device_label: Some("c1".into()),
            },
            now,
        );
        let lease1 = match att1 {
            meshharbor_node_core::session::ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        core.handle_session_input_ipc(
            1,
            meshharbor_node_core::session::InputFrame {
                session: skey,
                writer_gen: lease1.writer_gen,
                binding_gen: lease1.binding_gen,
                binding_id: lease1.binding_id,
                input_stream_id: lease1.input_stream_id,
                offset: 0,
                bytes: bytes::Bytes::from_static(b"slow-write"),
            },
        );
        assert!(core.arbiter.has_in_flight_os_write());
        let _ = core.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Detach {
                writer_gen: lease1.writer_gen,
                binding_gen: lease1.binding_gen,
                binding_id: lease1.binding_id,
            },
            arbiter::CallerIdentity {
                principal_id: desc.principal.clone(),
                device_label: Some("c1".into()),
            },
            now + 1,
        );
        let req2 = meshharbor_node_core::session::SessionControlRequest {
            protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
            request_id: uuid::Uuid::new_v4(),
            issued_at_unix_ms: now + 2,
            expires_at_unix_ms: now + 60_000,
            request_digest: [0u8; 32],
            session: skey,
            intent: meshharbor_node_core::session::SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            },
        }
        .with_computed_digest();
        core.handle_session_control_ipc(
            2,
            SessionControlIpcRequest {
                request: req2,
                principal_id: desc.principal.clone(),
                device_label: Some("c2".into()),
                include_snapshot: false,
            },
        );
        assert!(core.arbiter.is_quiescence_pending());
        assert!(core.pending_session_control_quiesce.is_some());

        // Conn 2 drops while waiting in QuiescencePending -> cancels arbiter pending promotion!
        core.handle_conn_dropped(2);
        assert!(
            !core.arbiter.is_quiescence_pending(),
            "dropping IPC conn owning QuiescencePending must cancel arbiter pending grant"
        );

        // Complete the in-flight OS write -> ZERO orphan writer seat promoted!
        if let Ok(StdinOp::Data {
            conn_id,
            is_session_input,
            input_stream_id,
            bytes,
            started_at,
            ..
        }) = stdin_rx.try_recv()
        {
            core.apply_os_write_progress(
                conn_id,
                is_session_input,
                input_stream_id,
                bytes.len(),
                true,
                false,
                started_at,
            );
        }
        assert!(
            core.arbiter.active_writer().is_none(),
            "completing OS write after conn drop must NOT leave an orphan writer seat"
        );
    }

    #[tokio::test]
    async fn quiescence_promotion_followed_by_immediate_conn_drop_disconnects_promoted_binding() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();
        let (tx1, _rx1) = mpsc::channel::<OutboundIpc>(16);
        let (tx2, mut rx2) = mpsc::channel::<OutboundIpc>(16);
        core.conns.insert(
            1,
            ConnHandle {
                tx: tx1,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.conns.insert(
            2,
            ConnHandle {
                tx: tx2,
                reader_cancel: tokio_util::sync::CancellationToken::new(),
                v2_capable: true,
            },
        );
        core.handle_session_subscribe_events(
            2,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: false,
                ..Default::default()
            },
        );

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(4);
        core.stdin_tx = Some(stdin_tx);
        let now = now_unix_ms();
        let skey = core.arbiter.session_key();

        // 1. Conn 1 acquires writer lease, starts an in-flight OS write, and detaches.
        let att1 = core.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            arbiter::CallerIdentity {
                principal_id: desc.principal.clone(),
                device_label: Some("c1".into()),
            },
            now,
        );
        let lease1 = match att1 {
            meshharbor_node_core::session::ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        core.handle_session_input_ipc(
            1,
            meshharbor_node_core::session::InputFrame {
                session: skey,
                writer_gen: lease1.writer_gen,
                binding_gen: lease1.binding_gen,
                binding_id: lease1.binding_id,
                input_stream_id: lease1.input_stream_id,
                offset: 0,
                bytes: bytes::Bytes::from_static(b"slow-write"),
            },
        );
        assert!(core.arbiter.has_in_flight_os_write());
        let _ = core.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Detach {
                writer_gen: lease1.writer_gen,
                binding_gen: lease1.binding_gen,
                binding_id: lease1.binding_id,
            },
            arbiter::CallerIdentity {
                principal_id: desc.principal.clone(),
                device_label: Some("c1".into()),
            },
            now + 1,
        );

        // 2. Subscribed stream conn 2 attaches with `quiesce_wait_ms: 0` so it immediately receives
        //    `QuiescencePending` and records `pending_quiescence_owner` (no `pending_session_control_quiesce`).
        let req2 = meshharbor_node_core::session::SessionControlRequest {
            protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
            request_id: uuid::Uuid::new_v4(),
            issued_at_unix_ms: now + 2,
            expires_at_unix_ms: now + 60_000,
            request_digest: [0u8; 32],
            session: skey,
            intent: meshharbor_node_core::session::SessionControlIntent::Attach {
                quiesce_wait_ms: 0,
            },
        }
        .with_computed_digest();
        core.handle_session_control_ipc(
            2,
            SessionControlIpcRequest {
                request: req2,
                principal_id: desc.principal.clone(),
                device_label: Some("c2".into()),
                include_snapshot: false,
            },
        );
        assert!(core.arbiter.is_quiescence_pending());
        assert!(core.pending_quiescence_owner.is_some());
        assert!(core.pending_session_control_quiesce.is_none());

        // 3. OS write completes -> `QuiescencePromoted` fires and transfers ownership into
        //    `established_stream_bindings` BEFORE conn 2 reads the promotion frame!
        if let Ok(StdinOp::Data {
            conn_id,
            is_session_input,
            input_stream_id,
            bytes,
            started_at,
            ..
        }) = stdin_rx.try_recv()
        {
            core.apply_os_write_progress(
                conn_id,
                is_session_input,
                input_stream_id,
                bytes.len(),
                true,
                false,
                started_at,
            );
        }
        assert!(core.pending_quiescence_owner.is_none());
        assert!(
            core.established_stream_bindings.contains_key(&2),
            "QuiescencePromoted MUST transfer ownership to established_stream_bindings before publishing"
        );
        assert!(
            core.arbiter
                .active_writer()
                .and_then(|w| w.active_binding.as_ref())
                .is_some(),
            "promoted writer binding is initially active"
        );

        // 4. Conn 2 drops immediately BEFORE the adapter ever reads the queued QuiescencePromoted
        //    frame from rx2 (`Board A F13`)!
        core.handle_conn_dropped(2);
        assert!(!core.established_stream_bindings.contains_key(&2));
        assert!(
            core.arbiter
                .active_writer()
                .and_then(|w| w.active_binding.as_ref())
                .is_none(),
            "dropping conn 2 right after QuiescencePromoted MUST cleanly disconnect the promoted binding and NEVER leave it orphaned"
        );
        // Drain rx2 only afterwards to confirm promotion had been queued before disconnect.
        let mut saw_promoted_event = false;
        while let Ok(msg) = rx2.try_recv() {
            if let OutboundIpc::Raw(tag, body) = msg
                && tag == IPC_SESSION_EVENT_PUSH
                && matches!(
                    decode_session_ipc_json::<SessionHostEventPush>(&body),
                    Ok(SessionHostEventPush::QuiescencePromoted { .. })
                )
            {
                saw_promoted_event = true;
            }
        }
        assert!(saw_promoted_event);
    }

    #[test]
    fn handoff_quiescence_associates_subscribed_recipient_and_disconnect_cancels_before_promotion() {
        let desc = sample_desc();
        let meta = sample_meta(&desc);
        let mut core = HostCore::new(meta).unwrap();
        let (tx1, _rx1) = mpsc::channel::<OutboundIpc>(16);
        let (tx2, _rx2) = mpsc::channel::<OutboundIpc>(16);
        let (tx3, _rx3) = mpsc::channel::<OutboundIpc>(16);
        for (cid, tx) in [(1u64, tx1), (2u64, tx2), (3u64, tx3)] {
            core.conns.insert(
                cid,
                ConnHandle {
                    tx,
                    reader_cancel: tokio_util::sync::CancellationToken::new(),
                    v2_capable: true,
                },
            );
        }

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(4);
        core.stdin_tx = Some(stdin_tx);
        let now = now_unix_ms();
        let skey = core.arbiter.session_key();

        // 1. Conn 1 holds writer_gen = 1 and starts a blocked OS write.
        let att1 = core.arbiter_dispatch_internal(
            meshharbor_node_core::session::SessionControlIntent::Attach { quiesce_wait_ms: 0 },
            arbiter::CallerIdentity {
                principal_id: desc.principal.clone(),
                device_label: Some("desktop".into()),
            },
            now,
        );
        let lease1 = match att1 {
            meshharbor_node_core::session::ControlOutcome::Granted { lease } => lease,
            other => panic!("expected Granted, got {other:?}"),
        };
        core.handle_session_input_ipc(
            1,
            meshharbor_node_core::session::InputFrame {
                session: skey,
                writer_gen: lease1.writer_gen,
                binding_gen: lease1.binding_gen,
                binding_id: lease1.binding_id,
                input_stream_id: lease1.input_stream_id,
                offset: 0,
                bytes: bytes::Bytes::from_static(b"blocked-handoff-write"),
            },
        );
        assert!(core.arbiter.has_in_flight_os_write());

        // 2. Prepared recipient (conn 2) subscribes carrying its exact `(handoff_binding_id, handoff_id)`!
        let hid = uuid::Uuid::new_v4();
        let rbid = uuid::Uuid::new_v4();
        core.handle_session_subscribe_events(
            2,
            SessionSubscribeEventsRequest {
                include_output: true,
                include_snapshot: false,
                include_directory_events: false,
                handoff_binding_id: Some(rbid),
                handoff_id: Some(hid),
            },
        );

        // 3. Separate daemon commit IPC (conn 3) commits the handoff -> parks in QuiescencePending
        //    AND associates `pending_quiescence_owner` with recipient conn 2 (`Board C #1`)!
        core.handle_session_handoff_commit_ipc(
            3,
            SessionHandoffCommitIpcRequest {
                handoff_id: Some(hid),
                expected_writer_gen: lease1.writer_gen,
                recipient_binding_id: rbid,
                recipient_principal_id: desc.principal.clone(),
                recipient_device_label: Some("native-cli".into()),
                deadline_ms: 5_000,
            },
        );
        assert!(core.arbiter.is_quiescence_pending());
        assert_eq!(
            core.pending_quiescence_owner.as_ref().map(|o| o.conn_id),
            Some(2),
            "parked handoff commit MUST associate pending_quiescence_owner with subscribed recipient conn 2"
        );

        // 4. Recipient conn 2 disconnects BEFORE the blocked OS write finishes -> MUST cancel
        //    pending quiescence AND record cancellation tombstone on arbiter!
        core.handle_conn_dropped(2);
        assert!(!core.arbiter.is_quiescence_pending());
        assert!(core.arbiter.is_handoff_cancelled(hid));

        // 5. Blocked OS write completes -> ZERO orphan writer promoted!
        if let Ok(StdinOp::Data {
            conn_id,
            is_session_input,
            input_stream_id,
            bytes,
            started_at,
            ..
        }) = stdin_rx.try_recv()
        {
            core.apply_os_write_progress(
                conn_id,
                is_session_input,
                input_stream_id,
                bytes.len(),
                true,
                false,
                started_at,
            );
        }
        assert!(
            core.arbiter.active_writer().is_none(),
            "departed handoff recipient MUST NEVER become an orphan writer after write settles"
        );
    }
}
