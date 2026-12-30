// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-141 — Daemon-side persistent SSH session registry, device master key,
//! detached `ssh-pty-host` spawner, boot-time adoption, pre-restart announcement,
//! and explicit revocation across every teardown path.

#[cfg(feature = "ssh-server")]
pub mod catalog_ops;
/// Single serialized Directory Publisher Actor enforcing adoption-before-snapshot cut `S`.
pub mod directory_publisher;
/// Authoritative end-to-end encryption for browser terminal streams & recordings (`Board A F16`).
pub mod e2ee;
/// Zero-credential-on-argv transactional Native Terminal handoff manager.
pub mod handoff;
/// Dedicated binary streaming LocalAPI hub (`/api/local/session/stream`).
pub mod local_stream;
/// Crash-safe daemon-owned `OpenSession` WAL & startup adoption reconciler (`I4`).
pub mod open_wal;
/// Byte-allocated node-wide resource admission broker & pressure degradation ladder (`I12`).
pub mod resource_broker;
/// Production interactive-session QUIC transport & single-owner carrier supervision (`P1 #7`).
pub mod session_transport;
#[cfg(feature = "ssh-server")]
pub mod subsystem;
/// Truthful 5-axis `PersistenceCapabilities` probing across Linux, macOS, and Windows.
pub mod survival;
#[cfg(feature = "ssh-server")]
pub mod v2_proto;

#[cfg(feature = "ssh-server")]
pub use catalog_ops::{
    OpenSessionWalEnvelope, SpawnV2Options, delete_ended_session_v2, delete_session_v2,
    detach_session_v2, doctor_host_v2, evaluate_live_host_warnings, handle_mgmt_request_v2,
    handle_server_ssh_mgmt_request, inspect_session_v2, kill_session_v2, list_sessions_fresh,
    list_sessions_v2, localapi_ssh_session_inspect, localapi_ssh_session_mutate,
    localapi_ssh_sessions_list, peek_session_v2, rename_session_v2, resolve_session_ttl,
    set_ttl_session_v2, signal_session_v2, tag_session_v2, tail_session_v2, untag_session_v2,
};

#[cfg(not(feature = "ssh-server"))]
pub async fn localapi_ssh_sessions_list(
    _node: Option<&str>,
    _include_exited: bool,
) -> tunnel_core::localapi::Response {
    tunnel_core::localapi::Response::SshSessionsList {
        sessions: Vec::new(),
        warnings: Vec::new(),
    }
}

#[cfg(not(feature = "ssh-server"))]
pub async fn localapi_ssh_session_inspect(
    _node: Option<&str>,
    _session_ref: &str,
) -> tunnel_core::localapi::Response {
    tunnel_core::localapi::Response::SshSessionInspect {
        session: None,
        error: Some("ssh-server feature is not enabled in this build".into()),
    }
}

#[cfg(not(feature = "ssh-server"))]
pub async fn localapi_ssh_session_mutate(
    _node: Option<&str>,
    _session_ref: &str,
    _action: tunnel_core::localapi::SshSessionAction,
) -> tunnel_core::localapi::Response {
    tunnel_core::localapi::Response::SshSessionMutate {
        ok: false,
        session_id: None,
        error: Some("ssh-server feature is not enabled in this build".into()),
    }
}

#[cfg(feature = "ssh-server")]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(feature = "ssh-server")]
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};
#[cfg(feature = "ssh-server")]
use std::time::Duration;

use meshharbor_node_core::pty_resume::TerminateReason;
#[cfg(feature = "ssh-server")]
use meshharbor_node_core::pty_resume::{
    DEFAULT_RING_BYTES, PROTO_VERSION, PersistStatus, RefuseReason, SessionDescriptor, SessionId,
    frame::{AttachFrame, HelloFrame, WireFrame, read_raw_frame, write_raw_frame},
    ipc::{
        AttachStartFrame, DaemonDetachingFrame, HostHelloFrame, IpcFrame, SpawnSpec, TerminateFrame,
    },
    now_unix_ms,
    proof::{
        MasterKey, compute_server_proof, derive_resume_secret, ensure_private_dir, seal_descriptor,
        verify_client_proof, verify_descriptor_seal, write_private_file,
    },
    v2::types::{AttachRole, SessionMetadataV2, SessionStateV2, SessionTtl, SessionWarning},
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "ssh-server")]
use sha2::{Digest, Sha256};
#[cfg(feature = "ssh-server")]
use tracing::{debug, info, warn};
#[cfg(feature = "ssh-server")]
use zeroize::Zeroizing;

#[cfg(feature = "ssh-server")]
use crate::ssh_pty_host::{
    AttachStartV2, AttachedV2Host, HOST_IPC_MAX_V2, HostBootstrapMeta, HostStateRespV2,
    IPC_V2_ATTACH_START, IPC_V2_ATTACHED, IPC_V2_META_PUSH,
};

/// Summary of one live persistent SSH session (for `meshharbord ssh-sessions list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentSessionInfo {
    pub sid: String,
    pub org_id: String,
    pub principal: String,
    pub client_key_fp: String,
    pub created_ms: u64,
    pub deadline_ms: u64,
    pub attached: bool,
    pub survives_restart: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persist_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_unit: Option<String>,
}

/// Platform-unified local IPC stream to a `ssh-pty-host` process.
#[cfg(all(unix, feature = "ssh-server"))]
pub type HostIpcStream = tokio::net::UnixStream;

#[cfg(all(windows, feature = "ssh-server"))]
pub type HostIpcStream = tokio::net::windows::named_pipe::NamedPipeClient;

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
pub struct SessionEntry {
    pub sid: SessionId,
    pub host_incarnation: uuid::Uuid,
    pub endpoint: String,
    pub descriptor: SessionDescriptor,
    pub descriptor_json: Vec<u8>,
    pub seal: [u8; 32],
    pub persist: PersistStatus,
    pub persistence_caps: meshharbor_node_core::session::PersistenceCapabilities,
    pub host_supports_resize_px: bool,
    pub host_supports_v2: bool,
    pub scope_unit: Option<String>,
    pub job_name: Option<String>,
    pub child_pid: Option<u32>,
    pub attached: bool,
    pub attach_gen: u64,
    pub last_detached_ms: u64,
    pub revoking: bool,
    pub failed_revoke: bool,
    pub meta: SessionMetadataV2,
}

#[cfg(feature = "ssh-server")]
pub(crate) fn fallback_persistence_caps(
    persist: &PersistStatus,
) -> meshharbor_node_core::session::PersistenceCapabilities {
    use meshharbor_node_core::session::{PersistenceCapabilities, SurvivalAxis};
    if persist.survives_restart {
        PersistenceCapabilities::new(
            SurvivalAxis::Verified,
            SurvivalAxis::Verified,
            SurvivalAxis::unknown("legacy_adopted_host"),
        )
    } else {
        let reason = persist
            .reason
            .clone()
            .unwrap_or_else(|| "degraded_isolation".into());
        PersistenceCapabilities::new(
            SurvivalAxis::degraded(reason.clone()),
            SurvivalAxis::degraded(reason),
            SurvivalAxis::unknown("legacy_adopted_host"),
        )
    }
}

#[cfg(feature = "ssh-server")]
pub fn open_wal_dir(base_state_dir: &Path) -> PathBuf {
    base_state_dir.join("open-wal")
}

pub fn recordings_dir_for(base_state_dir: &Path) -> PathBuf {
    base_state_dir.join("recordings")
}

#[cfg(feature = "ssh-server")]
pub fn open_session_wal() -> Result<open_wal::OpenSessionWal, String> {
    open_wal::OpenSessionWal::open(open_wal_dir(&state_dir()))
}

/// Process-wide shared node resource admission broker (`P1 #5`, `I12`).
static NODE_RESOURCE_BROKER: std::sync::RwLock<Option<std::sync::Arc<resource_broker::NodeResourceBroker>>> =
    std::sync::RwLock::new(None);

/// Process-wide shared serialized Directory Publisher Actor handle (`P1 #4`).
static DIRECTORY_PUBLISHER: std::sync::RwLock<Option<directory_publisher::DirectoryPublisherHandle>> =
    std::sync::RwLock::new(None);

/// Initialize (or replace in tests) the daemon's single shared [`resource_broker::NodeResourceBroker`],
/// scanning existing recording directories on disk to initialize retained disk usage accurately (`Board A F4`).
pub fn init_resource_broker(
    envelope: meshharbor_node_core::session::NodeSessionResourceEnvelope,
    state_dir_override: Option<std::path::PathBuf>,
) -> Result<std::sync::Arc<resource_broker::NodeResourceBroker>, String> {
    let rec_scan_root = state_dir_override
        .as_deref()
        .map(recordings_dir_for);
    let broker = std::sync::Arc::new(resource_broker::NodeResourceBroker::open(
        envelope,
        state_dir_override,
    )?);
    if let Some(root) = rec_scan_root
        && root.is_dir()
    {
        let _ = broker.scan_existing_recordings_dir(&root);
    }
    *NODE_RESOURCE_BROKER
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::clone(&broker));
    Ok(broker)
}

/// Access the daemon's shared [`resource_broker::NodeResourceBroker`] (initializing a
/// default envelope honoring `MESHHARBORD_LOCAL_RECORDING_BLOB_BUDGET_BYTES` and scanning
/// existing recordings on disk if not yet initialized).
pub fn resource_broker() -> std::sync::Arc<resource_broker::NodeResourceBroker> {
    if let Some(existing) = NODE_RESOURCE_BROKER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
    {
        return std::sync::Arc::clone(existing);
    }
    let mut env = default_node_resource_envelope();
    if let Ok(raw) = std::env::var("MESHHARBORD_LOCAL_RECORDING_BLOB_BUDGET_BYTES")
        && let Ok(parsed) = raw.trim().parse::<u64>()
    {
        env.local_recording_blob_budget_bytes = parsed;
    }
    let created = std::sync::Arc::new(
        resource_broker::NodeResourceBroker::open(env, None)
            .expect("in-memory default NodeResourceBroker"),
    );
    #[cfg(feature = "ssh-server")]
    {
        let rec_root = recordings_dir_for(&state_dir());
        if rec_root.is_dir() {
            let _ = created.scan_existing_recordings_dir(&rec_root);
        }
    }
    let mut w = NODE_RESOURCE_BROKER
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = w.as_ref() {
        std::sync::Arc::clone(existing)
    } else {
        *w = Some(std::sync::Arc::clone(&created));
        created
    }
}

/// Derive the default [`NodeSessionResourceEnvelope`] from measured host memory
/// (`<= 2 GiB` -> `compact_vps()`, `>= 8 GiB` -> `workstation()`, honoring explicit
/// `MESHHARBORD_LOCAL_RECORDING_BLOB_BUDGET_BYTES` including `0` on `isvoro-hk`!).
pub fn default_node_resource_envelope() -> meshharbor_node_core::session::NodeSessionResourceEnvelope
{
    #[cfg(feature = "ssh-server")]
    let total_ram = catalog_ops::probe_effective_ram_and_avail().0;
    #[cfg(not(feature = "ssh-server"))]
    let total_ram = 2u64 * 1024 * 1024 * 1024;
    let mut env = if total_ram >= 8 * 1024 * 1024 * 1024 {
        meshharbor_node_core::session::NodeSessionResourceEnvelope::workstation()
    } else {
        meshharbor_node_core::session::NodeSessionResourceEnvelope::compact_vps()
    };
    if let Ok(raw) = std::env::var("MESHHARBORD_LOCAL_RECORDING_BLOB_BUDGET_BYTES")
        && let Ok(parsed) = raw.trim().parse::<u64>()
    {
        env.local_recording_blob_budget_bytes = parsed;
    }
    env
}

/// Install the daemon's serialized [`directory_publisher::DirectoryPublisherHandle`] (`P1 #4`).
pub fn set_directory_publisher(handle: Option<directory_publisher::DirectoryPublisherHandle>) {
    *DIRECTORY_PUBLISHER
        .write()
        .unwrap_or_else(|e| e.into_inner()) = handle;
}

/// Access the daemon's active [`directory_publisher::DirectoryPublisherHandle`], if started.
pub fn directory_publisher() -> Option<directory_publisher::DirectoryPublisherHandle> {
    DIRECTORY_PUBLISHER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Compute a canonical stable SHA-256 request digest for `OpenSessionWal` (`P1 #10`).
///
/// Hashes strictly stable logical request semantics (`principal`, `org_id`, `run_as`,
/// `mode`, `command`, `name`, `tags`, `record_opt_out`, `notify_policy`, `ttl`,
/// `cols`, `rows`) — NEVER ephemeral timestamps (`created_ms`, `deadline_ms`) or
/// freshly generated random session IDs!
#[cfg(feature = "ssh-server")]
pub fn compute_open_session_request_digest(
    descriptor: &SessionDescriptor,
    spec: &SpawnSpec,
    v2_opts: &SpawnV2Options,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"meshharbor-open-session-canonical\0");
    h.update(&(descriptor.principal.len() as u32).to_be_bytes());
    h.update(descriptor.principal.as_bytes());
    h.update(&(descriptor.org_id.len() as u32).to_be_bytes());
    h.update(descriptor.org_id.as_bytes());
    if let Ok(run_as_json) = serde_json::to_vec(&descriptor.run_as) {
        h.update(&(run_as_json.len() as u32).to_be_bytes());
        h.update(&run_as_json);
    }
    if let Ok(mode_json) = serde_json::to_vec(&descriptor.mode) {
        h.update(&(mode_json.len() as u32).to_be_bytes());
        h.update(&mode_json);
    }
    let cmd = spec.command.as_deref().unwrap_or("");
    h.update(&(cmd.len() as u32).to_be_bytes());
    h.update(cmd.as_bytes());
    h.update(spec.cols.to_be_bytes());
    h.update(spec.rows.to_be_bytes());
    let name = v2_opts.name.as_deref().unwrap_or("");
    h.update(&(name.len() as u32).to_be_bytes());
    h.update(name.as_bytes());
    h.update(&(v2_opts.tags.len() as u32).to_be_bytes());
    for tag in &v2_opts.tags {
        h.update(&(tag.len() as u32).to_be_bytes());
        h.update(tag.as_bytes());
    }
    h.update([u8::from(v2_opts.record_opt_out)]);
    if let Ok(np_json) = serde_json::to_vec(&v2_opts.notify_policy) {
        h.update(&(np_json.len() as u32).to_be_bytes());
        h.update(&np_json);
    }
    if let Ok(ttl_json) = serde_json::to_vec(&v2_opts.ttl) {
        h.update(&(ttl_json.len() as u32).to_be_bytes());
        h.update(&ttl_json);
    }
    h.finalize().into()
}

/// Maximum manifest JSON file size read from disk (`64 KiB`, preventing unbounded
/// allocations on corrupted/oversized manifest files).
#[cfg(feature = "ssh-server")]
const MAX_LOCAL_RECORDING_MANIFEST_BYTES: usize = 64 * 1024;

/// Read bounded recording manifest metadata from `<base_state_dir>/recordings/<sid>/manifest.json`
/// (ZERO blob bytes!) without acquiring `reg()` (safe to call outside registry locks and inside
/// `spawn_blocking`). When `local_recording_blob_budget_bytes == 0` (e.g. `isvoro-hk`), returns
/// an explicit `zero_local_blob_budget` summary immediately without touching disk.
#[cfg(feature = "ssh-server")]
fn read_directory_recording_manifest_in(
    base_state_dir: &Path,
    session_uuid: uuid::Uuid,
    recording_state: meshharbor_node_core::session::RecordingState,
) -> Option<meshharbor_node_core::session::DirectoryRecordingManifest> {
    if resource_broker().envelope().local_recording_blob_budget_bytes == 0 {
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
    let path = recordings_dir_for(base_state_dir)
        .join(session_uuid.to_string())
        .join(crate::mhrec::MANIFEST_FILE_NAME);
    let raw = match std::fs::File::open(&path) {
        Ok(file) => {
            use std::io::Read as _;
            let mut buf = Vec::new();
            let mut limited = file.take((MAX_LOCAL_RECORDING_MANIFEST_BYTES + 1) as u64);
            if limited.read_to_end(&mut buf).is_err()
                || buf.len() > MAX_LOCAL_RECORDING_MANIFEST_BYTES
            {
                return None;
            }
            buf
        }
        Err(_) => {
            if matches!(
                recording_state,
                meshharbor_node_core::session::RecordingState::Unavailable
                    | meshharbor_node_core::session::RecordingState::Disabled
            ) {
                return Some(meshharbor_node_core::session::DirectoryRecordingManifest {
                    completeness: "unavailable".to_string(),
                    total_compressed_bytes: 0,
                    sha256: String::new(),
                    tail_excerpt: String::new(),
                    frame_count: 0,
                    keyframe_count: 0,
                    retained_ranges: Vec::new(),
                    gap_markers: Vec::new(),
                    unavailable_reason: Some(
                        if recording_state == meshharbor_node_core::session::RecordingState::Disabled
                        {
                            "recording_disabled".to_string()
                        } else {
                            "recording_unavailable".to_string()
                        },
                    ),
                });
            }
            return None;
        }
    };
    let man: crate::mhrec::MhRecManifest = serde_json::from_slice(&raw).ok()?;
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
        sha256: man.sha256,
        tail_excerpt: man.tail_excerpt,
        frame_count: man.frame_count,
        keyframe_count: man.keyframe_count,
        retained_ranges: man
            .retained_ranges
            .into_iter()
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
            .into_iter()
            .take(32)
            .map(|g| meshharbor_node_core::session::DirectoryRecordingGap {
                gap_start_offset: g.gap_start_offset,
                gap_end_offset: g.gap_end_offset,
                dropped_frames: g.dropped_frames,
                reason: g.reason,
            })
            .collect(),
        unavailable_reason: man.unavailable_reason,
    })
}

/// Async non-blocking wrapper for [`read_directory_recording_manifest_in`]: short-circuits
/// immediately when `local_recording_blob_budget_bytes == 0` and offloads bounded disk I/O
/// to Tokio's blocking pool otherwise.
#[cfg(feature = "ssh-server")]
async fn read_directory_recording_manifest_async(
    base_state_dir: PathBuf,
    session_uuid: uuid::Uuid,
    recording_state: meshharbor_node_core::session::RecordingState,
) -> Option<meshharbor_node_core::session::DirectoryRecordingManifest> {
    if resource_broker().envelope().local_recording_blob_budget_bytes == 0 {
        return read_directory_recording_manifest_in(
            &base_state_dir,
            session_uuid,
            recording_state,
        );
    }
    tokio::task::spawn_blocking(move || {
        read_directory_recording_manifest_in(&base_state_dir, session_uuid, recording_state)
    })
    .await
    .ok()
    .flatten()
}

/// Convert a live [`SessionEntry`] into a Control Plane [`DirectorySessionRecord`] (`P1 #4`)
/// using an explicit `recording_manifest` (never acquiring `reg()`).
#[cfg(feature = "ssh-server")]
fn session_entry_to_directory_record_with_manifest(
    entry: &SessionEntry,
    recording_manifest: Option<meshharbor_node_core::session::DirectoryRecordingManifest>,
) -> meshharbor_node_core::session::DirectorySessionRecord {
    let agent_id = entry
        .descriptor
        .agent_id
        .parse::<meshharbor_id::ObjectId>()
        .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
    let session_id = uuid::Uuid::from_bytes(entry.sid.0);
    let process_state = match entry.meta.state {
        SessionStateV2::Exited => meshharbor_node_core::session::ProcessState::Exited,
        _ => meshharbor_node_core::session::ProcessState::Running,
    };
    let attachment_state = if entry.attached {
        meshharbor_node_core::session::AttachmentState::Attached
    } else {
        meshharbor_node_core::session::AttachmentState::Detached
    };
    let recording_state = if resource_broker().envelope().local_recording_blob_budget_bytes == 0 {
        meshharbor_node_core::session::RecordingState::Unavailable
    } else {
        meshharbor_node_core::session::RecordingState::Active
    };
    meshharbor_node_core::session::DirectorySessionRecord {
        session: meshharbor_node_core::session::SessionKey {
            agent_id,
            session_id,
            host_incarnation: entry.host_incarnation,
        },
        principal_id: entry.descriptor.principal.clone(),
        name: entry.meta.name.clone(),
        tags: entry.meta.tags.clone(),
        cwd: entry.meta.cwd.clone(),
        fg_process: entry.meta.fg_process.clone(),
        writer_device: None,
        process_state,
        attachment_state,
        recording_state,
        persistence_caps: entry.persistence_caps.clone(),
        created_at_unix_ms: entry.descriptor.created_ms,
        last_activity_unix_ms: entry
            .meta
            .last_output_ms
            .max(entry.meta.last_attached_ms)
            .max(entry.descriptor.created_ms),
        exit_code: entry.meta.exit_status.as_ref().and_then(|s| s.code),
        recording_manifest,
    }
}

/// Convert a live [`SessionEntry`] into a Control Plane [`DirectorySessionRecord`] (`P1 #4`).
/// MUST NOT be called while holding `reg()`.
#[cfg(feature = "ssh-server")]
pub fn session_entry_to_directory_record(
    entry: &SessionEntry,
) -> meshharbor_node_core::session::DirectorySessionRecord {
    let base_dir = state_dir();
    let session_id = uuid::Uuid::from_bytes(entry.sid.0);
    let recording_state = if resource_broker().envelope().local_recording_blob_budget_bytes == 0 {
        meshharbor_node_core::session::RecordingState::Unavailable
    } else {
        meshharbor_node_core::session::RecordingState::Active
    };
    let manifest = read_directory_recording_manifest_in(&base_dir, session_id, recording_state);
    session_entry_to_directory_record_with_manifest(entry, manifest)
}

/// Snapshot all currently adopted live sessions & tombstones for `DirectoryPublisherHandle::complete_adoption`.
/// Clones registry entries and drops `reg()` BEFORE reading any manifests from disk (zero lock re-entrancy).
#[cfg(feature = "ssh-server")]
pub fn snapshot_adopted_directory_inventory() -> (
    Vec<meshharbor_node_core::session::DirectorySessionRecord>,
    Vec<meshharbor_node_core::session::DirectoryTombstone>,
) {
    let (entries, tombstones, base_dir) = {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        let base_dir = g.state_dir.clone().unwrap_or_else(default_state_dir);
        let entries: Vec<SessionEntry> = g
            .sessions
            .values()
            .filter(|e| !e.revoking)
            .cloned()
            .collect();
        let tombstones: Vec<_> = g
            .tombstones
            .values()
            .map(|t| meshharbor_node_core::session::DirectoryTombstone {
                session_id: uuid::Uuid::from_bytes(t.sid.0),
                host_incarnation: uuid::Uuid::from_bytes(t.sid.0),
                exit_code: None,
                ended_at_unix_ms: t.recorded_ms,
            })
            .collect();
        (entries, tombstones, base_dir)
    };
    let rec_state = if resource_broker().envelope().local_recording_blob_budget_bytes == 0 {
        meshharbor_node_core::session::RecordingState::Unavailable
    } else {
        meshharbor_node_core::session::RecordingState::Active
    };
    let live: Vec<_> = entries
        .iter()
        .map(|entry| {
            let sid_uuid = uuid::Uuid::from_bytes(entry.sid.0);
            let manifest = read_directory_recording_manifest_in(&base_dir, sid_uuid, rec_state);
            session_entry_to_directory_record_with_manifest(entry, manifest)
        })
        .collect();
    (live, tombstones)
}

/// Look up a live registered [`SessionEntry`] by its UUID (`SessionId` bytes).
#[cfg(feature = "ssh-server")]
pub fn lookup_session_entry_by_uuid(session_id: uuid::Uuid) -> Option<SessionEntry> {
    let sid = SessionId(*session_id.as_bytes());
    reg()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sessions
        .get(&sid)
        .filter(|e| !e.revoking)
        .cloned()
}

#[cfg(all(test, feature = "ssh-server"))]
pub(crate) fn insert_test_session_entry_for_stream(
    sid: SessionId,
    host_incarnation: uuid::Uuid,
    endpoint: String,
    descriptor: SessionDescriptor,
) {
    let persist = PersistStatus::survives();
    let meta = catalog_ops::build_session_metadata(
        &descriptor,
        &persist,
        false,
        DEFAULT_RING_BYTES as u32,
        &SpawnV2Options::default(),
        None,
    );
    let entry = SessionEntry {
        sid,
        host_incarnation,
        endpoint,
        descriptor_json: serde_json::to_vec(&descriptor).unwrap_or_default(),
        descriptor,
        seal: [0u8; 32],
        persistence_caps: fallback_persistence_caps(&persist),
        persist,
        host_supports_resize_px: true,
        host_supports_v2: true,
        scope_unit: None,
        job_name: None,
        child_pid: None,
        attached: false,
        attach_gen: 0,
        last_detached_ms: 0,
        revoking: false,
        failed_revoke: false,
        meta,
    };
    reg()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sessions
        .insert(sid, entry);
}

#[cfg(all(test, feature = "ssh-server"))]
pub(crate) fn remove_test_session_entry_for_stream(sid: &SessionId) {
    reg()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sessions
        .remove(sid);
}

/// Connect directly over local OS-ACL IPC to a live `ssh-pty-host` verifying
/// its exact `host_incarnation` (`P1 #2`, `P1 #3`, `P1 #11`).
#[cfg(feature = "ssh-server")]
pub async fn connect_live_session_ipc(
    session_id: uuid::Uuid,
    expected_host_incarnation: uuid::Uuid,
) -> Result<(SessionEntry, HostIpcStream), String> {
    let entry = lookup_session_entry_by_uuid(session_id)
        .ok_or_else(|| format!("live session {session_id} not found on this daemon"))?;
    if entry.host_incarnation != expected_host_incarnation {
        return Err(format!(
            "host_incarnation mismatch for session {session_id}: expected {expected_host_incarnation}, active {}",
            entry.host_incarnation
        ));
    }
    let mut stream = connect_host_once(&entry.endpoint, Duration::from_secs(2))
        .await
        .map_err(|e| format!("connect ssh-pty-host {}: {e}", entry.endpoint))?;
    let hello = read_host_hello(&mut stream, Duration::from_secs(2)).await?;
    if let Some(live_inc) = hello.host_incarnation
        && live_inc != expected_host_incarnation
    {
        return Err(format!(
            "live ssh-pty-host incarnation {live_inc} does not match expected {expected_host_incarnation}"
        ));
    }
    Ok((entry, stream))
}

/// Forward a structured [`SessionControlRequest`] directly to the live target `ssh-pty-host`
/// [`SessionArbiter`] over local IPC, reserving request payload bytes through the shared
/// [`NodeResourceBroker`] (`Board A F4`).
#[cfg(feature = "ssh-server")]
pub async fn send_session_control(
    session_key: meshharbor_node_core::session::SessionKey,
    request: meshharbor_node_core::session::SessionControlRequest,
    principal_id: String,
    device_label: Option<String>,
    include_snapshot: bool,
) -> Result<crate::ssh_pty_host::SessionControlIpcResponse, String> {
    let (_entry, mut stream) =
        connect_live_session_ipc(session_key.session_id, session_key.host_incarnation).await?;
    let ipc_req = crate::ssh_pty_host::SessionControlIpcRequest {
        request,
        principal_id,
        device_label,
        include_snapshot,
    };
    let body = serde_json::to_vec(&ipc_req)
        .map_err(|e| format!("encode session control ipc request: {e}"))?;
    let broker = resource_broker();
    let _req_guard = match broker.try_reserve_request_guard(session_key.session_id, body.len() as u64)
    {
        Ok(g) => Some(g),
        Err(resource_broker::ResourceAdmissionError::SessionNotRegistered(_)) => None,
        Err(e) => return Err(format!("control request rejected by resource broker: {e}")),
    };
    write_raw_frame(
        &mut stream,
        crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ,
        &body,
    )
    .await
    .map_err(|e| format!("write session control ipc request: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for ssh-pty-host control response".into());
        }
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP, resp_body)))) => {
                let resp: crate::ssh_pty_host::SessionControlIpcResponse =
                    crate::ssh_pty_host::decode_session_ipc_json(&resp_body)
                        .map_err(|e| format!("decode session control ipc response: {e}"))?;
                return Ok(resp);
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => return Err("ssh-pty-host closed IPC before control reply".into()),
            Ok(Err(e)) => return Err(format!("read ssh-pty-host control reply: {e}")),
            Err(_) => return Err("timed out waiting for ssh-pty-host control response".into()),
        }
    }
}

/// Authoritative result of committing a claimed handoff directly on `ssh-pty-host` (`Board A F2`).
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
pub enum SessionHandoffCommitResult {
    Committed {
        lease: meshharbor_node_core::session::WriterLease,
        confirmed_input_offset: u64,
    },
    QuiescencePending {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    /// Host authoritatively rejected the handoff commit (not a lost reply / transport error).
    Rejected {
        reason: String,
    },
}

/// Authoritatively cancel a pending handoff transaction on `ssh-pty-host` returning a
/// distinct [`HostHandoffCancelOutcome`] (`Cancelled`, `AlreadyCommitted`, or `SessionExited`)
/// (`Board A F2`, `Board A F7`, `Board C #1`).
///
/// - If the session/incarnation is already absent from the live registry, returns
///   `Ok(HostHandoffCancelOutcome::SessionExited { exit_code: None })`.
/// - Transient IPC connect/write/read/timeout failures against a live host return `Err(...)`
///   so callers NEVER falsely report `host_cancelled: true` and instead retain a durable
///   [`PendingHandoffCancellation`] retry obligation!
#[cfg(feature = "ssh-server")]
pub async fn cancel_session_handoff_authoritative(
    session_key: meshharbor_node_core::session::SessionKey,
    handoff_id: uuid::Uuid,
    reason: String,
    revoke_if_committed: bool,
) -> Result<crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome, String> {
    match lookup_session_entry_by_uuid(session_key.session_id) {
        None => {
            return Ok(
                crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome::SessionExited {
                    exit_code: None,
                },
            );
        }
        Some(entry) if entry.host_incarnation != session_key.host_incarnation => {
            return Ok(
                crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome::SessionExited {
                    exit_code: None,
                },
            );
        }
        Some(_) => {}
    }
    let (_entry, mut stream) =
        connect_live_session_ipc(session_key.session_id, session_key.host_incarnation).await?;
    let ipc_req = crate::ssh_pty_host::SessionHandoffCancelIpcRequest {
        handoff_id,
        reason,
        revoke_if_committed,
    };
    let body = serde_json::to_vec(&ipc_req)
        .map_err(|e| format!("encode handoff cancel ipc request: {e}"))?;
    write_raw_frame(
        &mut stream,
        crate::ssh_pty_host::IPC_SESSION_HANDOFF_CANCEL,
        &body,
    )
    .await
    .map_err(|e| format!("write handoff cancel ipc request: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for ssh-pty-host handoff cancel reply".into());
        }
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_HANDOFF_CANCEL_RESP, resp_body)))) => {
                let resp: crate::ssh_pty_host::SessionHandoffCancelIpcResponse =
                    serde_json::from_slice(&resp_body)
                        .map_err(|e| format!("decode handoff cancel ipc response: {e}"))?;
                return Ok(resp.outcome);
            }
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP, resp_body)))) => {
                if let Ok(ctrl) = crate::ssh_pty_host::decode_session_ipc_json::<
                    crate::ssh_pty_host::SessionControlIpcResponse,
                >(&resp_body)
                {
                    return Ok(match ctrl.outcome {
                        meshharbor_node_core::session::ControlOutcome::HandoffCommitted {
                            lease,
                        } => crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome::AlreadyCommitted {
                            lease,
                            confirmed_input_offset: ctrl.confirmed_input_offset,
                        },
                        meshharbor_node_core::session::ControlOutcome::SessionExited {
                            exit_code,
                        } => crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome::SessionExited {
                            exit_code,
                        },
                        _ => crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome::Cancelled,
                    });
                }
                return Ok(crate::ssh_pty_host::arbiter::HostHandoffCancelOutcome::Cancelled);
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => {
                return Err("ssh-pty-host closed IPC before handoff cancel reply".into());
            }
            Ok(Err(e)) => return Err(format!("read ssh-pty-host handoff cancel reply: {e}")),
            Err(_) => return Err("timed out waiting for ssh-pty-host handoff cancel reply".into()),
        }
    }
}

/// Actively cancel a pending handoff or revoke a promoted lease for `handoff_id` on
/// `ssh-pty-host` (called on account transition / epoch disposal — `Board A F7`).
#[cfg(feature = "ssh-server")]
pub async fn cancel_session_handoff(
    session_key: meshharbor_node_core::session::SessionKey,
    handoff_id: uuid::Uuid,
    reason: String,
) -> Result<(), String> {
    let _ = cancel_session_handoff_authoritative(session_key, handoff_id, reason, true).await?;
    Ok(())
}

/// Attempt host handoff cancellation, returning `Ok(true)` ONLY when the target host
/// positively confirmed cancellation OR the target session/incarnation is positively
/// confirmed no longer live. Transient IPC errors against a live host return `Err(...)`
/// so the durable cancellation queue retains and retries them (`Board A F7`).
#[cfg(feature = "ssh-server")]
pub async fn cancel_session_handoff_or_confirm_exited(
    session_key: meshharbor_node_core::session::SessionKey,
    handoff_id: uuid::Uuid,
    reason: String,
) -> Result<bool, String> {
    let _ = cancel_session_handoff_authoritative(session_key, handoff_id, reason, true).await?;
    Ok(true)
}

/// Push a recording byte quota update over local IPC and wait for the host's explicit
/// `IPC_SESSION_RECORDING_QUOTA_ACK` BEFORE releasing unused reserved quota in
/// [`NodeResourceBroker`] (`Board A F4`).
///
/// If the host fails to ACK or IPC fails, the broker's active quota reservation is
/// strictly RETAINED until a subsequent ACK succeeds or host exit is confirmed!
#[cfg(feature = "ssh-server")]
pub async fn revoke_session_recording_quota_confirmed(
    session_id: uuid::Uuid,
    host_incarnation: uuid::Uuid,
    budget_bytes: u64,
) -> Result<crate::ssh_pty_host::SessionRecordingQuotaIpcAck, String> {
    let (_entry, mut stream) = connect_live_session_ipc(session_id, host_incarnation).await?;
    let body = serde_json::to_vec(&crate::ssh_pty_host::SessionRecordingQuotaIpcRequest {
        budget_bytes,
    })
    .map_err(|e| format!("encode recording quota ipc request: {e}"))?;
    write_raw_frame(
        &mut stream,
        crate::ssh_pty_host::IPC_SESSION_RECORDING_QUOTA,
        &body,
    )
    .await
    .map_err(|e| format!("write recording quota ipc request: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for ssh-pty-host recording quota ACK".into());
        }
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_RECORDING_QUOTA_ACK, ack_body)))) => {
                let ack: crate::ssh_pty_host::SessionRecordingQuotaIpcAck =
                    serde_json::from_slice(&ack_body)
                        .map_err(|e| format!("decode recording quota ack: {e}"))?;
                resource_broker()
                    .revoke_session_recording_quota(session_id, ack.applied_budget_bytes);
                return Ok(ack);
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => {
                return Err("ssh-pty-host closed IPC before recording quota ACK".into());
            }
            Ok(Err(e)) => return Err(format!("read ssh-pty-host recording quota ACK: {e}")),
            Err(_) => return Err("timed out waiting for ssh-pty-host recording quota ACK".into()),
        }
    }
}

/// Query the target `ssh-pty-host`'s authoritative per-`handoff_id` outcome (`Board A F2`).
#[cfg(feature = "ssh-server")]
pub async fn query_session_handoff_outcome(
    session_key: meshharbor_node_core::session::SessionKey,
    handoff_id: uuid::Uuid,
) -> Result<crate::ssh_pty_host::arbiter::HostHandoffOutcome, String> {
    let (_entry, mut stream) =
        connect_live_session_ipc(session_key.session_id, session_key.host_incarnation).await?;
    let ipc_req = crate::ssh_pty_host::SessionHandoffQueryIpcRequest { handoff_id };
    let body = serde_json::to_vec(&ipc_req)
        .map_err(|e| format!("encode handoff query ipc request: {e}"))?;
    write_raw_frame(
        &mut stream,
        crate::ssh_pty_host::IPC_SESSION_HANDOFF_QUERY,
        &body,
    )
    .await
    .map_err(|e| format!("write handoff query ipc request: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for ssh-pty-host handoff query reply".into());
        }
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_HANDOFF_QUERY_RESP, resp_body)))) => {
                let resp: crate::ssh_pty_host::SessionHandoffQueryIpcResponse =
                    serde_json::from_slice(&resp_body)
                        .map_err(|e| format!("decode handoff query ipc response: {e}"))?;
                return Ok(resp.outcome);
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => return Err("ssh-pty-host closed IPC before handoff query reply".into()),
            Ok(Err(e)) => return Err(format!("read ssh-pty-host handoff query reply: {e}")),
            Err(_) => return Err("timed out waiting for ssh-pty-host handoff query reply".into()),
        }
    }
}

/// Persist an authoritative [`NotifyPolicy`] update on the live target `ssh-pty-host` (`Board C P2 #4`).
#[cfg(feature = "ssh-server")]
pub async fn update_session_notify_policy(
    session_key: meshharbor_node_core::session::SessionKey,
    policy: meshharbor_node_core::session::NotifyPolicy,
) -> Result<(), String> {
    let (_entry, mut stream) =
        connect_live_session_ipc(session_key.session_id, session_key.host_incarnation).await?;
    let ipc_req = crate::ssh_pty_host::SessionNotifyPolicyIpcRequest { policy };
    let body = serde_json::to_vec(&ipc_req)
        .map_err(|e| format!("encode notify policy ipc request: {e}"))?;
    write_raw_frame(
        &mut stream,
        crate::ssh_pty_host::IPC_SESSION_NOTIFY_POLICY,
        &body,
    )
    .await
    .map_err(|e| format!("write notify policy ipc request: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for ssh-pty-host notify policy reply".into());
        }
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP, _)))) => return Ok(()),
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => return Err("ssh-pty-host closed IPC before notify policy reply".into()),
            Ok(Err(e)) => return Err(format!("read ssh-pty-host notify policy reply: {e}")),
            Err(_) => return Err("timed out waiting for ssh-pty-host notify policy reply".into()),
        }
    }
}

/// Commit a claimed native-terminal handoff directly on the live target `ssh-pty-host`
/// [`SessionArbiter`], carrying stable `handoff_id`, handling `QuiescencePending`, and
/// reconciling any lost reply via [`query_session_handoff_outcome`] (`Board A F2`).
#[cfg(feature = "ssh-server")]
pub async fn commit_session_handoff(
    handoff_id: uuid::Uuid,
    session_key: meshharbor_node_core::session::SessionKey,
    expected_writer_gen: u64,
    recipient_binding_id: uuid::Uuid,
    recipient_principal_id: String,
    recipient_device_label: Option<String>,
) -> Result<SessionHandoffCommitResult, String> {
    let (_entry, mut stream) =
        connect_live_session_ipc(session_key.session_id, session_key.host_incarnation).await?;
    let ipc_req = crate::ssh_pty_host::SessionHandoffCommitIpcRequest {
        handoff_id: Some(handoff_id),
        expected_writer_gen,
        recipient_binding_id,
        recipient_principal_id,
        recipient_device_label,
        deadline_ms: meshharbor_node_core::session::DEFAULT_HANDOFF_DEADLINE_MS,
    };
    let body = serde_json::to_vec(&ipc_req)
        .map_err(|e| format!("encode handoff commit ipc request: {e}"))?;
    let broker = resource_broker();
    let _req_guard = match broker.try_reserve_request_guard(session_key.session_id, body.len() as u64)
    {
        Ok(g) => Some(g),
        Err(resource_broker::ResourceAdmissionError::SessionNotRegistered(_)) => None,
        Err(e) => return Err(format!("handoff commit rejected by resource broker: {e}")),
    };
    write_raw_frame(
        &mut stream,
        crate::ssh_pty_host::IPC_SESSION_HANDOFF_COMMIT,
        &body,
    )
    .await
    .map_err(|e| format!("write handoff commit ipc request: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    let reply_res: Result<crate::ssh_pty_host::SessionControlIpcResponse, String> = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break Err("timed out waiting for ssh-pty-host handoff commit reply".into());
        }
        match tokio::time::timeout(rem, read_raw_frame(&mut stream)).await {
            Ok(Ok(Some((crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP, resp_body)))) => {
                break crate::ssh_pty_host::decode_session_ipc_json::<
                    crate::ssh_pty_host::SessionControlIpcResponse,
                >(&resp_body)
                .map_err(|e| format!("decode handoff commit ipc response: {e}"));
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => {
                break Err("ssh-pty-host closed IPC before handoff commit reply".into());
            }
            Ok(Err(e)) => break Err(format!("read ssh-pty-host handoff commit reply: {e}")),
            Err(_) => break Err("timed out waiting for ssh-pty-host handoff commit reply".into()),
        }
    };

    match reply_res {
        Ok(resp) => match resp.outcome {
            meshharbor_node_core::session::ControlOutcome::HandoffCommitted { lease } => {
                Ok(SessionHandoffCommitResult::Committed {
                    lease,
                    confirmed_input_offset: resp.confirmed_input_offset,
                })
            }
            meshharbor_node_core::session::ControlOutcome::QuiescencePending {
                writer_gen,
                binding_gen,
                blocked_since_ms,
            } => Ok(SessionHandoffCommitResult::QuiescencePending {
                writer_gen,
                binding_gen,
                blocked_since_ms,
            }),
            other => Ok(SessionHandoffCommitResult::Rejected {
                reason: format!("target ssh-pty-host rejected handoff commit: {other:?}"),
            }),
        },
        Err(orig_err) => {
            // Reconcile lost host reply authoritatively before reporting uncertainty (`Board A F2`)!
            if let Ok(reconciled) = query_session_handoff_outcome(session_key, handoff_id).await {
                match reconciled {
                    crate::ssh_pty_host::arbiter::HostHandoffOutcome::Committed {
                        lease,
                        confirmed_input_offset,
                    } => {
                        return Ok(SessionHandoffCommitResult::Committed {
                            lease,
                            confirmed_input_offset,
                        });
                    }
                    crate::ssh_pty_host::arbiter::HostHandoffOutcome::PendingQuiescence {
                        writer_gen,
                        binding_gen,
                        blocked_since_ms,
                        ..
                    } => {
                        return Ok(SessionHandoffCommitResult::QuiescencePending {
                            writer_gen,
                            binding_gen,
                            blocked_since_ms,
                        });
                    }
                    crate::ssh_pty_host::arbiter::HostHandoffOutcome::Rejected { reason } => {
                        return Ok(SessionHandoffCommitResult::Rejected {
                            reason: format!("target ssh-pty-host rejected handoff: {reason}"),
                        });
                    }
                    crate::ssh_pty_host::arbiter::HostHandoffOutcome::Unknown => {}
                }
            }
            Err(orig_err)
        }
    }
}

/// Register a live [`SessionEntry`] in the process registry (test helper for cross-module
/// integration tests spawning `ssh_pty_host::run_host_for_test` directly).
#[cfg(all(test, feature = "ssh-server"))]
pub fn register_test_session_entry(entry: SessionEntry) {
    let broker = resource_broker();
    let _ = broker.admit_session(uuid::Uuid::from_bytes(entry.sid.0), 256 * 1024, 512 * 1024);
    reg()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sessions
        .insert(entry.sid, entry);
}

/// Remove a test [`SessionEntry`] from the process registry and release broker reservations.
#[cfg(all(test, feature = "ssh-server"))]
pub fn unregister_test_session_entry(sid: SessionId) {
    resource_broker().release_session(uuid::Uuid::from_bytes(sid.0));
    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(tok) = g.keepalives.remove(&sid) {
        tok.cancel();
    }
    g.sessions.remove(&sid);
}

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
struct Tombstone {
    sid: SessionId,
    client_key_fp: String,
    reason: RefuseReason,
    deadline_ms: u64,
    recorded_ms: u64,
}

#[cfg(feature = "ssh-server")]
const MAX_TOMBSTONES: usize = 256;

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
struct PendingSpawn {
    descriptor: SessionDescriptor,
    revoked: Option<TerminateReason>,
    finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
    done: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(feature = "ssh-server")]
const MAX_OPEN_REQUEST_RECORDS: usize = 512;

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
enum OpenRequestRecord {
    InFlight {
        done: std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    },
    Started {
        sid: SessionId,
        request_digest: Option<[u8; 32]>,
        recorded_ms: u64,
    },
    RejectedBeforeSpawn {
        reason: RefuseReason,
        recorded_ms: u64,
    },
    Failed {
        reason: RefuseReason,
        recorded_ms: u64,
    },
}

#[cfg(feature = "ssh-server")]
impl OpenRequestRecord {
    fn terminal_recorded_ms(&self) -> Option<u64> {
        match self {
            Self::InFlight { .. } => None,
            Self::Started { recorded_ms, .. }
            | Self::RejectedBeforeSpawn { recorded_ms, .. }
            | Self::Failed { recorded_ms, .. } => Some(*recorded_ms),
        }
    }
}

#[cfg(feature = "ssh-server")]
fn prune_expired_open_requests(
    open_requests: &mut HashMap<(String, String, SessionId), OpenRequestRecord>,
    now: u64,
) {
    open_requests.retain(|_, rec| match rec {
        OpenRequestRecord::InFlight { .. } => true,
        OpenRequestRecord::Started { recorded_ms, .. }
        | OpenRequestRecord::RejectedBeforeSpawn { recorded_ms, .. }
        | OpenRequestRecord::Failed { recorded_ms, .. } => now.saturating_sub(*recorded_ms) < 600_000,
    });
}

#[cfg(feature = "ssh-server")]
fn evict_oldest_terminal_open_requests(
    open_requests: &mut HashMap<(String, String, SessionId), OpenRequestRecord>,
    max_entries: usize,
) {
    while open_requests.len() >= max_entries {
        let oldest_terminal = open_requests
            .iter()
            .filter_map(|(k, rec)| rec.terminal_recorded_ms().map(|ts| (k.clone(), ts)))
            .min_by_key(|(_, ts)| *ts)
            .map(|(k, _)| k);
        let Some(evict_key) = oldest_terminal else {
            break;
        };
        open_requests.remove(&evict_key);
    }
}

#[cfg(feature = "ssh-server")]
#[derive(Default)]
struct RegistryState {
    state_dir: Option<PathBuf>,
    master: Option<MasterKey>,
    sessions: HashMap<SessionId, SessionEntry>,
    /// In-flight `spawn_session` reservations tracked by `SessionId` +
    /// descriptor so concurrent spawns honor `MAX_CONCURRENT_PER_AGENT` AND
    /// revocations fence any matching session before publication.
    pending_spawns: HashMap<SessionId, PendingSpawn>,
    /// Idempotent `Open(open_request_id)` records keyed by
    /// `(org_id, client_key_fp, open_request_id)` so transport drops or retries
    /// never duplicate command execution (`mh ssh -t <cmd>`).
    open_requests: HashMap<(String, String, SessionId), OpenRequestRecord>,
    /// Per-session termination mutex serializing concurrent revoke attempts so
    /// a second revoke never races the first host's child reap.
    terminate_locks: HashMap<SessionId, std::sync::Arc<tokio::sync::Mutex<()>>>,
    /// Active background termination retry workers keyed by `sid` so failed
    /// revokes always retain a single deduplicated retry owner (`Codex R5 #4`).
    terminate_retries_in_flight: std::collections::HashSet<SessionId>,
    /// Per-session supervisor IPC keepalive cancellations so healthy detached
    /// sessions keep `conns` non-empty while `meshharbord` is alive (and the
    /// 10-minute fail-closed orphan timer fires ONLY when the daemon dies).
    keepalives: HashMap<SessionId, tokio_util::sync::CancellationToken>,
    /// Keyed by `(org_id, sid)` -> tombstone so concurrent/sequential sessions
    /// using the same `client_key_fp` (e.g. `ssh_authorized_keys`) never
    /// overwrite each other's terminal status.
    tombstones: HashMap<(String, SessionId), Tombstone>,
    /// Bounded set of `SessionId`s whose child termination was positively
    /// confirmed by `terminate_entry` (so an absent entry in `sessions` is
    /// ONLY treated as already-dead if its `sid` is in this confirmed set).
    confirmed_dead: std::collections::HashSet<SessionId>,
    /// Active in-flight `Open`/`OpenV2` subsystem requests (including consent waits)
    /// keyed by `(org_id, grant_id)` so a transport close mid-open never marks the
    /// grant complete prematurely (`BUG-01` / Codex R1 #1).
    pending_grant_opens: HashMap<(String, String), usize>,
    /// Best-effort activity sink + caller recorded when a grant opens a durable PTY
    /// so we can emit `SshActivityKind::Ended` once the LAST PTY for that grant exits
    /// after transport close.
    grant_activity_sinks: HashMap<(String, String), (crate::ssh::ActivitySink, String)>,
}

/// RAII guard keeping `(org_id, grant_id)` marked as having a pending durable PTY
/// creation across consent waits and async spawn until publication or failure.
#[cfg(feature = "ssh-server")]
pub(crate) struct PendingGrantOpenGuard {
    key: Option<(String, String)>,
}

#[cfg(feature = "ssh-server")]
impl Drop for PendingGrantOpenGuard {
    fn drop(&mut self) {
        if let Some((org_id, grant_id)) = self.key.take() {
            {
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                let key = (org_id.clone(), grant_id.clone());
                if let Some(count) = g.pending_grant_opens.get_mut(&key) {
                    if *count <= 1 {
                        g.pending_grant_opens.remove(&key);
                    } else {
                        *count -= 1;
                    }
                }
            }
            maybe_emit_grant_ended(&org_id, &grant_id);
        }
    }
}

#[cfg(feature = "ssh-server")]
pub(crate) fn begin_pending_open_for_grant(
    org_id: &str,
    grant_id: Option<&str>,
    activity: Option<&(crate::ssh::ActivitySink, Option<String>, String)>,
) -> PendingGrantOpenGuard {
    let Some(gid) = grant_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return PendingGrantOpenGuard { key: None };
    };
    let key = (org_id.to_string(), gid.to_string());
    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
    *g.pending_grant_opens.entry(key.clone()).or_insert(0) += 1;
    if let Some((sink, _, caller)) = activity {
        g.grant_activity_sinks
            .insert(key.clone(), (sink.clone(), caller.clone()));
    }
    PendingGrantOpenGuard { key: Some(key) }
}

/// Returns `true` when `(org_id, grant_id)` owns at least one pending durable PTY
/// open/spawn or live persistent PTY (`P1-3`).
#[cfg(feature = "ssh-server")]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn has_live_or_pending_durable_for_grant(org_id: &str, grant_id: &str) -> bool {
    let g = reg().lock().unwrap_or_else(|e| e.into_inner());
    if g.pending_grant_opens
        .get(&(org_id.to_string(), grant_id.to_string()))
        .copied()
        .unwrap_or(0)
        > 0
    {
        return true;
    }
    if g.pending_spawns.values().any(|p| {
        p.descriptor.org_id == org_id && p.descriptor.grant_id.as_deref() == Some(grant_id)
    }) {
        return true;
    }
    g.sessions.values().any(|e| {
        e.descriptor.org_id == org_id && e.descriptor.grant_id.as_deref() == Some(grant_id)
    })
}

/// Authoritative ownership snapshot of a grant on this host across pending
/// unredeemed grants, live classic SSH transports, pending durable PTY opens,
/// and live persistent PTYs (`BUG-01` / Codex R1 #1, #10).
#[cfg(feature = "ssh-server")]
pub(crate) fn grant_ownership_status(
    org_id: &str,
    grant_id: &str,
) -> v2_proto::GrantOwnershipStatusV2 {
    let grant_pending = crate::ssh::has_pending_grant(org_id, grant_id);
    let transport_open = crate::ssh::has_live_transport_for_grant(org_id, grant_id);
    let (pending_open, live_durable_ptys) = {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        let pending_by_map = g
            .pending_grant_opens
            .get(&(org_id.to_string(), grant_id.to_string()))
            .copied()
            .unwrap_or(0)
            > 0;
        let pending_by_spawn = g.pending_spawns.values().any(|p| {
            p.descriptor.org_id == org_id && p.descriptor.grant_id.as_deref() == Some(grant_id)
        });
        let live_ptys = g
            .sessions
            .values()
            .filter(|e| {
                e.descriptor.org_id == org_id
                    && e.descriptor.grant_id.as_deref() == Some(grant_id)
            })
            .count();
        (pending_by_map || pending_by_spawn, live_ptys)
    };
    v2_proto::GrantOwnershipStatusV2 {
        grant_pending,
        transport_open,
        pending_open,
        live_durable_ptys,
    }
}

#[cfg(feature = "ssh-server")]
pub(crate) fn clear_grant_activity_sink(org_id: &str, grant_id: &str) {
    reg()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .grant_activity_sinks
        .remove(&(org_id.to_string(), grant_id.to_string()));
}

/// Emit `SshActivityKind::Ended` once the grant owns zero live/pending work
/// (transport closed, no pending open, and no remaining durable PTYs).
#[cfg(feature = "ssh-server")]
pub(crate) fn maybe_emit_grant_ended(org_id: &str, grant_id: &str) {
    if !grant_ownership_status(org_id, grant_id).is_complete() {
        return;
    }
    let sink_entry = reg()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .grant_activity_sinks
        .remove(&(org_id.to_string(), grant_id.to_string()));
    if let Some((sink, caller)) = sink_entry {
        sink.report(
            Some(grant_id.to_string()),
            &caller,
            meshharbor_remote_control::models::SshActivityKind::Ended,
            None,
            None,
            true,
        );
    }
}

#[cfg(feature = "ssh-server")]
static KEY_ROTATE_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

#[cfg(feature = "ssh-server")]
fn key_rotate_lock() -> &'static tokio::sync::Mutex<()> {
    KEY_ROTATE_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(feature = "ssh-server")]
impl RegistryState {
    fn insert_tombstone(
        &mut self,
        org_id: String,
        sid: SessionId,
        client_key_fp: String,
        reason: RefuseReason,
        deadline_ms: u64,
    ) {
        let now = now_unix_ms();
        self.tombstones.retain(|_, t| t.deadline_ms > now);
        self.tombstones.insert(
            (org_id, sid),
            Tombstone {
                sid,
                client_key_fp,
                reason,
                deadline_ms: deadline_ms.max(now.saturating_add(60_000)),
                recorded_ms: now,
            },
        );
        while self.tombstones.len() > MAX_TOMBSTONES {
            let oldest_key = self
                .tombstones
                .iter()
                .min_by_key(|(_, t)| t.recorded_ms)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                self.tombstones.remove(&k);
            } else {
                break;
            }
        }
    }
}

#[cfg(feature = "ssh-server")]
static REGISTRY: OnceLock<Mutex<RegistryState>> = OnceLock::new();

#[cfg(feature = "ssh-server")]
fn reg() -> &'static Mutex<RegistryState> {
    REGISTRY.get_or_init(|| Mutex::new(RegistryState::default()))
}

/// Whether persistent resumable SSH is enabled on this device.
/// Respects emergency env kill switch `MESHHARBORD_SSH_RESUME=0`.
pub fn resume_enabled_globally() -> bool {
    if let Ok(v) = std::env::var("MESHHARBORD_SSH_RESUME") {
        let t = v.trim();
        if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off") {
            return false;
        }
    }
    true
}

/// Whether VT100 snapshot fallback (>4 MiB offline gap) is enabled locally.
pub fn snapshot_enabled_globally() -> bool {
    if let Ok(v) = std::env::var("MESHHARBORD_SSH_RESUME_SNAPSHOT") {
        let t = v.trim();
        if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off") {
            return false;
        }
    }
    true
}

#[cfg(feature = "ssh-server")]
static POLICY_EPOCH: AtomicU64 = AtomicU64::new(0);

#[cfg(all(test, feature = "ssh-server"))]
pub(crate) fn bump_policy_epoch_for_test() {
    POLICY_EPOCH.fetch_add(1, Ordering::SeqCst);
}

/// Compute a deterministic digest of live device SSH & 2FA security policy so
/// reattach (`verify_and_attach`) can revoke sessions whenever policy changed
/// after `Open`.
#[cfg(feature = "ssh-server")]
pub fn compute_live_policy_digest(key_list_auth: bool) -> String {
    let mut h = Sha256::new();
    h.update(b"fr141-policy-v1\0");
    h.update([u8::from(resume_enabled_globally())]);
    h.update([u8::from(meshharbor_node_core::two_factor::active())]);
    let fp = meshharbor_node_core::two_factor::enrollment_fingerprint().unwrap_or_default();
    h.update(&(fp.len() as u32).to_be_bytes());
    h.update(fp.as_bytes());
    h.update([u8::from(key_list_auth)]);
    h.update(POLICY_EPOCH.load(Ordering::SeqCst).to_be_bytes());

    if let Ok(cfg_path) = meshharbor_node_core::config::default_config_path()
        && cfg_path.is_file()
        && let Ok(cfg) = meshharbor_node_core::config::load(&cfg_path)
    {
        h.update([u8::from(cfg.ssh_enabled)]);
        let mode = cfg.ssh_account_mode.as_deref().unwrap_or("");
        h.update(&(mode.len() as u32).to_be_bytes());
        h.update(mode.as_bytes());
        let max_priv = cfg.ssh_max_privilege.as_deref().unwrap_or("");
        h.update(&(max_priv.len() as u32).to_be_bytes());
        h.update(max_priv.as_bytes());
        if key_list_auth {
            h.update(&(cfg.ssh_authorized_keys.len() as u32).to_be_bytes());
            for k in &cfg.ssh_authorized_keys {
                h.update(&(k.len() as u32).to_be_bytes());
                h.update(k.as_bytes());
            }
        }
    }
    hex::encode(h.finalize())
}

/// Initialize the state directory and device-local master key (`ssh-resume.key`).
/// Safe to call multiple times (updates directory if changed, e.g. in tests).
#[cfg(feature = "ssh-server")]
pub fn init_state_dir(dir: &Path) -> Result<(), String> {
    ensure_private_dir(dir)
        .map_err(|e| format!("create ssh-persist state dir {}: {e}", dir.display()))?;
    let key_path = dir.join("ssh-resume.key");
    let master = MasterKey::load_or_create(&key_path)
        .map_err(|e| format!("load/create {}: {e}", key_path.display()))?;
    let sessions_dir = sessions_dir_for(dir);
    ensure_private_dir(&sessions_dir)
        .map_err(|e| format!("create {}: {e}", sessions_dir.display()))?;
    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
    g.state_dir = Some(dir.to_path_buf());
    g.master = Some(master);
    Ok(())
}

#[cfg(not(feature = "ssh-server"))]
pub fn init_state_dir(_dir: &std::path::Path) -> Result<(), String> {
    Ok(())
}

/// Read the device master key (loading lazily from default state dir if needed).
#[cfg(feature = "ssh-server")]
pub fn master_key() -> Result<MasterKey, String> {
    {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = &g.master {
            return Ok(m.clone());
        }
    }
    let dir = default_state_dir();
    init_state_dir(&dir)?;
    let g = reg().lock().unwrap_or_else(|e| e.into_inner());
    g.master
        .clone()
        .ok_or_else(|| "ssh-resume master key unavailable".to_string())
}

/// Fast pre-check used by `ssh.rs::subsystem_request` before sending
/// `channel_success` so a broken/read-only state dir triggers clean classic
/// SSH fallback on the same authenticated connection.
#[cfg(feature = "ssh-server")]
pub fn ensure_state_dir_ready() -> bool {
    master_key().is_ok()
}

#[cfg(not(feature = "ssh-server"))]
pub fn ensure_state_dir_ready() -> bool {
    false
}

#[cfg(feature = "ssh-server")]
pub fn state_dir() -> PathBuf {
    let g = reg().lock().unwrap_or_else(|e| e.into_inner());
    g.state_dir.clone().unwrap_or_else(default_state_dir)
}

#[cfg(feature = "ssh-server")]
fn default_state_dir() -> PathBuf {
    crate::rc_continuity::platform_runtime_state_dir()
}

static PENDING_UPDATE_VERSION: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Record the target version when an update is about to restart the daemon so
/// `announce_restart` includes `to_version` and `"update"` automatically.
pub fn record_pending_update_version(version: &str) {
    *PENDING_UPDATE_VERSION
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(version.to_string());
}

/// Read the pending target update version if an update triggered the shutdown.
pub fn pending_update_version() -> Option<String> {
    PENDING_UPDATE_VERSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(feature = "ssh-server")]
pub(crate) fn sessions_dir_for(state_dir: &Path) -> PathBuf {
    state_dir.join("ssh-sessions")
}

#[cfg(feature = "ssh-server")]
fn endpoint_for(state_dir: &Path, sid: &SessionId) -> String {
    #[cfg(unix)]
    {
        sessions_dir_for(state_dir)
            .join(format!("{}.sock", sid.to_hex()))
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(windows)]
    {
        let _ = state_dir;
        format!(r"\\.\pipe\meshharbor-ssh-{}", sid.to_hex())
    }
}

/// Outcome of looking up a connecting client's SSH public key fingerprint
/// against live persistent sessions and ended tombstones.
#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone)]
pub enum ResumeLookup {
    Live(SessionId),
    Tombstone {
        sid: SessionId,
        reason: RefuseReason,
    },
    None,
}

/// Look up whether `client_key_fp` belongs to a live persistent session or
/// tombstone in `org_id`. Called by `ssh.rs::auth_publickey` after `take_grant_for`.
#[cfg(feature = "ssh-server")]
pub fn lookup_resume_key(org_id: &str, client_key_fp: &str) -> ResumeLookup {
    if !resume_enabled_globally() {
        return ResumeLookup::None;
    }
    let now = now_unix_ms();
    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
    // Prune expired tombstones.
    g.tombstones.retain(|_, t| t.deadline_ms > now);

    for entry in g.sessions.values() {
        if entry.descriptor.org_id == org_id
            && entry.descriptor.client_key_fp == client_key_fp
            && entry.descriptor.deadline_ms > now
        {
            return ResumeLookup::Live(entry.sid);
        }
    }
    if let Some(t) = g
        .tombstones
        .iter()
        .filter(|((org, _), t)| org == org_id && t.client_key_fp == client_key_fp)
        .max_by_key(|(_, t)| t.recorded_ms)
        .map(|(_, t)| t)
    {
        return ResumeLookup::Tombstone {
            sid: t.sid,
            reason: t.reason.clone(),
        };
    }
    ResumeLookup::None
}

/// Count of live persistent SSH sessions currently managed by this daemon.
pub fn live_session_count() -> usize {
    #[cfg(feature = "ssh-server")]
    {
        reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        0
    }
}

/// List all live persistent sessions for `meshharbord ssh-sessions list`.
pub fn list_sessions() -> Vec<PersistentSessionInfo> {
    #[cfg(feature = "ssh-server")]
    {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PersistentSessionInfo> = g
            .sessions
            .values()
            .map(|e| PersistentSessionInfo {
                sid: e.sid.to_hex(),
                org_id: e.descriptor.org_id.clone(),
                principal: e.descriptor.principal.clone(),
                client_key_fp: e.descriptor.client_key_fp.clone(),
                created_ms: e.descriptor.created_ms,
                deadline_ms: e.descriptor.deadline_ms,
                attached: e.attached,
                survives_restart: e.persist.survives_restart,
                persist_reason: e.persist.reason.clone(),
                child_pid: e.child_pid,
                scope_unit: e.scope_unit.clone(),
            })
            .collect();
        out.sort_by_key(|s| s.created_ms);
        out
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        Vec::new()
    }
}

/// Result returned when opening a brand-new persistent PTY session.
#[cfg(feature = "ssh-server")]
pub struct SpawnedPersistent {
    pub entry: SessionEntry,
    pub attach_gen: u64,
    pub resume_secret: Zeroizing<[u8; 32]>,
    pub stream: HostIpcStream,
    pub warnings: Vec<SessionWarning>,
    pub detached_count_on_host: usize,
}

/// Outcome of an idempotent `Open` request keyed by `open_request_id`.
#[cfg(feature = "ssh-server")]
pub enum IdempotentSpawnOutcome {
    Fresh(SpawnedPersistent),
    AlreadyStarted(SessionId),
}

#[cfg(feature = "ssh-server")]
struct OpenFlightGuard {
    in_flight: Option<(
        (String, String, SessionId),
        std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    )>,
}

#[cfg(feature = "ssh-server")]
impl Drop for OpenFlightGuard {
    fn drop(&mut self) {
        if let Some((key, done)) = self.in_flight.take() {
            {
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                if matches!(
                    g.open_requests.get(&key),
                    Some(OpenRequestRecord::InFlight { .. })
                ) {
                    g.open_requests.remove(&key);
                }
            }
            let _ = done.send(true);
        }
    }
}

/// Idempotently spawn a detached `meshharbord ssh-pty-host` keyed by optional
/// `open_request_id` so retries after transport drops never duplicate `<cmd>` execution.
#[cfg(feature = "ssh-server")]
pub async fn spawn_session_idempotent(
    descriptor: SessionDescriptor,
    spec: SpawnSpec,
    open_request_id: Option<SessionId>,
) -> Result<IdempotentSpawnOutcome, RefuseReason> {
    spawn_session_idempotent_v2(descriptor, spec, open_request_id, SpawnV2Options::default()).await
}

/// V2 idempotent spawn accepting user-specified name, tags, TTL (`7d` or `forever`),
/// and carrier metadata with ZERO silent LRU eviction and live tiered warning evaluation.
#[cfg(feature = "ssh-server")]
pub async fn spawn_session_idempotent_v2(
    descriptor: SessionDescriptor,
    spec: SpawnSpec,
    open_request_id: Option<SessionId>,
    v2_opts: SpawnV2Options,
) -> Result<IdempotentSpawnOutcome, RefuseReason> {
    let Some(req_id) = open_request_id else {
        return spawn_session_inner(descriptor, spec, None, None, v2_opts).await;
    };

    let incoming_digest = v2_opts
        .open_envelope
        .as_ref()
        .and_then(|e| e.caller_request_digest)
        .unwrap_or_else(|| compute_open_session_request_digest(&descriptor, &spec, &v2_opts));
    let key = (
        descriptor.org_id.clone(),
        descriptor.client_key_fp.clone(),
        req_id,
    );
    let mut guard = loop {
        let wait_rx = {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            let now = now_unix_ms();
            prune_expired_open_requests(&mut g.open_requests, now);
            match g.open_requests.get(&key) {
                Some(OpenRequestRecord::Started {
                    sid,
                    request_digest,
                    ..
                }) => {
                    if let Some(stored) = request_digest
                        && *stored != incoming_digest
                    {
                        return Err(RefuseReason::Policy {
                            detail: "open operation_id reused with conflicting payload digest"
                                .into(),
                        });
                    }
                    return Ok(IdempotentSpawnOutcome::AlreadyStarted(*sid));
                }
                Some(
                    OpenRequestRecord::RejectedBeforeSpawn { reason, .. }
                    | OpenRequestRecord::Failed { reason, .. },
                ) => {
                    return Err(reason.clone());
                }
                Some(OpenRequestRecord::InFlight { done, .. }) => Some(done.subscribe()),
                None => {
                    evict_oldest_terminal_open_requests(
                        &mut g.open_requests,
                        MAX_OPEN_REQUEST_RECORDS,
                    );
                    let (done_tx, _done_rx) = tokio::sync::watch::channel(false);
                    let done = std::sync::Arc::new(done_tx);
                    g.open_requests.insert(
                        key.clone(),
                        OpenRequestRecord::InFlight { done: done.clone() },
                    );
                    break OpenFlightGuard {
                        in_flight: Some((key.clone(), done)),
                    };
                }
            }
        };
        if let Some(mut rx) = wait_rx {
            if tokio::time::timeout(Duration::from_secs(15), rx.wait_for(|&finished| finished))
                .await
                .is_err()
            {
                return Err(RefuseReason::Busy {
                    detail: "timed out waiting for in-flight open request".into(),
                });
            }
        }
    };

    spawn_session_inner(
        descriptor,
        spec,
        guard.in_flight.take().map(|(k, d)| (k, d)),
        Some(req_id),
        v2_opts,
    )
    .await
}

/// Spawn a detached `meshharbord ssh-pty-host`, verify its `HostHello`, issue
/// `Spawn(spec)`, register it, and return the live IPC stream ready for attach.
#[cfg(feature = "ssh-server")]
pub async fn spawn_session(
    descriptor: SessionDescriptor,
    spec: SpawnSpec,
) -> Result<SpawnedPersistent, RefuseReason> {
    match spawn_session_inner(descriptor, spec, None, None, SpawnV2Options::default()).await? {
        IdempotentSpawnOutcome::Fresh(s) => Ok(s),
        IdempotentSpawnOutcome::AlreadyStarted(_) => Err(RefuseReason::Internal {
            detail: "unexpected AlreadyStarted without open_request_id".into(),
        }),
    }
}

#[cfg(feature = "ssh-server")]
async fn spawn_session_inner(
    descriptor: SessionDescriptor,
    spec: SpawnSpec,
    open_tracker: Option<(
        (String, String, SessionId),
        std::sync::Arc<tokio::sync::watch::Sender<bool>>,
    )>,
    open_request_id: Option<SessionId>,
    v2_opts: SpawnV2Options,
) -> Result<IdempotentSpawnOutcome, RefuseReason> {
    let mut open_guard = OpenFlightGuard {
        in_flight: open_tracker,
    };
    let record_pre_spawn_reject =
        |guard: &mut OpenFlightGuard, reason: &RefuseReason| {
            if let Some((key, done)) = guard.in_flight.take() {
                {
                    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                    g.open_requests.insert(
                        key,
                        OpenRequestRecord::RejectedBeforeSpawn {
                            reason: reason.clone(),
                            recorded_ms: now_unix_ms(),
                        },
                    );
                }
                let _ = done.send(true);
            }
        };

    if !resume_enabled_globally() {
        let r = RefuseReason::Policy {
            detail: "persistent SSH sessions are disabled on this device".into(),
        };
        record_pre_spawn_reject(&mut open_guard, &r);
        return Err(r);
    }

    let master = match master_key() {
        Ok(m) => m,
        Err(e) => {
            let r = RefuseReason::Internal { detail: e };
            record_pre_spawn_reject(&mut open_guard, &r);
            return Err(r);
        }
    };
    let base_dir = state_dir();
    let sessions_dir = sessions_dir_for(&base_dir);
    let _ = ensure_private_dir(&sessions_dir);

    // Enforce per-principal detached cap (evict oldest detached FIRST and wait
    // for confirmed termination) and global concurrent cap atomically via a
    // tracked `pending_spawns` reservation so revocations can fence an in-flight
    // spawn before publication.
    struct SpawnSlotGuard {
        slot: Option<(
            SessionId,
            std::sync::Arc<std::sync::atomic::AtomicBool>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
        /// Set immediately once `spawn_detached_host` launches an OS host
        /// process and cleared on normal publication or confirmed cleanup. If
        /// the `spawn_session` future is cancelled/dropped mid-boot, `Drop`
        /// atomically moves this entry into `reg().sessions` (`revoking = true,
        /// failed_revoke = true`) under the SAME lock that removes
        /// `pending_spawns`, so no revoke can miss a cancelled spawn's host!
        launched: Option<SessionEntry>,
    }
    impl Drop for SpawnSlotGuard {
        fn drop(&mut self) {
            if let Some((sid, finished, done)) = self.slot.take() {
                let mut launched_for_reap = None;
                {
                    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                    g.pending_spawns.remove(&sid);
                    if let Some(mut entry) = self.launched.take() {
                        entry.attached = false;
                        entry.revoking = true;
                        entry.failed_revoke = true;
                        launched_for_reap = Some(entry.clone());
                        g.sessions.insert(sid, entry);
                    }
                }
                finished.store(true, std::sync::atomic::Ordering::Release);
                done.notify_waiters();
                // Trigger bounded retry termination & reap for standalone
                // cancelled spawns covering both initial socket-bind latency
                // and the 15s AwaitingSpawn `.nochild` timeout so cancelled
                // spawns never leak admission slots until an explicit revoke!
                if let Some(entry) = launched_for_reap {
                    spawn_background_terminate_retry(entry);
                }
            }
        }
    }
    // SSH v2 admission policy:
    // - ZERO silent LRU eviction of existing detached sessions!
    // - Optional opt-in hard caps are strictly OFF by default (`None`).
    // - Tiered warnings (`High`/`Standard`/`Low`) are evaluated and returned on
    //   `OpenedV2` so the user is always informed without ever losing running work.
    let sid = descriptor.sid;
    let mut slot_guard: SpawnSlotGuard = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        // Check generation cancellation atomically under `reg()` lock right
        // before reserving `pending_spawns` so `close_all_and_wait` can never
        // finish its sweep before this Open registers (`Codex R4 F1`).
        if v2_opts
            .cancel
            .as_ref()
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
        {
            drop(g);
            let r = RefuseReason::Revoked {
                detail: "SSH generation cancelled before durable PTY reservation".into(),
            };
            record_pre_spawn_reject(&mut open_guard, &r);
            return Err(r);
        }
        let existing_metas: Vec<SessionMetadataV2> = g
            .sessions
            .values()
            .filter(|e| !e.revoking)
            .map(|e| e.meta.clone())
            .collect();
        let (warn_policy, _) =
            catalog_ops::build_host_warning_context(&existing_metas, now_unix_ms());
        if let Err(r) = catalog_ops::check_opt_in_hard_caps(
            &warn_policy,
            &existing_metas,
            &descriptor.principal,
        ) {
            drop(g);
            record_pre_spawn_reject(&mut open_guard, &r);
            return Err(r);
        }
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = std::sync::Arc::new(tokio::sync::Notify::new());
        g.pending_spawns.insert(
            sid,
            PendingSpawn {
                descriptor: descriptor.clone(),
                revoked: None,
                finished: finished.clone(),
                done: done.clone(),
            },
        );
        SpawnSlotGuard {
            slot: Some((sid, finished, done)),
            launched: None,
        }
    };
    let pre_launch_err: Option<RefuseReason> = {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rev_reason) = g.pending_spawns.get(&sid).and_then(|p| p.revoked) {
            Some(RefuseReason::Revoked {
                detail: format!("session revoked before host launch ({rev_reason:?})"),
            })
        } else {
            None
        }
    };
    if let Some(r) = pre_launch_err {
        record_pre_spawn_reject(&mut open_guard, &r);
        return Err(r);
    }

    let descriptor_json = match serde_json::to_vec(&descriptor) {
        Ok(b) => b,
        Err(e) => {
            let r = RefuseReason::Internal {
                detail: format!("serialize descriptor: {e}"),
            };
            record_pre_spawn_reject(&mut open_guard, &r);
            return Err(r);
        }
    };
    let seal = seal_descriptor(&master, &descriptor_json);
    let resume_secret = derive_resume_secret(&master, &sid, &descriptor_json);
    let endpoint = endpoint_for(&base_dir, &sid);

    let scope_unit = planned_scope_unit(&sid);
    let job_name = planned_job_name(&sid);

    #[cfg(unix)]
    let allowed_uid = Some(unsafe { libc::geteuid() });
    #[cfg(not(unix))]
    let allowed_uid = None;
    #[cfg(windows)]
    let allowed_sid = meshharbor_node_core::pty_resume::proof::current_process_user_sid_string().ok();
    #[cfg(not(windows))]
    let allowed_sid: Option<String> = None;

    let effective_ttl = v2_opts.ttl.unwrap_or_else(|| {
        if descriptor.deadline_ms == u64::MAX || descriptor.detach_ttl_ms == u64::MAX {
            SessionTtl::Forever
        } else if descriptor.detach_ttl_ms > 0 {
            SessionTtl::DurationSecs((descriptor.detach_ttl_ms / 1000).max(1))
        } else {
            catalog_ops::configured_default_ttl()
        }
    });
    let effective_expires_at_ms = effective_ttl
        .to_ms()
        .map(|ms| now_unix_ms().saturating_add(ms));

    let host_incarnation = uuid::Uuid::new_v4();
    let canonical_digest = v2_opts
        .open_envelope
        .as_ref()
        .and_then(|e| e.caller_request_digest)
        .unwrap_or_else(|| compute_open_session_request_digest(&descriptor, &spec, &v2_opts));
    let wal_op_id = open_request_id.map(|r| uuid::Uuid::from_bytes(r.0));
    let wal_handle = if let Some(op_id) = wal_op_id {
        // Fail closed on WAL open errors (`P1 #9`): NEVER spawn without durable WAL reservation!
        let wal = match open_session_wal() {
            Ok(w) => w,
            Err(e) => {
                let r = RefuseReason::Internal {
                    detail: format!("open-session WAL open failed: {e}"),
                };
                record_pre_spawn_reject(&mut open_guard, &r);
                return Err(r);
            }
        };
        let now_ms = now_unix_ms();
        // Hash strictly canonical stable request semantics (`P1 #10`), NEVER ephemeral
        // timestamps or newly generated random session IDs!
        let (issued_ms, exp_ms, digest) = match v2_opts.open_envelope.as_ref() {
            Some(env) => (
                env.issued_at_unix_ms,
                env.expires_at_unix_ms,
                env.caller_request_digest
                    .unwrap_or_else(|| compute_open_session_request_digest(&descriptor, &spec, &v2_opts)),
            ),
            None => (
                now_ms,
                now_ms.saturating_add(meshharbor_node_core::session::MAX_TTL_LONG_MS),
                compute_open_session_request_digest(&descriptor, &spec, &v2_opts),
            ),
        };
        match wal.begin_opening(
            &descriptor.principal,
            op_id,
            sid,
            digest,
            issued_ms,
            exp_ms,
            now_ms,
        ) {
            Ok(open_wal::BeginOpeningDecision::Proceed { .. }) => Some(wal),
            Ok(open_wal::BeginOpeningDecision::AlreadyOpened {
                session_id: existing_sid,
                ..
            }) => {
                // Replay existing committed session cleanly without double-spawning (`P1 #9`)!
                if let Some((key, done)) = open_guard.in_flight.take() {
                    {
                        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                        g.open_requests.insert(
                            key,
                            OpenRequestRecord::Started {
                                sid: existing_sid,
                                request_digest: Some(canonical_digest),
                                recorded_ms: now_ms,
                            },
                        );
                    }
                    let _ = done.send(true);
                }
                return Ok(IdempotentSpawnOutcome::AlreadyStarted(existing_sid));
            }
            Ok(open_wal::BeginOpeningDecision::AlreadyOpening {
                preassigned_session_id,
            }) => {
                // Reconcile pending WAL operation against live registry (`P1 #9`) — NEVER double-spawn!
                let live_inc = reg()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .get(&preassigned_session_id)
                    .filter(|e| !e.revoking)
                    .map(|e| e.host_incarnation);
                if let Some(inc) = live_inc {
                    if let Err(e) = wal.commit_opened(
                        &descriptor.principal,
                        op_id,
                        preassigned_session_id,
                        inc,
                        now_ms,
                    ) {
                        let r = RefuseReason::Internal {
                            detail: format!("reconcile pending open-session WAL failed: {e}"),
                        };
                        record_pre_spawn_reject(&mut open_guard, &r);
                        return Err(r);
                    }
                    if let Some((key, done)) = open_guard.in_flight.take() {
                        {
                            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                            g.open_requests.insert(
                                key,
                                OpenRequestRecord::Started {
                                    sid: preassigned_session_id,
                                    request_digest: Some(canonical_digest),
                                    recorded_ms: now_ms,
                                },
                            );
                        }
                        let _ = done.send(true);
                    }
                    return Ok(IdempotentSpawnOutcome::AlreadyStarted(preassigned_session_id));
                }
                let r = RefuseReason::Busy {
                    detail: format!(
                        "open operation {op_id} is already in progress for session {}",
                        preassigned_session_id.short_hex()
                    ),
                };
                record_pre_spawn_reject(&mut open_guard, &r);
                return Err(r);
            }
            Ok(open_wal::BeginOpeningDecision::Conflict) => {
                let r = RefuseReason::Policy {
                    detail: "open operation_id reused with conflicting payload digest".into(),
                };
                record_pre_spawn_reject(&mut open_guard, &r);
                return Err(r);
            }
            Ok(open_wal::BeginOpeningDecision::RequestExpired { .. }) => {
                let r = RefuseReason::Expired;
                record_pre_spawn_reject(&mut open_guard, &r);
                return Err(r);
            }
            Err(e) => {
                let r = RefuseReason::Internal {
                    detail: format!("open-session WAL begin_opening failed: {e}"),
                };
                record_pre_spawn_reject(&mut open_guard, &r);
                return Err(r);
            }
        }
    } else {
        None
    };

    // Enforce shared node-wide `NodeResourceBroker` admission BEFORE spawning (`P1 #5`, `I12`)!
    let broker = resource_broker();
    let session_uuid = uuid::Uuid::from_bytes(sid.0);
    if let Err(e) = broker.validate_geometry(spec.cols, spec.rows) {
        if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id) {
            let _ = wal.mark_failed(&descriptor.principal, op_id, e.to_string(), now_unix_ms());
        }
        let r = RefuseReason::Policy {
            detail: e.to_string(),
        };
        record_pre_spawn_reject(&mut open_guard, &r);
        return Err(r);
    }
    let initial_vt_bytes = (spec.cols as u64)
        .saturating_mul(spec.rows as u64)
        .saturating_mul(64)
        .clamp(64 * 1024, broker.envelope().max_vt_memory_per_session as u64);
    let initial_scrollback_bytes = (spec.ring_bytes as u64)
        .min(broker.envelope().aggregate_scrollback_bytes);
    if let Err(e) = broker.admit_session(session_uuid, initial_vt_bytes, initial_scrollback_bytes) {
        if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id) {
            let _ = wal.mark_failed(&descriptor.principal, op_id, e.to_string(), now_unix_ms());
        }
        let r = RefuseReason::Policy {
            detail: format!("node resource admission refused session: {e}"),
        };
        record_pre_spawn_reject(&mut open_guard, &r);
        return Err(r);
    }
    struct BrokerSessionGuard {
        session_uuid: Option<uuid::Uuid>,
    }
    impl Drop for BrokerSessionGuard {
        fn drop(&mut self) {
            if let Some(sid_u) = self.session_uuid.take() {
                resource_broker().release_session(sid_u);
            }
        }
    }
    let mut broker_guard = BrokerSessionGuard {
        session_uuid: Some(session_uuid),
    };

    // Pre-reserve this host's bounded slice from the SHARED node-wide recording budget
    // BEFORE spawning so concurrent hosts can NEVER collectively exceed node budget (`Board A F4`).
    let recording_budget = if v2_opts.record_opt_out {
        0
    } else {
        broker
            .allocate_recording_budget_for_session(
                session_uuid,
                crate::mhrec::DEFAULT_SESSION_RECORDING_CAP_BYTES,
            )
            .unwrap_or(0)
    };
    let recording_dir = if v2_opts.record_opt_out || recording_budget == 0 {
        None
    } else {
        Some(recordings_dir_for(&base_dir).join(session_uuid.to_string()))
    };

    let meta = HostBootstrapMeta {
        endpoint: endpoint.clone(),
        descriptor_json: descriptor_json.clone(),
        seal,
        scope_unit: scope_unit.clone(),
        job_name: job_name.clone(),
        allowed_uid,
        allowed_sid,
        resume_secret: Some(*resume_secret),
        sessions_dir: Some(sessions_dir.clone()),
        v2_ttl: Some(effective_ttl),
        v2_expires_at_ms: effective_expires_at_ms,
        windows_breakaway_ok: None,
        host_incarnation: Some(host_incarnation),
        windows_staging_fallback: None,
        record_opt_out: v2_opts.record_opt_out,
        recording_dir,
        local_recording_blob_budget_bytes: recording_budget,
        recording_session_cap_bytes: None,
    };

    let meta_path = sessions_dir.join(format!("{}.boot.json", sid.to_hex()));
    if let Err(e) = write_private_json(&meta_path, &meta) {
        if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id) {
            let _ = wal.mark_failed(&descriptor.principal, op_id, format!("write bootstrap meta: {e}"), now_unix_ms());
        }
        let r = RefuseReason::Internal {
            detail: format!("write host bootstrap meta: {e}"),
        };
        record_pre_spawn_reject(&mut open_guard, &r);
        return Err(r);
    }

    // Launch detached host process. Arm `slot_guard.launched` immediately upon
    // successful launch so even async future cancellation/drop records the
    // unconfirmed host into `reg().sessions` under lock before waking waiters!
    // If `systemd-run --scope` fell back to `setsid`, clear `scope_unit` so we
    // never trust a systemd unit query for an unscoped fallback process.
    let mut scope_unit = scope_unit;
    let spawn_outcome = match spawn_detached_host(&base_dir, &meta_path, scope_unit.as_deref()) {
        Ok(outcome) => outcome,
        Err(e) => {
            let _ = std::fs::remove_file(&meta_path);
            if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id) {
                let _ = wal.mark_failed(&descriptor.principal, op_id, format!("spawn failed: {e}"), now_unix_ms());
            }
            let r = RefuseReason::Internal {
                detail: format!("spawn ssh-pty-host failed: {e}"),
            };
            record_pre_spawn_reject(&mut open_guard, &r);
            return Err(r);
        }
    };
    if !spawn_outcome.used_systemd_run {
        scope_unit = None;
    }
    let placeholder_persist = PersistStatus::degraded("spawn_cancelled");
    let placeholder_meta = catalog_ops::build_session_metadata(
        &descriptor,
        &placeholder_persist,
        false,
        spec.ring_bytes,
        &v2_opts,
        open_request_id,
    );
    slot_guard.launched = Some(SessionEntry {
        sid,
        host_incarnation,
        endpoint: endpoint.clone(),
        descriptor: descriptor.clone(),
        descriptor_json: descriptor_json.clone(),
        seal,
        persist: placeholder_persist.clone(),
        persistence_caps: fallback_persistence_caps(&placeholder_persist),
        host_supports_resize_px: false,
        host_supports_v2: false,
        scope_unit: scope_unit.clone(),
        job_name: job_name.clone(),
        child_pid: None,
        attached: false,
        attach_gen: 0,
        last_detached_ms: now_unix_ms(),
        revoking: true,
        failed_revoke: true,
        meta: placeholder_meta,
    });

    // Helper invoked on ANY post-launch failure OR startup revocation: keeps
    // `sid` inside `pending_spawns` WHILE attempting confirmed host termination,
    // and atomically swaps `pending_spawns -> sessions(failed_revoke)` under
    // the SAME lock if reap could not be confirmed so a concurrent second
    // `terminate_all` can NEVER observe an empty gap!
    let mut connected_stream: Option<HostIpcStream> = None;
    let boot_res: Result<(HostHelloFrame, Option<u32>), RefuseReason> = async {
        let mut stream = connect_host_with_retry(&endpoint, Duration::from_millis(3500))
            .await
            .map_err(|e| RefuseReason::Internal {
                detail: format!("connect to ssh-pty-host failed: {e}"),
            })?;
        let hello = read_host_hello(&mut stream, Duration::from_secs(2))
            .await
            .map_err(|e| RefuseReason::Internal { detail: e })?;
        if !verify_descriptor_seal(&master, &hello.descriptor_json, &hello.seal) {
            connected_stream = Some(stream);
            return Err(RefuseReason::Internal {
                detail: "host hello seal verification failed".into(),
            });
        }
        IpcFrame::Spawn(spec)
            .write_to(&mut stream)
            .await
            .map_err(|e| RefuseReason::Internal {
                detail: format!("send Spawn to host: {e}"),
            })?;
        let reply = tokio::time::timeout(Duration::from_secs(5), IpcFrame::read_from(&mut stream))
            .await
            .map_err(|_| RefuseReason::Internal {
                detail: "timed out waiting for host Spawned reply".into(),
            });
        connected_stream = Some(stream);
        let child_pid = match reply?
            .map_err(|e| RefuseReason::Internal {
                detail: format!("read Spawned from host: {e}"),
            })? {
            Some(IpcFrame::Spawned(s)) => Some(s.child_pid),
            Some(IpcFrame::SpawnError(err)) => {
                return Err(RefuseReason::Policy {
                    detail: err.message,
                });
            }
            other => {
                return Err(RefuseReason::Internal {
                    detail: format!("unexpected host reply to Spawn: {other:?}"),
                });
            }
        };
        Ok((hello, child_pid))
    }
    .await;

    let (hello, child_pid, mut stream) = match boot_res {
        Ok((h, pid)) => (h, pid, connected_stream.take().unwrap()),
        Err(boot_err) => {
            let mut confirmed = false;
            if let Some(mut s) = connected_stream.take() {
                if send_terminate(&mut s, TerminateReason::Revoked, 1000)
                    .await
                    .is_ok()
                {
                    confirmed = wait_terminate_confirmed(&mut s, Duration::from_secs(10)).await;
                }
            } else if let Ok(mut s) = connect_host_once_io(&endpoint, Duration::from_secs(1)).await
            {
                let _ = read_host_hello(&mut s, Duration::from_millis(300)).await;
                if send_terminate(&mut s, TerminateReason::Revoked, 1000)
                    .await
                    .is_ok()
                {
                    confirmed = wait_terminate_confirmed(&mut s, Duration::from_secs(10)).await;
                }
            }
            let os_confirmed = stop_os_handle(scope_unit.clone(), job_name.clone()).await;
            if scope_unit.is_some() {
                confirmed = os_confirmed;
            } else if os_confirmed {
                confirmed = true;
            } else if !confirmed
                && (reaped_marker_path(&endpoint, &sid).is_file()
                    || nochild_marker_path(&endpoint, &sid).is_file())
            {
                confirmed = true;
            }
            if confirmed {
                let _ = std::fs::remove_file(&meta_path);
                let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &sid));
                let _ = std::fs::remove_file(nochild_marker_path(&endpoint, &sid));
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(&endpoint);
                }
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                let taken = slot_guard.slot.take();
                slot_guard.launched = None;
                g.pending_spawns.remove(&sid);
                g.confirmed_dead.insert(sid);
                let open_done = open_guard.in_flight.take().map(|(key, done)| {
                    g.open_requests.insert(
                        key,
                        OpenRequestRecord::Failed {
                            reason: boot_err.clone(),
                            recorded_ms: now_unix_ms(),
                        },
                    );
                    done
                });
                drop(g);
                if let Some(done) = open_done {
                    let _ = done.send(true);
                }
                if let Some((_, f, d)) = taken {
                    f.store(true, std::sync::atomic::Ordering::Release);
                    d.notify_waiters();
                }
                if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id) {
                    let _ = wal.mark_failed(&descriptor.principal, op_id, format!("boot_failed: {boot_err:?}"), now_unix_ms());
                }
            } else {
                // Keep tracked as unconfirmed revoking session atomically under the
                // SAME lock that removes `pending_spawns`!
                let failed_persist = PersistStatus::degraded("boot_failed");
                let failed_meta = catalog_ops::build_session_metadata(
                    &descriptor,
                    &failed_persist,
                    false,
                    DEFAULT_RING_BYTES as u32,
                    &v2_opts,
                    open_request_id,
                );
                let failed_entry = SessionEntry {
                    sid,
                    host_incarnation,
                    endpoint: endpoint.clone(),
                    descriptor,
                    descriptor_json,
                    seal,
                    persist: failed_persist.clone(),
                    persistence_caps: fallback_persistence_caps(&failed_persist),
                    host_supports_resize_px: false,
                    host_supports_v2: false,
                    scope_unit,
                    job_name,
                    child_pid: None,
                    attached: false,
                    attach_gen: 0,
                    last_detached_ms: now_unix_ms(),
                    revoking: true,
                    failed_revoke: true,
                    meta: failed_meta,
                };
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                let taken = slot_guard.slot.take();
                slot_guard.launched = None;
                g.pending_spawns.remove(&sid);
                g.sessions.insert(sid, failed_entry);
                let open_done = open_guard.in_flight.take().map(|(key, done)| {
                    g.open_requests.insert(
                        key,
                        OpenRequestRecord::Failed {
                            reason: boot_err.clone(),
                            recorded_ms: now_unix_ms(),
                        },
                    );
                    done
                });
                drop(g);
                if let Some(done) = open_done {
                    let _ = done.send(true);
                }
                if let Some((_, f, d)) = taken {
                    f.store(true, std::sync::atomic::Ordering::Release);
                    d.notify_waiters();
                }
            }
            return Err(boot_err);
        }
    };

    #[cfg(windows)]
    {
        // Track active Windows named-pipe sessions for boot-time adoption.
        let marker = sessions_dir.join(format!("{}.pipe", sid.to_hex()));
        let _ = write_private_file(&marker, endpoint.as_bytes());
    }

    let host_supports_resize_px = host_hello_supports_resize_px(&hello);
    let host_supports_v2 = hello.ipc_max >= HOST_IPC_MAX_V2;
    let host_incarnation = hello.host_incarnation.unwrap_or(host_incarnation);
    let persistence_caps = assess_spawned_persistence_caps(&hello, &spawn_outcome, child_pid);
    let mut session_meta = catalog_ops::build_session_metadata(
        &descriptor,
        &hello.persist,
        true,
        DEFAULT_RING_BYTES as u32,
        &v2_opts,
        open_request_id,
    );
    session_meta.ttl = effective_ttl;
    session_meta.expires_at_ms = effective_expires_at_ms;
    let entry = SessionEntry {
        sid,
        host_incarnation,
        endpoint: endpoint.clone(),
        descriptor,
        descriptor_json,
        seal,
        persist: hello.persist,
        persistence_caps,
        host_supports_resize_px,
        host_supports_v2,
        scope_unit: hello.scope_unit,
        job_name: hello.job_name,
        child_pid,
        attached: true,
        attach_gen: 1,
        last_detached_ms: now_unix_ms(),
        revoking: false,
        failed_revoke: false,
        meta: session_meta.clone(),
    };
    slot_guard.launched = Some(entry.clone());
    // Check revocation AND generation cancellation while STILL keeping `sid`
    // in `pending_spawns` if revoked/cancelled! Only remove from `pending_spawns`
    // immediately on the healthy publish path (`Codex R4 F1`).
    let revoked_during_spawn: Option<TerminateReason> = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rev_reason) = g.pending_spawns.get(&sid).and_then(|p| p.revoked) {
            Some(rev_reason)
        } else if v2_opts
            .cancel
            .as_ref()
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
        {
            Some(TerminateReason::CloseAccess)
        } else {
            let taken = slot_guard.slot.take();
            slot_guard.launched = None;
            g.pending_spawns.remove(&sid);
            g.sessions.insert(sid, entry.clone());
            // Keep `open_guard.in_flight` as `InFlight` across durable `wal.commit_opened`
            // so NO concurrent retry can observe `Started` before durability is established (`Board A F8`)!
            drop(g);
            if let Some((_, f, d)) = taken {
                f.store(true, std::sync::atomic::Ordering::Release);
                d.notify_waiters();
            }
            None
        }
    };
    if let Some(rev_reason) = revoked_during_spawn {
        let revoke_err = RefuseReason::Revoked {
            detail: format!("session revoked during startup ({rev_reason:?})"),
        };
        // Keep `sid` present in `pending_spawns` throughout termination so a
        // concurrent second `terminate_all` ALWAYS sees it and awaits completion!
        let mut confirmed = false;
        if send_terminate(&mut stream, rev_reason, 1000).await.is_ok() {
            confirmed = wait_terminate_confirmed(&mut stream, Duration::from_secs(10)).await;
        }
        let os_confirmed = stop_os_handle(entry.scope_unit.clone(), entry.job_name.clone()).await;
        if entry.scope_unit.is_some() {
            confirmed = os_confirmed;
        } else if os_confirmed {
            confirmed = true;
        } else if !confirmed && reaped_marker_path(&endpoint, &sid).is_file() {
            confirmed = true;
        }
        if confirmed {
            let _ = std::fs::remove_file(&meta_path);
            let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &sid));
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(&endpoint);
            }
            #[cfg(windows)]
            {
                let marker = sessions_dir.join(format!("{}.pipe", sid.to_hex()));
                let _ = std::fs::remove_file(marker);
            }
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            let taken = slot_guard.slot.take();
            slot_guard.launched = None;
            g.pending_spawns.remove(&sid);
            g.confirmed_dead.insert(sid);
            let open_done = open_guard.in_flight.take().map(|(key, done)| {
                g.open_requests.insert(
                    key,
                    OpenRequestRecord::Failed {
                        reason: revoke_err.clone(),
                        recorded_ms: now_unix_ms(),
                    },
                );
                done
            });
            drop(g);
            if let Some(done) = open_done {
                let _ = done.send(true);
            }
            if let Some((_, f, d)) = taken {
                f.store(true, std::sync::atomic::Ordering::Release);
                d.notify_waiters();
            }
            if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id) {
                let _ = wal.mark_failed(&entry.descriptor.principal, op_id, format!("revoked_during_spawn: {rev_reason:?}"), now_unix_ms());
            }
        } else {
            let mut failed_entry = entry;
            failed_entry.attached = false;
            failed_entry.revoking = true;
            failed_entry.failed_revoke = true;
            let retry_entry = failed_entry.clone();
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            let taken = slot_guard.slot.take();
            slot_guard.launched = None;
            g.pending_spawns.remove(&sid);
            g.sessions.insert(sid, failed_entry);
            let open_done = open_guard.in_flight.take().map(|(key, done)| {
                g.open_requests.insert(
                    key,
                    OpenRequestRecord::Failed {
                        reason: revoke_err.clone(),
                        recorded_ms: now_unix_ms(),
                    },
                );
                done
            });
            drop(g);
            if let Some(done) = open_done {
                let _ = done.send(true);
            }
            if let Some((_, f, d)) = taken {
                f.store(true, std::sync::atomic::Ordering::Release);
                d.notify_waiters();
            }
            // Keep broker resource reservation alive until background termination confirms exit (`Board A N2`).
            broker_guard.session_uuid = None;
            spawn_background_terminate_retry(retry_entry);
        }
        return Err(revoke_err);
    }
    // Commit durable WAL record STRICTLY BEFORE publishing `Started` or waking waiters (`Board A F8`)!
    if let (Some(wal), Some(op_id)) = (&wal_handle, wal_op_id)
        && let Err(e) = wal.commit_opened(
            &entry.descriptor.principal,
            op_id,
            sid,
            host_incarnation,
            now_unix_ms(),
        )
    {
        let wal_err = RefuseReason::Internal {
            detail: format!("commit open-session WAL failed: {e}"),
        };
        let term_confirmed = terminate_entry(&entry, TerminateReason::Revoked).await.is_ok();
        if !term_confirmed {
            // Termination NOT positively confirmed: keep registry entry marked `revoking` +
            // `failed_revoke`, retain broker resource reservation, and spawn background retry (`Board A N2`)!
            let mut failed_entry = entry.clone();
            failed_entry.attached = false;
            failed_entry.revoking = true;
            failed_entry.failed_revoke = true;
            let retry_entry = failed_entry.clone();
            let open_done = {
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                g.sessions.insert(sid, failed_entry);
                open_guard.in_flight.take().map(|(key, done)| {
                    g.open_requests.insert(
                        key,
                        OpenRequestRecord::Failed {
                            reason: wal_err.clone(),
                            recorded_ms: now_unix_ms(),
                        },
                    );
                    done
                })
            };
            if let Some(done) = open_done {
                let _ = done.send(true);
            }
            broker_guard.session_uuid = None;
            spawn_background_terminate_retry(retry_entry);
            return Err(wal_err);
        }
        let open_done = {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            g.sessions.remove(&sid);
            open_guard.in_flight.take().map(|(key, done)| {
                g.open_requests.insert(
                    key,
                    OpenRequestRecord::Failed {
                        reason: wal_err.clone(),
                        recorded_ms: now_unix_ms(),
                    },
                );
                done
            })
        };
        if let Some(done) = open_done {
            let _ = done.send(true);
        }
        return Err(wal_err);
    }
    // Durable WAL commit succeeded: NOW publish `Started` and wake concurrent retry waiters!
    let open_done = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        open_guard.in_flight.take().map(|(key, done)| {
            g.open_requests.insert(
                key,
                OpenRequestRecord::Started {
                    sid,
                    request_digest: Some(canonical_digest),
                    recorded_ms: now_unix_ms(),
                },
            );
            done
        })
    };
    if let Some(done) = open_done {
        let _ = done.send(true);
    }
    // Session is now live and durably committed; retain its broker reservation until exit/termination.
    broker_guard.session_uuid = None;
    start_keepalive_monitor(sid, endpoint);
    catalog_ops::persist_meta(&entry.meta);
    if let Some(publisher) = directory_publisher() {
        let base_dir = state_dir();
        let sid_uuid = uuid::Uuid::from_bytes(entry.sid.0);
        let rec_state = if resource_broker().envelope().local_recording_blob_budget_bytes == 0 {
            meshharbor_node_core::session::RecordingState::Unavailable
        } else {
            meshharbor_node_core::session::RecordingState::Active
        };
        let manifest =
            read_directory_recording_manifest_async(base_dir, sid_uuid, rec_state).await;
        let dir_rec = session_entry_to_directory_record_with_manifest(&entry, manifest);
        publisher.emit_session_opened(dir_rec).await;
    }

    let (warnings, detached_count_on_host) = {
        let warnings = catalog_ops::evaluate_live_host_warnings(
            Some(&entry.descriptor.org_id),
            Some(&entry.descriptor.principal),
        );
        let detached_count = reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .values()
            .filter(|e| {
                !e.revoking
                    && e.sid != sid
                    && e.descriptor.org_id == entry.descriptor.org_id
                    && e.descriptor.principal == entry.descriptor.principal
                    && !e.attached
            })
            .count();
        (warnings, detached_count)
    };

    info!(
        sid = %sid.short_hex(),
        survives = entry.persist.survives_restart,
        reason = ?entry.persist.reason,
        child_pid = ?entry.child_pid,
        ttl = %entry.meta.ttl,
        warnings = warnings.len(),
        "ssh-persist: detached PTY session started"
    );

    Ok(IdempotentSpawnOutcome::Fresh(SpawnedPersistent {
        entry,
        attach_gen: 1,
        resume_secret,
        stream,
        warnings,
        detached_count_on_host,
    }))
}

/// Verified v2 attach handle returned to `subsystem.rs` with absolute stream cursor,
/// role/epoch fencing outcome, and host warnings.
#[cfg(feature = "ssh-server")]
pub struct AttachedPersistentV2 {
    pub entry: SessionEntry,
    pub attach_gen: u64,
    pub stream: HostIpcStream,
    pub attached_host: AttachedV2Host,
    pub warnings: Vec<SessionWarning>,
}

/// Verify a v2 `AttachRequestV2` (with `AttachRole`, `epoch`, `candidate_id`),
/// perform make-before-break/watcher/takeover handshake with `ssh-pty-host`, and
/// return the live IPC stream + absolute cursor `AttachedV2Host`.
#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
pub async fn verify_and_attach_v2(
    org_id: &str,
    sid: &SessionId,
    role: AttachRole,
    epoch: u64,
    candidate_id: [u8; 16],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_proof: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    client_key_in_authorized_list: bool,
    last_rx: u64,
    c2s_next_client: u64,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
) -> Result<AttachedPersistentV2, RefuseReason> {
    if !resume_enabled_globally() {
        return Err(RefuseReason::Policy {
            detail: "persistent SSH sessions are disabled on this device".into(),
        });
    }
    let now = now_unix_ms();
    let entry = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.tombstones.retain(|_, t| t.deadline_ms > now);
        match g.sessions.get(sid) {
            Some(e) if e.descriptor.org_id == org_id => {
                if e.revoking {
                    return Err(RefuseReason::Revoked {
                        detail: "session is being revoked".into(),
                    });
                }
                e.clone()
            }
            _ => {
                if let Some(t) = g.tombstones.get(&(org_id.to_string(), *sid))
                    && t.client_key_fp == client_key_fp
                {
                    return Err(t.reason.clone());
                }
                return Err(RefuseReason::UnknownSession);
            }
        }
    };

    if entry.descriptor.client_key_fp != client_key_fp {
        return Err(RefuseReason::BadProof);
    }
    let master = master_key().map_err(|e| RefuseReason::Internal { detail: e })?;
    let secret = derive_resume_secret(&master, sid, &entry.descriptor_json);
    if !verify_client_proof(
        &secret,
        sid,
        server_nonce,
        client_nonce,
        host_key_fp,
        client_key_fp,
        client_proof,
    ) {
        return Err(RefuseReason::BadProof);
    }

    if entry.meta.ttl != SessionTtl::Forever
        && entry.meta.expires_at_ms.is_some_and(|exp| now >= exp)
    {
        let _ = terminate_entry(&entry, TerminateReason::Expired).await;
        return Err(RefuseReason::Expired);
    }

    if let Err((term_reason, refuse_reason)) =
        verify_live_policy(&entry, client_key_in_authorized_list)
    {
        let _ = terminate_entry(&entry, term_reason).await;
        return Err(refuse_reason);
    }

    let server_proof = compute_server_proof(&secret, sid, client_nonce, server_nonce);
    let (mut stream, host_supports_resize_px) = connect_and_verify_host(&master, &entry, sid).await?;
    let mut entry = entry;
    entry.host_supports_resize_px = host_supports_resize_px;

    IpcFrame::Wire(WireFrame::Hello(HelloFrame {
        proto_max: PROTO_VERSION,
        server_nonce: *server_nonce,
        caps: Vec::new(),
    }))
    .write_to(&mut stream)
    .await
    .map_err(|e| RefuseReason::Internal {
        detail: format!("send host hello nonces: {e}"),
    })?;
    IpcFrame::Wire(WireFrame::Attach(AttachFrame {
        session_id: *sid,
        client_nonce: *client_nonce,
        proof: *client_proof,
        last_rx,
        last_rx_stderr: 0,
        c2s_next: c2s_next_client,
        cols,
        rows,
        xpixel,
        ypixel,
    }))
    .write_to(&mut stream)
    .await
    .map_err(|e| RefuseReason::Internal {
        detail: format!("send host attach context: {e}"),
    })?;

    let req_v2 = AttachStartV2 {
        role,
        epoch,
        candidate_id,
        last_rx,
        c2s_next_client,
        cols,
        rows,
        xpixel,
        ypixel,
        snapshot_allowed: snapshot_enabled_globally(),
        server_proof,
    };
    let req_body = serde_json::to_vec(&req_v2).map_err(|e| RefuseReason::Internal {
        detail: format!("encode AttachStartV2: {e}"),
    })?;
    write_raw_frame(&mut stream, IPC_V2_ATTACH_START, &req_body)
        .await
        .map_err(|e| RefuseReason::Internal {
            detail: format!("send AttachStartV2: {e}"),
        })?;

    // Read host's `IPC_V2_ATTACHED` or `WireFrame::Refused`.
    let attached_host = match tokio::time::timeout(Duration::from_secs(3), read_raw_frame(&mut stream))
        .await
    {
        Ok(Ok(Some((IPC_V2_ATTACHED, body)))) => {
            serde_json::from_slice::<AttachedV2Host>(&body).map_err(|e| RefuseReason::Internal {
                detail: format!("decode AttachedV2Host: {e}"),
            })?
        }
        Ok(Ok(Some((ty, body)))) => match IpcFrame::decode_parts(ty, &body) {
            Ok(IpcFrame::Wire(WireFrame::Refused(r))) => return Err(r),
            other => {
                return Err(RefuseReason::Internal {
                    detail: format!("unexpected host reply to AttachStartV2: {other:?}"),
                });
            }
        },
        _ => {
            return Err(RefuseReason::Internal {
                detail: "timed out waiting for host AttachedV2".into(),
            });
        }
    };

    let (attach_gen, updated_meta) = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        match g.sessions.get_mut(sid) {
            Some(e) if !e.revoking => {
                if role != AttachRole::Watch {
                    e.attach_gen = e.attach_gen.saturating_add(1);
                    e.attached = true;
                    e.meta.state = SessionStateV2::Active;
                    e.meta.attached_clients = 1;
                    e.meta.last_attached_ms = now_unix_ms();
                    e.meta.last_detached_ms = None;
                } else {
                    e.meta.watcher_clients = e.meta.watcher_clients.saturating_add(1);
                }
                e.meta.s2c_head = attached_host.s2c_head;
                e.meta.c2s_acked = attached_host.c2s_acked;
                e.meta.revision = e.meta.revision.saturating_add(1);
                e.host_supports_resize_px = host_supports_resize_px;
                (e.attach_gen, e.meta.clone())
            }
            _ => {
                drop(stream);
                return Err(RefuseReason::Revoked {
                    detail: "session was revoked during attach".into(),
                });
            }
        }
    };
    entry.meta = updated_meta.clone();
    catalog_ops::persist_meta(&updated_meta);
    let warnings = catalog_ops::evaluate_live_host_warnings(
        Some(&entry.descriptor.org_id),
        Some(&entry.descriptor.principal),
    );

    Ok(AttachedPersistentV2 {
        entry,
        attach_gen,
        stream,
        attached_host,
        warnings,
    })
}

/// Verified attach handle returned to `ssh.rs` for verbatim wire relay.
#[cfg(feature = "ssh-server")]
pub struct AttachedPersistent {
    pub entry: SessionEntry,
    pub attach_gen: u64,
    pub stream: HostIpcStream,
}

#[cfg(feature = "ssh-server")]
fn verify_live_policy(
    entry: &SessionEntry,
    client_key_in_authorized_list: bool,
) -> Result<(), (TerminateReason, RefuseReason)> {
    let two_factor_now = meshharbor_node_core::two_factor::active();
    if entry.descriptor.key_list_auth {
        if two_factor_now {
            return Err((
                TerminateReason::PolicyChanged,
                RefuseReason::Revoked {
                    detail: "two-factor authentication is now enabled; key-list session revoked"
                        .into(),
                },
            ));
        }
        if !client_key_in_authorized_list {
            return Err((
                TerminateReason::PolicyChanged,
                RefuseReason::Revoked {
                    detail: "client key was removed from ssh_authorized_keys".into(),
                },
            ));
        }
    } else if two_factor_now && entry.descriptor.two_factor_at_ms.is_none() {
        return Err((
            TerminateReason::PolicyChanged,
            RefuseReason::Revoked {
                detail: "two-factor authentication is now enabled; re-authentication required"
                    .into(),
            },
        ));
    }

    if !entry.descriptor.policy_digest.is_empty() {
        let live_digest = compute_live_policy_digest(entry.descriptor.key_list_auth);
        if entry.descriptor.policy_digest != live_digest {
            return Err((
                TerminateReason::PolicyChanged,
                RefuseReason::Revoked {
                    detail: "device SSH security policy changed since session opened".into(),
                },
            ));
        }
    }

    Ok(())
}

#[cfg(feature = "ssh-server")]
async fn connect_and_verify_host(
    master: &MasterKey,
    entry: &SessionEntry,
    sid: &SessionId,
) -> Result<(HostIpcStream, bool), RefuseReason> {
    let endpoint = endpoint_for(&state_dir(), sid);
    let mut stream = match connect_host_once_io(&endpoint, Duration::from_secs(2)).await {
        Ok(s) => s,
        Err(kind)
            if matches!(
                kind,
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            let confirmed_dead = if entry.scope_unit.is_some() {
                is_os_scope_confirmed_inactive(entry.scope_unit.clone()).await
            } else {
                reaped_marker_path(&endpoint, sid).is_file()
            };
            if confirmed_dead {
                let evicted_grant = {
                    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                    if g.sessions.get(sid).is_some_and(|cur| !cur.revoking) {
                        if let Some(tok) = g.keepalives.remove(sid) {
                            tok.cancel();
                        }
                        let gkey = g.sessions.remove(sid).and_then(|removed| {
                            removed
                                .descriptor
                                .grant_id
                                .map(|gid| (removed.descriptor.org_id, gid))
                        });
                        if g.confirmed_dead.len() >= 512 {
                            g.confirmed_dead.clear();
                        }
                        g.confirmed_dead.insert(*sid);
                        g.insert_tombstone(
                            entry.descriptor.org_id.clone(),
                            entry.sid,
                            entry.descriptor.client_key_fp.clone(),
                            RefuseReason::UnknownSession,
                            entry.descriptor.deadline_ms,
                        );
                        Some(gkey)
                    } else {
                        None
                    }
                };
                if let Some(grant_key) = evicted_grant {
                    let _ = std::fs::remove_file(reaped_marker_path(&endpoint, sid));
                    let _ = std::fs::remove_file(nochild_marker_path(&endpoint, sid));
                    if let Some((org_id, grant_id)) = grant_key {
                        maybe_emit_grant_ended(&org_id, &grant_id);
                    }
                    return Err(RefuseReason::UnknownSession);
                }
            }
            return Err(RefuseReason::Internal {
                detail: format!(
                    "ssh-pty-host endpoint unavailable without reap confirmation ({kind:?})"
                ),
            });
        }
        Err(kind) => {
            return Err(RefuseReason::Internal {
                detail: format!("connect to ssh-pty-host failed transiently ({kind:?})"),
            });
        }
    };

    let hello = read_host_hello(&mut stream, Duration::from_secs(2))
        .await
        .map_err(|e| RefuseReason::Internal { detail: e })?;
    if hello.descriptor_json != entry.descriptor_json
        || !verify_descriptor_seal(master, &hello.descriptor_json, &hello.seal)
    {
        drop(stream);
        let _ = terminate_entry(entry, TerminateReason::Revoked).await;
        return Err(RefuseReason::Revoked {
            detail: "descriptor seal verification failed".into(),
        });
    }

    Ok((stream, host_hello_supports_resize_px(&hello)))
}

#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
async fn send_host_attach_sequence(
    stream: &mut HostIpcStream,
    sid: &SessionId,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_proof: &[u8; 32],
    last_rx: u64,
    c2s_next_client: u64,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
    server_proof: [u8; 32],
) -> Result<(), RefuseReason> {
    IpcFrame::Wire(WireFrame::Hello(HelloFrame {
        proto_max: PROTO_VERSION,
        server_nonce: *server_nonce,
        caps: Vec::new(),
    }))
    .write_to(stream)
    .await
    .map_err(|e| RefuseReason::Internal {
        detail: format!("send host hello nonces: {e}"),
    })?;

    IpcFrame::Wire(WireFrame::Attach(AttachFrame {
        session_id: *sid,
        client_nonce: *client_nonce,
        proof: *client_proof,
        last_rx,
        last_rx_stderr: 0,
        c2s_next: c2s_next_client,
        cols,
        rows,
        xpixel,
        ypixel,
    }))
    .write_to(stream)
    .await
    .map_err(|e| RefuseReason::Internal {
        detail: format!("send host attach context: {e}"),
    })?;

    IpcFrame::AttachStart(AttachStartFrame {
        last_rx,
        c2s_next_client,
        cols,
        rows,
        snapshot_allowed: snapshot_enabled_globally(),
        server_proof,
    })
    .write_to(stream)
    .await
    .map_err(|e| RefuseReason::Internal {
        detail: format!("send AttachStart: {e}"),
    })?;

    Ok(())
}

/// Verify a client's `Attach` proof statelessly and connect to the surviving
/// `ssh-pty-host` IPC stream, sending `AttachStart` so the host begins replay/snapshot.
#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
pub async fn verify_and_attach(
    org_id: &str,
    sid: &SessionId,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_proof: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    client_key_in_authorized_list: bool,
    last_rx: u64,
    c2s_next_client: u64,
    cols: u16,
    rows: u16,
) -> Result<AttachedPersistent, RefuseReason> {
    verify_and_attach_with_pixels(
        org_id,
        sid,
        server_nonce,
        client_nonce,
        client_proof,
        host_key_fp,
        client_key_fp,
        client_key_in_authorized_list,
        last_rx,
        c2s_next_client,
        cols,
        rows,
        0,
        0,
    )
    .await
}

/// Same as `verify_and_attach`, also forwarding client terminal pixel geometry.
#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
pub async fn verify_and_attach_with_pixels(
    org_id: &str,
    sid: &SessionId,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_proof: &[u8; 32],
    host_key_fp: &str,
    client_key_fp: &str,
    client_key_in_authorized_list: bool,
    last_rx: u64,
    c2s_next_client: u64,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
) -> Result<AttachedPersistent, RefuseReason> {
    if !resume_enabled_globally() {
        return Err(RefuseReason::Policy {
            detail: "persistent SSH sessions are disabled on this device".into(),
        });
    }
    let now = now_unix_ms();
    let entry = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.tombstones.retain(|_, t| t.deadline_ms > now);
        match g.sessions.get(sid) {
            Some(e) if e.descriptor.org_id == org_id => {
                if e.revoking {
                    return Err(RefuseReason::Revoked {
                        detail: "session is being revoked".into(),
                    });
                }
                e.clone()
            }
            _ => {
                if let Some(t) = g.tombstones.get(&(org_id.to_string(), *sid))
                    && t.client_key_fp == client_key_fp
                {
                    return Err(t.reason.clone());
                }
                return Err(RefuseReason::UnknownSession);
            }
        }
    };

    // Authenticate the claimant FIRST (fingerprint + cryptographic proof)
    // BEFORE running any policy check that can terminate the session, so an
    // unauthenticated caller can never affect or kill an existing session.
    if entry.descriptor.client_key_fp != client_key_fp {
        return Err(RefuseReason::BadProof);
    }
    let master = master_key().map_err(|e| RefuseReason::Internal { detail: e })?;
    let secret = derive_resume_secret(&master, sid, &entry.descriptor_json);
    if !verify_client_proof(
        &secret,
        sid,
        server_nonce,
        client_nonce,
        host_key_fp,
        client_key_fp,
        client_proof,
    ) {
        return Err(RefuseReason::BadProof);
    }

    if now >= entry.descriptor.deadline_ms {
        let _ = terminate_entry(&entry, TerminateReason::Expired).await;
        return Err(RefuseReason::Expired);
    }

    // Re-check 2FA, live policy_digest, and ssh_authorized_keys AFTER claimant auth
    // across ALL sessions (grant + key-list).
    if let Err((term_reason, refuse_reason)) =
        verify_live_policy(&entry, client_key_in_authorized_list)
    {
        let _ = terminate_entry(&entry, term_reason).await;
        return Err(refuse_reason);
    }

    let server_proof = compute_server_proof(&secret, sid, client_nonce, server_nonce);
    let (mut stream, host_supports_resize_px) = connect_and_verify_host(&master, &entry, sid).await?;
    let mut entry = entry;
    entry.host_supports_resize_px = host_supports_resize_px;

    send_host_attach_sequence(
        &mut stream,
        sid,
        server_nonce,
        client_nonce,
        client_proof,
        last_rx,
        c2s_next_client,
        cols,
        rows,
        xpixel,
        ypixel,
        server_proof,
    )
    .await?;

    // Re-verify under registry lock that the session was NOT revoked or removed
    // while async connect / AttachStart was in flight!
    let attach_gen = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        match g.sessions.get_mut(sid) {
            Some(e) if !e.revoking => {
                e.attach_gen = e.attach_gen.saturating_add(1);
                e.attached = true;
                e.host_supports_resize_px = host_supports_resize_px;
                e.attach_gen
            }
            _ => {
                drop(stream);
                return Err(RefuseReason::Revoked {
                    detail: "session was revoked during attach".into(),
                });
            }
        }
    };

    Ok(AttachedPersistent {
        entry,
        attach_gen,
        stream,
    })
}

/// Reattach cleanly to an already-started session returned by `spawn_session_idempotent`
/// (`AlreadyStarted(sid)`) so an `Open` retry after transport drop returns the same
/// session & buffered output from offset 0 without executing the command twice.
#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
pub async fn attach_started_session(
    org_id: &str,
    sid: &SessionId,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_key_fp: &str,
    client_key_in_authorized_list: bool,
    cols: u16,
    rows: u16,
    xpixel: u16,
    ypixel: u16,
) -> Result<(AttachedPersistent, Zeroizing<[u8; 32]>), RefuseReason> {
    if !resume_enabled_globally() {
        return Err(RefuseReason::Policy {
            detail: "persistent SSH sessions are disabled on this device".into(),
        });
    }
    let now = now_unix_ms();
    let entry = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.tombstones.retain(|_, t| t.deadline_ms > now);
        match g.sessions.get(sid) {
            Some(e) if e.descriptor.org_id == org_id && e.descriptor.client_key_fp == client_key_fp => {
                if e.revoking {
                    return Err(RefuseReason::Revoked {
                        detail: "session is being revoked".into(),
                    });
                }
                e.clone()
            }
            _ => {
                if let Some(t) = g.tombstones.get(&(org_id.to_string(), *sid))
                    && t.client_key_fp == client_key_fp
                {
                    return Err(t.reason.clone());
                }
                return Err(RefuseReason::UnknownSession);
            }
        }
    };

    if now >= entry.descriptor.deadline_ms {
        let _ = terminate_entry(&entry, TerminateReason::Expired).await;
        return Err(RefuseReason::Expired);
    }
    if let Err((term_reason, refuse_reason)) =
        verify_live_policy(&entry, client_key_in_authorized_list)
    {
        let _ = terminate_entry(&entry, term_reason).await;
        return Err(refuse_reason);
    }

    let master = master_key().map_err(|e| RefuseReason::Internal { detail: e })?;
    let secret = derive_resume_secret(&master, sid, &entry.descriptor_json);
    let server_proof = compute_server_proof(&secret, sid, client_nonce, server_nonce);
    let (mut stream, host_supports_resize_px) = connect_and_verify_host(&master, &entry, sid).await?;
    let mut entry = entry;
    entry.host_supports_resize_px = host_supports_resize_px;

    send_host_attach_sequence(
        &mut stream,
        sid,
        server_nonce,
        client_nonce,
        &[0u8; 32],
        0,
        0,
        cols,
        rows,
        xpixel,
        ypixel,
        server_proof,
    )
    .await?;

    match tokio::time::timeout(Duration::from_secs(2), IpcFrame::read_from(&mut stream)).await {
        Ok(Ok(Some(IpcFrame::Wire(WireFrame::Attached(_))))) => {}
        _ => {
            return Err(RefuseReason::Internal {
                detail: "failed waiting for Attached on idempotent open retry".into(),
            });
        }
    }

    let attach_gen = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        match g.sessions.get_mut(sid) {
            Some(e) if !e.revoking => {
                e.attach_gen = e.attach_gen.saturating_add(1);
                e.attached = true;
                e.host_supports_resize_px = host_supports_resize_px;
                e.attach_gen
            }
            _ => {
                drop(stream);
                return Err(RefuseReason::Revoked {
                    detail: "session was revoked during idempotent attach".into(),
                });
            }
        }
    };

    Ok((
        AttachedPersistent {
            entry,
            attach_gen,
            stream,
        },
        secret,
    ))
}

/// Mark a session as detached ONLY if `attach_gen` still matches the active
/// attachment generation (so a superseded relay closing late never flips a
/// newer live attachment to detached!).
#[cfg(feature = "ssh-server")]
pub fn mark_detached(sid: &SessionId, attach_gen: u64) {
    let updated = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.sessions.get_mut(sid)
            && e.attach_gen == attach_gen
        {
            let now = now_unix_ms();
            e.attached = false;
            e.last_detached_ms = now;
            e.meta.state = SessionStateV2::Detached;
            e.meta.attached_clients = 0;
            e.meta.last_detached_ms = Some(now);
            e.meta.expires_at_ms = e.meta.ttl.to_ms().map(|ms| now.saturating_add(ms));
            e.meta.revision = e.meta.revision.saturating_add(1);
            Some(e.meta.clone())
        } else {
            None
        }
    };
    if let Some(meta) = updated {
        catalog_ops::persist_meta(&meta);
    }
}

/// Decrement watcher count cleanly when a read-only watcher disconnects.
#[cfg(feature = "ssh-server")]
pub fn mark_watcher_detached(sid: &SessionId) {
    let updated = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.sessions.get_mut(sid) {
            e.meta.watcher_clients = e.meta.watcher_clients.saturating_sub(1);
            e.meta.revision = e.meta.revision.saturating_add(1);
            Some(e.meta.clone())
        } else {
            None
        }
    };
    if let Some(meta) = updated {
        catalog_ops::persist_meta(&meta);
    }
}

/// Record that a session exited cleanly and remove it from live registry.
#[cfg(feature = "ssh-server")]
pub fn mark_ended(sid: &SessionId, status: meshharbor_node_core::pty_resume::ExitStatusInfo) {
    let exit_code = status.code;
    let (ended_meta, grant_key, host_incarnation) = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tok) = g.keepalives.remove(sid) {
            tok.cancel();
        }
        if let Some(mut entry) = g.sessions.remove(sid) {
            let gkey = entry
                .descriptor
                .grant_id
                .clone()
                .map(|gid| (entry.descriptor.org_id.clone(), gid));
            let inc = entry.host_incarnation;
            entry.meta.state = SessionStateV2::Exited;
            entry.meta.attached_clients = 0;
            entry.meta.watcher_clients = 0;
            entry.meta.exit_status = Some(status.clone());
            entry.meta.revision = entry.meta.revision.saturating_add(1);
            let meta_out = entry.meta.clone();
            g.insert_tombstone(
                entry.descriptor.org_id,
                entry.sid,
                entry.descriptor.client_key_fp,
                RefuseReason::Ended { status },
                entry.descriptor.deadline_ms,
            );
            (Some(meta_out), gkey, Some(inc))
        } else {
            (None, None, None)
        }
    };
    let session_uuid = uuid::Uuid::from_bytes(sid.0);
    let rec_bytes = resource_broker::directory_tree_disk_bytes(
        &recordings_dir_for(&state_dir()).join(session_uuid.to_string()),
    );
    resource_broker().release_session_retaining_recording(session_uuid, rec_bytes);
    if let (Some(inc), Some(pub_h), Ok(handle)) = (
        host_incarnation,
        directory_publisher(),
        tokio::runtime::Handle::try_current(),
    ) {
        let now = now_unix_ms();
        let base_dir = state_dir();
        handle.spawn(async move {
            let rec_man = read_directory_recording_manifest_async(
                base_dir,
                session_uuid,
                meshharbor_node_core::session::RecordingState::Active,
            )
            .await;
            pub_h
                .emit_session_exited(session_uuid, inc, exit_code, now, rec_man)
                .await;
        });
    }
    if let Some(meta) = ended_meta {
        catalog_ops::persist_meta(&meta);
    }
    if let Some((org_id, grant_id)) = grant_key {
        maybe_emit_grant_ended(&org_id, &grant_id);
    }
}

/// Remove `entry` ONLY if it is still live in `sessions`; if another task
/// already removed it and wrote an exact terminal tombstone (`Ended`/`Revoked`),
/// preserve and return that existing reason instead of overwriting it.
#[cfg(feature = "ssh-server")]
fn remove_live_entry_with_reason(entry: &SessionEntry, fallback: RefuseReason) -> RefuseReason {
    let removed = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if g.sessions.remove(&entry.sid).is_some() {
            if let Some(tok) = g.keepalives.remove(&entry.sid) {
                tok.cancel();
            }
            g.insert_tombstone(
                entry.descriptor.org_id.clone(),
                entry.sid,
                entry.descriptor.client_key_fp.clone(),
                fallback.clone(),
                entry.descriptor.deadline_ms,
            );
            true
        } else {
            false
        }
    };
    if removed {
        let session_uuid = uuid::Uuid::from_bytes(entry.sid.0);
        let rec_bytes = resource_broker::directory_tree_disk_bytes(
            &recordings_dir_for(&state_dir()).join(session_uuid.to_string()),
        );
        resource_broker().release_session_retaining_recording(session_uuid, rec_bytes);
        if let (Some(pub_h), Ok(handle)) =
            (directory_publisher(), tokio::runtime::Handle::try_current())
        {
            let inc = entry.host_incarnation;
            let now = now_unix_ms();
            let base_dir = state_dir();
            handle.spawn(async move {
                let rec_man = read_directory_recording_manifest_async(
                    base_dir,
                    session_uuid,
                    meshharbor_node_core::session::RecordingState::Active,
                )
                .await;
                pub_h
                    .emit_session_exited(session_uuid, inc, None, now, rec_man)
                    .await;
            });
        }
        if let Some(gid) = entry.descriptor.grant_id.as_deref() {
            maybe_emit_grant_ended(&entry.descriptor.org_id, gid);
        }
        return fallback;
    }
    let g = reg().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = g
        .tombstones
        .get(&(entry.descriptor.org_id.clone(), entry.sid))
        && existing.client_key_fp == entry.descriptor.client_key_fp
    {
        return existing.reason.clone();
    }
    fallback
}

#[cfg(feature = "ssh-server")]
fn remove_entry_with_reason(entry: &SessionEntry, reason: RefuseReason) {
    {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tok) = g.keepalives.remove(&entry.sid) {
            tok.cancel();
        }
        g.sessions.remove(&entry.sid);
        if g.confirmed_dead.len() >= 512 {
            g.confirmed_dead.clear();
        }
        g.confirmed_dead.insert(entry.sid);
        g.insert_tombstone(
            entry.descriptor.org_id.clone(),
            entry.sid,
            entry.descriptor.client_key_fp.clone(),
            reason,
            entry.descriptor.deadline_ms,
        );
    }
    let session_uuid = uuid::Uuid::from_bytes(entry.sid.0);
    resource_broker().release_session(session_uuid);
    if let (Some(pub_h), Ok(handle)) =
        (directory_publisher(), tokio::runtime::Handle::try_current())
    {
        let inc = entry.host_incarnation;
        let now = now_unix_ms();
        let base_dir = state_dir();
        handle.spawn(async move {
            let rec_man = read_directory_recording_manifest_async(
                base_dir,
                session_uuid,
                meshharbor_node_core::session::RecordingState::Active,
            )
            .await;
            pub_h
                .emit_session_exited(session_uuid, inc, None, now, rec_man)
                .await;
        });
    }
    if let Some(gid) = entry.descriptor.grant_id.as_deref() {
        maybe_emit_grant_ended(&entry.descriptor.org_id, gid);
    }
}

/// Spawn a lightweight supervisor IPC keepalive connection to `endpoint` so
/// `ssh-pty-host`'s `conns` stays non-empty while `meshharbord` is healthy.
/// When `meshharbord` crashes or stops, the OS closes this socket and the host
/// enters orphan state inheriting remaining detached TTL (7d default or forever).
/// Conversely, if `ssh-pty-host` exits or crashes while detached, the keepalive
/// observes EOF immediately, confirms the listener is gone, and evicts the dead
/// entry cleanly. On a transient pong miss or blip while the host is still
/// healthy, the monitor reconnects and keeps supervising rather than abandoning
/// the session.
#[cfg(feature = "ssh-server")]
fn start_keepalive_monitor(sid: SessionId, endpoint: String) {
    let tok = tokio_util::sync::CancellationToken::new();
    {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = g.keepalives.insert(sid, tok.clone()) {
            old.cancel();
        }
    }
    tokio::spawn(async move {
        let mut active_stream: Option<HostIpcStream> = None;

        while !tok.is_cancelled() {
            if active_stream.is_none() {
                match connect_host_once_io(&endpoint, Duration::from_secs(2)).await {
                    Ok(mut s) => {
                        if let Ok(hello) = read_host_hello(&mut s, Duration::from_secs(2)).await {
                            if hello.ipc_max >= crate::ssh_pty_host::HOST_IPC_MAX_V2 {
                                if let Ok(body) = serde_json::to_vec(
                                    &crate::ssh_pty_host::HostQueryV2::QueryMeta,
                                ) {
                                    let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                        &mut s,
                                        crate::ssh_pty_host::IPC_V2_QUERY_STATE,
                                        &body,
                                    )
                                    .await;
                                }
                                let sub = crate::ssh_pty_host::SessionSubscribeEventsRequest {
                                    include_output: false,
                                    include_snapshot: false,
                                    include_directory_events: true,
                                    handoff_binding_id: None,
                                    handoff_id: None,
                                };
                                if let Ok(sub_body) = serde_json::to_vec(&sub) {
                                    let _ = meshharbor_node_core::pty_resume::frame::write_raw_frame(
                                        &mut s,
                                        crate::ssh_pty_host::IPC_SESSION_SUBSCRIBE_EVENTS,
                                        &sub_body,
                                    )
                                    .await;
                                }
                            }
                            active_stream = Some(s);
                        } else {
                            tokio::select! {
                                _ = tok.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_millis(500)) => continue,
                            }
                        }
                    }
                    Err(kind)
                        if matches!(
                            kind,
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        // Only evict from `g.sessions` when child reap is
                        // positively evidenced via a READ-ONLY check (post-reap
                        // marker for unscoped, or read-only `systemctl show` for
                        // scoped — NEVER send SIGKILL from keepalive!). Also
                        // NEVER unlink the marker before locking and verifying
                        // `!tok.is_cancelled()` so concurrent revocation never
                        // loses the only unscoped reap marker!
                        let scope_opt = reg()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .sessions
                            .get(&sid)
                            .and_then(|e| e.scope_unit.clone());
                        let confirmed_dead = if scope_opt.is_some() {
                            is_os_scope_confirmed_inactive(scope_opt).await
                        } else {
                            reaped_marker_path(&endpoint, &sid).is_file()
                        };
                        if confirmed_dead {
                            let evicted_info = {
                                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                                if !tok.is_cancelled()
                                    && g.sessions.get(&sid).is_some_and(|e| !e.revoking)
                                {
                                    g.keepalives.remove(&sid);
                                    if g.confirmed_dead.len() >= 512 {
                                        g.confirmed_dead.clear();
                                    }
                                    g.confirmed_dead.insert(sid);
                                    let info_out = if let Some(entry) = g.sessions.remove(&sid) {
                                        debug!(
                                            sid = %sid.short_hex(),
                                            "ssh-persist: evicted confirmed-reaped ssh-pty-host from registry"
                                        );
                                        let inc = entry.host_incarnation;
                                        let gk = entry
                                            .descriptor
                                            .grant_id
                                            .clone()
                                            .map(|gid| (entry.descriptor.org_id.clone(), gid));
                                        g.insert_tombstone(
                                            entry.descriptor.org_id,
                                            entry.sid,
                                            entry.descriptor.client_key_fp,
                                            RefuseReason::UnknownSession,
                                            entry.descriptor.deadline_ms,
                                        );
                                        Some((gk, inc))
                                    } else {
                                        None
                                    };
                                    Some(info_out)
                                } else {
                                    None
                                }
                            };
                            if let Some(evicted_inner) = evicted_info {
                                let session_uuid = uuid::Uuid::from_bytes(sid.0);
                                resource_broker().release_session(session_uuid);
                                let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &sid));
                                let _ = std::fs::remove_file(nochild_marker_path(&endpoint, &sid));
                                #[cfg(unix)]
                                if kind == std::io::ErrorKind::ConnectionRefused {
                                    let _ = std::fs::remove_file(&endpoint);
                                }
                                if let Some((grant_key, inc)) = evicted_inner {
                                    if let Some(hub) = crate::local_http_api::primary_hub() {
                                        hub.handoff
                                            .confirm_cancellations_for_exited_session(session_uuid, inc);
                                    }
                                    if let Some(pub_h) = directory_publisher() {
                                        let base_dir = state_dir();
                                        let rec_man = read_directory_recording_manifest_async(
                                            base_dir,
                                            session_uuid,
                                            meshharbor_node_core::session::RecordingState::Active,
                                        )
                                        .await;
                                        pub_h
                                            .emit_session_exited(
                                                session_uuid,
                                                inc,
                                                None,
                                                now_unix_ms(),
                                                rec_man,
                                            )
                                            .await;
                                    }
                                    if let Some((org_id, grant_id)) = grant_key {
                                        maybe_emit_grant_ended(&org_id, &grant_id);
                                    }
                                }
                                break;
                            }
                            if tok.is_cancelled() {
                                break;
                            }
                        }
                        tokio::select! {
                            _ = tok.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                        }
                    }
                    Err(_) => {
                        // Inconclusive / transient connect failure — retry while current.
                        tokio::select! {
                            _ = tok.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                        }
                    }
                }
            }

            let Some(stream) = active_stream.take() else {
                continue;
            };
            let (mut rd, mut wr) = tokio::io::split(stream);
            let mut iv = tokio::time::interval(Duration::from_secs(30));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv.tick().await;
            let mut pong_deadline: Option<tokio::time::Instant> = None;
            let mut pending_quota_revocation: Option<uuid::Uuid> = None;
            loop {
                let pong_wait = async {
                    match pong_deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = tok.cancelled() => break,
                    raw = read_raw_frame(&mut rd) => {
                        match raw {
                            Ok(Some((IPC_V2_META_PUSH, body))) => {
                                if let Ok(hs) = serde_json::from_slice::<HostStateRespV2>(&body) {
                                    let _ = catalog_ops::sync_host_state_into_registry(&sid, &hs);
                                }
                            }
                            Ok(Some((crate::ssh_pty_host::IPC_SESSION_RECORDING_QUOTA_ACK, ack_body))) => {
                                // Release unused reserved recording quota STRICTLY AFTER explicit
                                // host acknowledgement (`Board A F4`), keeping observed disk bytes!
                                if let Ok(ack) = serde_json::from_slice::<
                                    crate::ssh_pty_host::SessionRecordingQuotaIpcAck,
                                >(&ack_body) {
                                    let target_sid = pending_quota_revocation
                                        .take()
                                        .unwrap_or_else(|| uuid::Uuid::from_bytes(sid.0));
                                    resource_broker().revoke_session_recording_quota(
                                        target_sid,
                                        ack.applied_budget_bytes,
                                    );
                                }
                            }
                            Ok(Some((crate::ssh_pty_host::IPC_SESSION_EVENT_PUSH, body))) => {
                                if let Ok(ev) = crate::ssh_pty_host::decode_session_ipc_json::<
                                    crate::ssh_pty_host::SessionHostEventPush,
                                >(&body) {
                                    match ev {
                                        crate::ssh_pty_host::SessionHostEventPush::CommandBlockCompleted(
                                            block,
                                        ) => {
                                            if let Some(pub_h) = directory_publisher() {
                                                pub_h.emit_command_block(block).await;
                                            }
                                        }
                                        crate::ssh_pty_host::SessionHostEventPush::StateDelta(
                                            mut delta,
                                        ) => {
                                            if delta.recording_manifest.is_none() {
                                                let base_dir = state_dir();
                                                delta.recording_manifest =
                                                    read_directory_recording_manifest_async(
                                                        base_dir,
                                                        delta.session_id,
                                                        delta.recording_state.unwrap_or(
                                                            meshharbor_node_core::session::RecordingState::Active,
                                                        ),
                                                    )
                                                    .await;
                                            }
                                            if let Some(pub_h) = directory_publisher() {
                                                pub_h.emit_state_delta(delta).await;
                                            }
                                        }
                                        crate::ssh_pty_host::SessionHostEventPush::ViewerDelta {
                                            session_id,
                                            host_incarnation,
                                            attached_viewers,
                                            writer_device,
                                        } => {
                                            if let Some(pub_h) = directory_publisher() {
                                                pub_h
                                                    .emit_viewer_delta(
                                                        session_id,
                                                        host_incarnation,
                                                        attached_viewers,
                                                        writer_device,
                                                    )
                                                    .await;
                                            }
                                        }
                                        crate::ssh_pty_host::SessionHostEventPush::RecordingUsage {
                                            session_id,
                                            disk_bytes,
                                            ..
                                        } => {
                                            if let Err(err) = resource_broker()
                                                .set_session_recording_disk_bytes(
                                                    session_id, disk_bytes,
                                                )
                                            {
                                                warn!(
                                                    %err,
                                                    %session_id,
                                                    "ssh-persist: recording disk budget exceeded; requesting host quota revocation and awaiting explicit ACK"
                                                );
                                                if let Ok(qbody) = serde_json::to_vec(
                                                    &crate::ssh_pty_host::SessionRecordingQuotaIpcRequest {
                                                        budget_bytes: 0,
                                                    },
                                                ) {
                                                    if write_raw_frame(
                                                        &mut wr,
                                                        crate::ssh_pty_host::IPC_SESSION_RECORDING_QUOTA,
                                                        &qbody,
                                                    )
                                                    .await
                                                    .is_ok()
                                                    {
                                                        // Retain broker reservation until host sends
                                                        // explicit `IPC_SESSION_RECORDING_QUOTA_ACK` (`Board A F4`)!
                                                        pending_quota_revocation = Some(session_id);
                                                    }
                                                }
                                            }
                                        }
                                        crate::ssh_pty_host::SessionHostEventPush::QuiescencePromoted {
                                            lease,
                                            is_handoff_commit,
                                            handoff_id,
                                            confirmed_input_offset,
                                        } => {
                                            if is_handoff_commit
                                                && let Some(hid) = handoff_id
                                                && let Some(hub) = crate::local_http_api::primary_hub()
                                            {
                                                let now_ms = now_unix_ms();
                                                if hub
                                                    .handoff
                                                    .is_handoff_disposed_by_account_transition(
                                                        hid, now_ms,
                                                    )
                                                {
                                                    // Disposed account's handoff promoted late:
                                                    // enqueue durable cancellation obligation and
                                                    // actively retry until host confirms (`Board A F7`)!
                                                    let skey = meshharbor_node_core::session::SessionKey {
                                                        agent_id: meshharbor_id::ObjectId::new(),
                                                        session_id: uuid::Uuid::from_bytes(sid.0),
                                                        host_incarnation: lookup_session_entry_by_uuid(
                                                            uuid::Uuid::from_bytes(sid.0),
                                                        )
                                                        .map(|e| e.host_incarnation)
                                                        .unwrap_or_else(uuid::Uuid::nil),
                                                    };
                                                    hub.handoff.enqueue_pending_cancellation(
                                                        hid,
                                                        skey,
                                                        "account_epoch_changed",
                                                        now_ms,
                                                    );
                                                    let hub_c = hub.clone();
                                                    tokio::spawn(async move {
                                                        if let Ok(true) =
                                                            cancel_session_handoff_or_confirm_exited(
                                                                skey,
                                                                hid,
                                                                "account_epoch_changed".to_string(),
                                                            )
                                                            .await
                                                        {
                                                            hub_c
                                                                .handoff
                                                                .mark_cancellation_confirmed(hid);
                                                        }
                                                    });
                                                } else {
                                                    hub.handoff.record_committed_lease(
                                                        hid,
                                                        lease.clone(),
                                                        confirmed_input_offset,
                                                    );
                                                    let _ = hub.handoff.apply_reconciled_host_outcome(
                                                        hid,
                                                        now_ms,
                                                        Some(lease.writer_gen),
                                                        None,
                                                    );
                                                }
                                            }
                                        }
                                        crate::ssh_pty_host::SessionHostEventPush::Exited {
                                            session_id,
                                            host_incarnation,
                                            exit_code,
                                            exited_at_unix_ms,
                                            ..
                                        } => {
                                            pending_quota_revocation = None;
                                            let rec_bytes =
                                                resource_broker::directory_tree_disk_bytes(
                                                    &recordings_dir_for(&state_dir())
                                                        .join(session_id.to_string()),
                                                );
                                            resource_broker().release_session_retaining_recording(
                                                session_id, rec_bytes,
                                            );
                                            if let Some(hub) = crate::local_http_api::primary_hub() {
                                                hub.handoff.confirm_cancellations_for_exited_session(
                                                    session_id,
                                                    host_incarnation,
                                                );
                                            }
                                            if let Some(pub_h) = directory_publisher() {
                                                let base_dir = state_dir();
                                                let rec_man =
                                                    read_directory_recording_manifest_async(
                                                        base_dir,
                                                        session_id,
                                                        meshharbor_node_core::session::RecordingState::Active,
                                                    )
                                                    .await;
                                                pub_h
                                                    .emit_session_exited(
                                                        session_id,
                                                        host_incarnation,
                                                        exit_code,
                                                        exited_at_unix_ms,
                                                        rec_man,
                                                    )
                                                    .await;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            Ok(Some((ty, body))) => {
                                match IpcFrame::decode_parts(ty, &body) {
                                    Ok(IpcFrame::Pong { .. }) => {
                                        pong_deadline = None;
                                    }
                                    Ok(_) => {}
                                    Err(_) => break,
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    _ = pong_wait => break,
                    _ = iv.tick() => {
                        let ping = IpcFrame::Ping { t_ms: now_unix_ms() };
                        if ping.write_to(&mut wr).await.is_err() {
                            break;
                        }
                        pong_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(5));
                    }
                }
            }

            if tok.is_cancelled() {
                break;
            }
            // Brief settle window before re-probing (either reconnect to healthy
            // host or confirm ConnectionRefused/NotFound and evict).
            tokio::select! {
                _ = tok.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }
    });
}

/// Read-only inspection of live persistent SSH sessions on disk (used by
/// `meshharbord ssh-sessions list`). Never deletes bootstrap files, unlinks
/// sockets, or terminates running hosts.
#[cfg(feature = "ssh-server")]
pub async fn list_sessions_readonly() -> Vec<PersistentSessionInfo> {
    let Ok(master) = master_key() else {
        return Vec::new();
    };
    let base_dir = state_dir();
    let dir = sessions_dir_for(&base_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let path = ent.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        #[cfg(unix)]
        let sid_hex = match fname.strip_suffix(".sock") {
            Some(h) => h,
            None => continue,
        };
        #[cfg(windows)]
        let sid_hex = match fname.strip_suffix(".pipe") {
            Some(h) => h,
            None => continue,
        };
        let Ok(expected_sid) = SessionId::from_hex(sid_hex) else {
            continue;
        };
        let endpoint = endpoint_for(&base_dir, &expected_sid);
        let Ok(mut stream) = connect_host_once(&endpoint, Duration::from_secs(1)).await else {
            continue;
        };
        let Ok(hello) = read_host_hello(&mut stream, Duration::from_secs(1)).await else {
            continue;
        };
        if !verify_descriptor_seal(&master, &hello.descriptor_json, &hello.seal) {
            continue;
        }
        let Ok(desc) = serde_json::from_slice::<SessionDescriptor>(&hello.descriptor_json) else {
            continue;
        };
        if desc.sid != expected_sid {
            continue;
        }
        out.push(PersistentSessionInfo {
            sid: desc.sid.to_hex(),
            org_id: desc.org_id,
            principal: desc.principal,
            client_key_fp: desc.client_key_fp,
            created_ms: desc.created_ms,
            deadline_ms: desc.deadline_ms,
            attached: hello.attached,
            survives_restart: hello.persist.survives_restart,
            persist_reason: hello.persist.reason,
            child_pid: hello.child_pid,
            scope_unit: hello.scope_unit,
        });
    }
    out.sort_by_key(|s| s.created_ms);
    out
}

/// Boot-time adoption: scan `ssh-sessions/` for surviving `ssh-pty-host`
/// processes, verify seals and device-local gates, register valid hosts, and
/// hard-terminate expired, tampered, or policy-disallowed hosts.
#[cfg(feature = "ssh-server")]
pub async fn adopt_all<F>(gate_allows: F) -> usize
where
    F: Fn(&mut SessionDescriptor) -> Result<(), String>,
{
    let Ok(master) = master_key() else {
        return 0;
    };
    let base_dir = state_dir();
    let dir = sessions_dir_for(&base_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return 0;
    };

    let mut adopted = 0usize;
    let mut surviving_hosts: HashMap<SessionId, uuid::Uuid> = HashMap::new();
    let now = now_unix_ms();

    for ent in entries.flatten() {
        let path = ent.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        // Only clean up stale `.boot.json` files older than 30 s so a concurrent
        // spawn is never disrupted.
        if fname.ends_with(".boot.json") {
            let is_stale = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|mtime| mtime.elapsed().ok())
                .is_some_and(|age| age >= Duration::from_secs(30));
            if is_stale {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }

        #[cfg(unix)]
        let sid_hex = match fname.strip_suffix(".sock") {
            Some(h) => h.to_string(),
            None => continue,
        };
        #[cfg(windows)]
        let sid_hex = match fname.strip_suffix(".pipe") {
            Some(h) => h.to_string(),
            None => continue,
        };

        let Ok(expected_sid) = SessionId::from_hex(&sid_hex) else {
            let _ = std::fs::remove_file(&path);
            continue;
        };
        let endpoint = endpoint_for(&base_dir, &expected_sid);

        let mut stream = match connect_host_once_io(&endpoint, Duration::from_secs(2)).await {
            Ok(s) => s,
            Err(kind) => {
                // Only unlink socket/marker when the OS confirms no listener is bound.
                if matches!(
                    kind,
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) {
                    let _ = std::fs::remove_file(&path);
                }
                continue;
            }
        };

        // Helper used when an adopted host fails HostHello, seal verification,
        // descriptor parsing, or SID matching: NEVER unlink the discovery
        // endpoint unless termination is positively confirmed; if unconfirmed,
        // retain a revoking placeholder entry in `reg().sessions` so subsequent
        // `terminate_all` / revoke calls STILL track and terminate it!
        let make_unconfirmed_placeholder =
            |sid: SessionId,
             endpoint: String,
             scope_unit: Option<String>,
             job_name: Option<String>,
             child_pid: Option<u32>,
             reason_tag: &str| {
                let desc = SessionDescriptor {
                    sid,
                    org_id: String::new(),
                    agent_id: String::new(),
                    principal: String::new(),
                    grant_id: None,
                    client_key_fp: String::new(),
                    host_key_fp: String::new(),
                    run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
                    mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
                    cmd_digest: None,
                    created_ms: now,
                    deadline_ms: now,
                    detach_ttl_ms: 0,
                    orphan_ttl_ms: 0,
                    two_factor_at_ms: None,
                    offline_iat_ms: None,
                    offline_exp_ms: None,
                    via_service: false,
                    key_list_auth: false,
                    policy_digest: String::new(),
                    epoch: 0,
                };
                let persist = PersistStatus::degraded(reason_tag);
                let meta = catalog_ops::build_session_metadata(
                    &desc,
                    &persist,
                    false,
                    DEFAULT_RING_BYTES as u32,
                    &SpawnV2Options::default(),
                    None,
                );
                SessionEntry {
                    sid,
                    host_incarnation: uuid::Uuid::from_bytes(sid.0),
                    endpoint,
                    descriptor: desc,
                    descriptor_json: Vec::new(),
                    seal: [0u8; 32],
                    persist: persist.clone(),
                    persistence_caps: fallback_persistence_caps(&persist),
                    host_supports_resize_px: false,
                    host_supports_v2: false,
                    scope_unit,
                    job_name,
                    child_pid,
                    attached: false,
                    attach_gen: 0,
                    last_detached_ms: now,
                    revoking: true,
                    failed_revoke: true,
                    meta,
                }
            };

        let Ok(hello) = read_host_hello(&mut stream, Duration::from_secs(2)).await else {
            let mut confirmed = false;
            if send_terminate(&mut stream, TerminateReason::HostUnresponsive, 500)
                .await
                .is_ok()
            {
                confirmed = wait_terminate_confirmed(&mut stream, Duration::from_secs(5)).await;
            }
            if !confirmed
                && (reaped_marker_path(&endpoint, &expected_sid).is_file()
                    || nochild_marker_path(&endpoint, &expected_sid).is_file())
            {
                confirmed = true;
            }
            if confirmed {
                let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &expected_sid));
                let _ = std::fs::remove_file(nochild_marker_path(&endpoint, &expected_sid));
                let _ = std::fs::remove_file(&path);
            } else {
                let placeholder = make_unconfirmed_placeholder(
                    expected_sid,
                    endpoint.clone(),
                    None,
                    None,
                    None,
                    "adopt_hello_failed",
                );
                let retry_entry = placeholder.clone();
                reg()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .insert(expected_sid, placeholder);
                spawn_background_terminate_retry(retry_entry);
            }
            continue;
        };

        // 1. Cryptographic seal verification.
        if !verify_descriptor_seal(&master, &hello.descriptor_json, &hello.seal) {
            warn!(sid = %expected_sid.short_hex(), "ssh-persist: killing host with invalid seal");
            let mut confirmed = false;
            if send_terminate(&mut stream, TerminateReason::Revoked, 500)
                .await
                .is_ok()
            {
                confirmed = wait_terminate_confirmed(&mut stream, Duration::from_secs(5)).await;
            }
            let os_confirmed =
                stop_os_handle(hello.scope_unit.clone(), hello.job_name.clone()).await;
            if hello.scope_unit.is_some() {
                confirmed = os_confirmed;
            } else if os_confirmed {
                confirmed = true;
            } else if !confirmed
                && (reaped_marker_path(&endpoint, &expected_sid).is_file()
                    || (hello.child_pid.is_none()
                        && nochild_marker_path(&endpoint, &expected_sid).is_file()))
            {
                confirmed = true;
            }
            if confirmed {
                let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &expected_sid));
                let _ = std::fs::remove_file(nochild_marker_path(&endpoint, &expected_sid));
                let _ = std::fs::remove_file(&path);
            } else {
                let placeholder = make_unconfirmed_placeholder(
                    expected_sid,
                    endpoint.clone(),
                    hello.scope_unit,
                    hello.job_name,
                    hello.child_pid,
                    "adopt_invalid_seal",
                );
                let retry_entry = placeholder.clone();
                reg()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .insert(expected_sid, placeholder);
                spawn_background_terminate_retry(retry_entry);
            }
            continue;
        }

        // 2. Parse descriptor and check sid matches filename.
        let mut desc = match serde_json::from_slice::<SessionDescriptor>(&hello.descriptor_json) {
            Ok(d) if d.sid == expected_sid => d,
            _ => {
                warn!(sid = %expected_sid.short_hex(), "ssh-persist: killing host with invalid or mismatched descriptor");
                let mut confirmed = false;
                if send_terminate(&mut stream, TerminateReason::Revoked, 500)
                    .await
                    .is_ok()
                {
                    confirmed = wait_terminate_confirmed(&mut stream, Duration::from_secs(5)).await;
                }
                let os_confirmed =
                    stop_os_handle(hello.scope_unit.clone(), hello.job_name.clone()).await;
                if hello.scope_unit.is_some() {
                    confirmed = os_confirmed;
                } else if os_confirmed {
                    confirmed = true;
                } else if !confirmed
                    && (reaped_marker_path(&endpoint, &expected_sid).is_file()
                        || (hello.child_pid.is_none()
                            && nochild_marker_path(&endpoint, &expected_sid).is_file()))
                {
                    confirmed = true;
                }
                if confirmed {
                    let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &expected_sid));
                    let _ = std::fs::remove_file(nochild_marker_path(&endpoint, &expected_sid));
                    let _ = std::fs::remove_file(&path);
                } else {
                    let placeholder = make_unconfirmed_placeholder(
                        expected_sid,
                        endpoint.clone(),
                        hello.scope_unit,
                        hello.job_name,
                        hello.child_pid,
                        "adopt_bad_descriptor",
                    );
                    let retry_entry = placeholder.clone();
                    reg()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .sessions
                        .insert(expected_sid, placeholder);
                    spawn_background_terminate_retry(retry_entry);
                }
                continue;
            }
        };

        // 3. Deadline + device-local gate re-check: run `gate_allows(&mut desc)`
        //    BEFORE short-circuiting on `now >= desc.deadline_ms` so legacy
        //    (<= 0.5.4) expired descriptors still normalize `desc.org_id` onto the
        //    active runtime org key for both tombstones and failed-revoke retries.
        //    Deadline expiry still takes precedence over policy refusal.
        let gate_res = gate_allows(&mut desc);
        let reject_reason: Option<(TerminateReason, RefuseReason)> = if now >= desc.deadline_ms {
            Some((TerminateReason::Expired, RefuseReason::Expired))
        } else if let Err(why) = gate_res {
            warn!(sid = %desc.sid.short_hex(), %why, "ssh-persist: terminating adopted host disallowed by current policy");
            Some((
                TerminateReason::PolicyChanged,
                RefuseReason::Revoked { detail: why },
            ))
        } else {
            None
        };
        if let Some((term_reason, refuse_reason)) = reject_reason {
            let mut confirmed = false;
            if send_terminate(&mut stream, term_reason, 1000).await.is_ok() {
                confirmed = wait_terminate_confirmed(&mut stream, Duration::from_secs(5)).await;
            }
            let os_confirmed =
                stop_os_handle(hello.scope_unit.clone(), hello.job_name.clone()).await;
            if hello.scope_unit.is_some() {
                confirmed = os_confirmed;
            } else if os_confirmed {
                confirmed = true;
            } else if !confirmed
                && (reaped_marker_path(&endpoint, &desc.sid).is_file()
                    || (hello.child_pid.is_none()
                        && nochild_marker_path(&endpoint, &desc.sid).is_file()))
            {
                confirmed = true;
            }
            if confirmed {
                let _ = std::fs::remove_file(reaped_marker_path(&endpoint, &desc.sid));
                let _ = std::fs::remove_file(nochild_marker_path(&endpoint, &desc.sid));
                let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
                if g.confirmed_dead.len() >= 512 {
                    g.confirmed_dead.clear();
                }
                g.confirmed_dead.insert(desc.sid);
                g.insert_tombstone(
                    desc.org_id.clone(),
                    desc.sid,
                    desc.client_key_fp.clone(),
                    refuse_reason,
                    desc.deadline_ms.max(now.saturating_add(300_000)),
                );
            } else {
                let sid = desc.sid;
                let host_supports_resize_px = host_hello_supports_resize_px(&hello);
                let host_supports_v2 = hello.ipc_max >= HOST_IPC_MAX_V2;
                let failed_meta = catalog_ops::build_session_metadata(
                    &desc,
                    &hello.persist,
                    false,
                    DEFAULT_RING_BYTES as u32,
                    &SpawnV2Options::default(),
                    None,
                );
                let failed_entry = SessionEntry {
                    sid,
                    host_incarnation: hello
                        .host_incarnation
                        .unwrap_or_else(|| uuid::Uuid::from_bytes(sid.0)),
                    endpoint: endpoint.clone(),
                    descriptor: desc,
                    descriptor_json: hello.descriptor_json,
                    seal: hello.seal,
                    persist: hello.persist.clone(),
                    persistence_caps: fallback_persistence_caps(&hello.persist),
                    host_supports_resize_px,
                    host_supports_v2,
                    scope_unit: hello.scope_unit,
                    job_name: hello.job_name,
                    child_pid: hello.child_pid,
                    attached: false,
                    attach_gen: 0,
                    last_detached_ms: now,
                    revoking: true,
                    failed_revoke: true,
                    meta: failed_meta,
                };
                let retry_entry = failed_entry.clone();
                reg()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .insert(sid, failed_entry);
                spawn_background_terminate_retry(retry_entry);
            }
            continue;
        }

        // 4. Register valid surviving host (including exited hosts lingering for
        // output replay + exit-code delivery), merge persisted Target B catalog
        // metadata (preserving name/tags/ttl/revision across daemon restarts!),
        // and arm daemon keepalive monitor.
        let host_supports_resize_px = host_hello_supports_resize_px(&hello);
        let host_supports_v2 = hello.ipc_max >= HOST_IPC_MAX_V2;
        let mut meta = catalog_ops::build_session_metadata(
            &desc,
            &hello.persist,
            false,
            DEFAULT_RING_BYTES as u32,
            &SpawnV2Options::default(),
            None,
        );
        meta.s2c_head = hello.s2c_head;
        meta.c2s_acked = hello.c2s_next;
        if let Some(st) = &hello.exit_status {
            meta.state = SessionStateV2::Exited;
            meta.exit_status = Some(st.clone());
        }
        let adopted_incarnation = hello
            .host_incarnation
            .unwrap_or_else(|| uuid::Uuid::from_bytes(desc.sid.0));
        let adopted_caps = assess_adopted_persistence_caps(&hello);
        let entry = SessionEntry {
            sid: desc.sid,
            host_incarnation: adopted_incarnation,
            endpoint: endpoint.clone(),
            descriptor: desc,
            descriptor_json: hello.descriptor_json,
            seal: hello.seal,
            persist: hello.persist,
            persistence_caps: adopted_caps,
            host_supports_resize_px,
            host_supports_v2,
            scope_unit: hello.scope_unit,
            job_name: hello.job_name,
            child_pid: hello.child_pid,
            attached: false,
            attach_gen: 0,
            last_detached_ms: now,
            revoking: false,
            failed_revoke: false,
            meta: meta.clone(),
        };
        let sid = entry.sid;
        surviving_hosts.insert(sid, adopted_incarnation);
        reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .insert(sid, entry);
        catalog_ops::persist_meta(&meta);
        start_keepalive_monitor(sid, endpoint);
        adopted += 1;
    }

    // Reconcile persisted `NodeResourceBroker` reservations against surviving adopted
    // hosts (releasing reservations for dead hosts and admitting any surviving hosts
    // missing from a fresh ledger) (`P1 #5`).
    let adopted_uuids: std::collections::HashSet<uuid::Uuid> = surviving_hosts
        .keys()
        .map(|sid| uuid::Uuid::from_bytes(sid.0))
        .collect();
    let broker = resource_broker();
    let _reconcile_report = broker.reconcile_adopted_sessions(&adopted_uuids);
    let _ = broker.scan_existing_recordings_dir(&recordings_dir_for(&base_dir));
    let default_vt = broker.envelope().max_vt_memory_per_session.min(512 * 1024) as u64;
    let default_sb = (DEFAULT_RING_BYTES as u64).min(broker.envelope().aggregate_scrollback_bytes);
    for session_uuid in &adopted_uuids {
        let _ = broker.admit_session(*session_uuid, default_vt, default_sb);
    }

    // Reconcile unresolved `OPENING` WAL entries against surviving adopted `pty-host`
    // processes by `preassigned_session_id` and prune expired records atomically!
    if let Ok(wal) = open_session_wal() {
        let _ = wal.reconcile_opening_against_adopted(&surviving_hosts, now);
        let _ = wal.prune_expired(now);
    }

    if adopted > 0 {
        info!(
            adopted,
            "ssh-persist: adopted surviving detached SSH PTY sessions"
        );
    }
    adopted
}

#[cfg(not(feature = "ssh-server"))]
pub async fn adopt_all<F>(_gate_allows: F) -> usize
where
    F: Fn(&mut ()) -> Result<(), String>,
{
    0
}

/// Notify every surviving PTY host that the daemon is about to restart/update
/// (bounded at 300 ms). Hosts immediately emit `Notice::TargetRestarting` to
/// attached clients and start their 10-minute fail-closed orphan timer.
pub async fn announce_restart(reason: &str, eta_ms: u64, to_version: Option<String>) {
    let pending_ver = PENDING_UPDATE_VERSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let effective_ver = to_version.or(pending_ver);
    let effective_reason = if effective_ver.is_some() {
        "update"
    } else {
        reason
    };
    let effective_eta = if effective_ver.is_some() {
        eta_ms.max(8_000)
    } else {
        eta_ms
    };
    #[cfg(feature = "ssh-server")]
    {
        let entries: Vec<SessionEntry> = reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .values()
            .cloned()
            .collect();
        if entries.is_empty() {
            return;
        }
        let futs = entries.into_iter().map(|entry| {
            let reason = effective_reason.to_string();
            let to_version = effective_ver.clone();
            async move {
                if let Ok(mut stream) =
                    connect_host_once(&entry.endpoint, Duration::from_millis(200)).await
                {
                    let _ = read_host_hello(&mut stream, Duration::from_millis(120)).await;
                    let _ = IpcFrame::DaemonDetaching(DaemonDetachingFrame {
                        eta_ms: effective_eta,
                        reason,
                        to_version,
                    })
                    .write_to(&mut stream)
                    .await;
                }
            }
        });
        let _ =
            tokio::time::timeout(Duration::from_millis(300), futures::future::join_all(futs)).await;
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = (effective_reason, effective_eta, effective_ver);
    }
}

/// Explicitly terminate every persistent session matching `pred`.
/// Used for org leave, `rc:goodbye`, `drop_runtime_slot`, `rc:ssh.revoke`, etc.
/// Marks matching entries `revoking = true` immediately (blocking new attaches),
/// waits for confirmed termination, and ONLY removes entries and increments the
/// returned killed count when termination is positively confirmed.
/// Spawn a bounded background reaper for an unconfirmed host (cancelled spawn
/// or adoption rejection) covering both initial socket-bind latency and the
/// 15s `AwaitingSpawn` `.nochild` timeout. Serializes cleanly with any explicit
/// revocation via `reg().terminate_locks[sid]`.
#[cfg(feature = "ssh-server")]
fn spawn_background_terminate_retry(entry: SessionEntry) {
    let sid = entry.sid;
    {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if !g.terminate_retries_in_flight.insert(sid) {
            return;
        }
    }
    struct RetryFlightGuard(SessionId);
    impl Drop for RetryFlightGuard {
        fn drop(&mut self) {
            reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .terminate_retries_in_flight
                .remove(&self.0);
        }
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let _guard = RetryFlightGuard(sid);
            let mut delay = Duration::from_millis(250);
            loop {
                tokio::time::sleep(delay).await;
                let still_present = reg()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .get(&sid)
                    .cloned();
                let Some(cur) = still_present else {
                    break;
                };
                if terminate_entry(&cur, TerminateReason::Revoked).await.is_ok() {
                    break;
                }
                delay = (delay * 2).min(Duration::from_secs(15));
            }
        });
    } else {
        reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminate_retries_in_flight
            .remove(&sid);
    }
}

#[cfg(feature = "ssh-server")]
pub async fn terminate_where<F>(pred: F, reason: TerminateReason) -> usize
where
    F: Fn(&SessionDescriptor) -> bool,
{
    let (targets, pending_waiters): (
        Vec<SessionEntry>,
        Vec<(
            SessionId,
            std::sync::Arc<std::sync::atomic::AtomicBool>,
            std::sync::Arc<tokio::sync::Notify>,
        )>,
    ) = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for e in g.sessions.values_mut() {
            // Also include unauthenticated adoption placeholders (`org_id == ""`,
            // `failed_revoke == true`) in every revocation sweep so a surviving
            // host whose hello/seal failed can never evade org-scoped revocation!
            if pred(&e.descriptor) || (e.failed_revoke && e.descriptor.org_id.is_empty()) {
                e.revoking = true;
                out.push(e.clone());
            }
        }
        let mut pending = Vec::new();
        for (sid, p) in g.pending_spawns.iter_mut() {
            if pred(&p.descriptor) {
                p.revoked = Some(reason);
                pending.push((*sid, p.finished.clone(), p.done.clone()));
            }
        }
        (out, pending)
    };
    let mut killed = 0usize;
    for entry in targets {
        match terminate_entry(&entry, reason).await {
            Ok(()) => killed += 1,
            Err(err) => {
                warn!(
                    sid = %entry.sid.short_hex(),
                    %err,
                    "ssh-persist: termination not confirmed; keeping entry revoking for retry"
                );
            }
        }
    }
    for (sid, finished, notify) in pending_waiters {
        let notified = notify.notified();
        if !finished.load(std::sync::atomic::Ordering::Acquire) {
            let _ = tokio::time::timeout(Duration::from_secs(15), notified).await;
        }
        let maybe_failed = reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(&sid)
            .cloned();
        if let Some(entry) = maybe_failed {
            if terminate_entry(&entry, reason).await.is_ok() {
                killed += 1;
            }
        }
    }
    killed
}

/// Terminate all persistent sessions for a specific tenant/org.
pub async fn terminate_org(org_id: &str, reason: TerminateReason) -> usize {
    #[cfg(feature = "ssh-server")]
    {
        terminate_where(|d| d.org_id == org_id, reason).await
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = (org_id, reason);
        0
    }
}

/// Terminate a single persistent session scoped to `org_id` (used by `rc:ssh.revoke`).
pub async fn terminate_session_in_org(
    org_id: &str,
    sid_hex: &str,
    reason: TerminateReason,
) -> usize {
    #[cfg(feature = "ssh-server")]
    {
        let raw = sid_hex.trim();
        let q = raw.to_ascii_lowercase();
        terminate_where(
            |d| {
                d.org_id == org_id
                    && (d.sid.to_hex() == q
                        || d.grant_id
                            .as_deref()
                            .is_some_and(|g| g.eq_ignore_ascii_case(raw)))
            },
            reason,
        )
        .await
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = (org_id, sid_hex, reason);
        0
    }
}

/// Terminate by grant IDs, principal, or all (used by `ServerMsg::SshRevoke`).
pub async fn terminate_by_revoke(
    org_id: &str,
    grant_ids: Option<&[String]>,
    principal: Option<&str>,
    all: bool,
) -> usize {
    #[cfg(feature = "ssh-server")]
    {
        terminate_where(
            |d| {
                if d.org_id != org_id {
                    return false;
                }
                if all {
                    return true;
                }
                if let Some(p) = principal
                    && d.principal == p
                {
                    return true;
                }
                if let Some(ids) = grant_ids
                    && let Some(gid) = &d.grant_id
                    && ids.iter().any(|x| x == gid)
                {
                    return true;
                }
                false
            },
            TerminateReason::Revoked,
        )
        .await
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = (org_id, grant_ids, principal, all);
        0
    }
}

/// Terminate a single persistent session by full hex ID or unique prefix
/// (used by `meshharbord ssh-sessions kill <sid>`).
pub async fn kill_session(sid_or_prefix: &str) -> Result<bool, String> {
    #[cfg(feature = "ssh-server")]
    {
        let q = sid_or_prefix.trim().to_ascii_lowercase();
        let matched: Vec<SessionEntry> = {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for e in g.sessions.values_mut() {
                if e.sid.to_hex().starts_with(&q) {
                    out.push(e.clone());
                }
            }
            if out.len() == 1
                && let Some(e) = g.sessions.get_mut(&out[0].sid)
            {
                e.revoking = true;
            }
            out
        };
        if matched.is_empty() {
            return Ok(false);
        }
        if matched.len() > 1 {
            return Err(format!(
                "ambiguous session prefix `{q}` matches {} sessions",
                matched.len()
            ));
        }
        terminate_entry(&matched[0], TerminateReason::UserCancelled).await?;
        Ok(true)
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = sid_or_prefix;
        Ok(false)
    }
}

/// Terminate ALL persistent sessions and optionally rotate `ssh-resume.key`
/// (called by `CloseAccess`, uninstall, and `meshharbord ssh-sessions kill-all`).
pub async fn terminate_all(reason: TerminateReason, rotate_key: bool) -> Result<usize, String> {
    #[cfg(feature = "ssh-server")]
    {
        let (targets, pending_waiters): (
            Vec<SessionEntry>,
            Vec<(
                SessionId,
                std::sync::Arc<std::sync::atomic::AtomicBool>,
                std::sync::Arc<tokio::sync::Notify>,
            )>,
        ) = {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for e in g.sessions.values_mut() {
                e.revoking = true;
                out.push(e.clone());
            }
            let mut pending = Vec::new();
            for (sid, p) in g.pending_spawns.iter_mut() {
                p.revoked = Some(reason);
                pending.push((*sid, p.finished.clone(), p.done.clone()));
            }
            (out, pending)
        };
        let mut killed = 0usize;
        let mut first_err: Option<String> = None;
        for entry in targets {
            match terminate_entry(&entry, reason).await {
                Ok(()) => killed += 1,
                Err(e) => {
                    warn!(sid = %entry.sid.short_hex(), %e, "ssh-persist: terminate_all failed on session");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        for (sid, finished, notify) in pending_waiters {
            let notified = notify.notified();
            if !finished.load(std::sync::atomic::Ordering::Acquire)
                && tokio::time::timeout(Duration::from_secs(15), notified)
                    .await
                    .is_err()
            {
                if first_err.is_none() {
                    first_err = Some(format!(
                        "timed out waiting for revoked in-flight SSH spawn {}",
                        sid.to_hex()
                    ));
                }
                continue;
            }
            let maybe_failed = reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(&sid)
                .cloned();
            if let Some(entry) = maybe_failed {
                match terminate_entry(&entry, reason).await {
                    Ok(()) => killed += 1,
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        }
        if rotate_key {
            let _rot_guard = key_rotate_lock().lock().await;
            let dir = state_dir();
            let new_key = MasterKey::generate();
            // Persist FIRST under the rotation mutex so concurrent rotations
            // can never invert disk-write vs in-memory key installation.
            new_key
                .save_atomic(&dir.join("ssh-resume.key"))
                .map_err(|e| format!("persist rotated ssh-resume.key: {e}"))?;
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            g.master = Some(new_key);
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(killed)
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = (reason, rotate_key);
        Ok(0)
    }
}

/// Private reap-confirmation marker written by `ssh-pty-host` ONLY after its
/// child PTY process group has been positively reaped by `waitpid`/job wait.
#[cfg(feature = "ssh-server")]
pub(crate) fn reaped_marker_path(endpoint: &str, sid: &SessionId) -> PathBuf {
    #[cfg(unix)]
    {
        let _ = sid;
        Path::new(endpoint).with_extension("reaped")
    }
    #[cfg(windows)]
    {
        let _ = endpoint;
        sessions_dir_for(&state_dir()).join(format!("{}.reaped", sid.to_hex()))
    }
}

/// Distinct marker written by `ssh-pty-host` ONLY when it exited cleanly
/// without EVER spawning a child PTY (e.g. spawn future cancelled before
/// `IpcFrame::Spawn` arrived), allowing subsequent revokes to confirm zero
/// child exists and reclaim the admission slot.
#[cfg(feature = "ssh-server")]
pub(crate) fn nochild_marker_path(endpoint: &str, sid: &SessionId) -> PathBuf {
    #[cfg(unix)]
    {
        let _ = sid;
        Path::new(endpoint).with_extension("nochild")
    }
    #[cfg(windows)]
    {
        let _ = endpoint;
        sessions_dir_for(&state_dir()).join(format!("{}.nochild", sid.to_hex()))
    }
}

#[cfg(feature = "ssh-server")]
async fn terminate_entry(entry: &SessionEntry, reason: TerminateReason) -> Result<(), String> {
    let endpoint = endpoint_for(&state_dir(), &entry.sid);
    let reaped_marker = reaped_marker_path(&endpoint, &entry.sid);
    let nochild_marker = nochild_marker_path(&endpoint, &entry.sid);
    let reason_wire = match reason {
        TerminateReason::Expired => RefuseReason::Expired,
        _ => RefuseReason::Revoked {
            detail: format!("{reason:?}"),
        },
    };
    // Serialize concurrent termination attempts for the SAME session so a
    // second revoke waits for the first instead of observing an intermediate
    // socket state, and keep the entry in `reg().sessions` until termination
    // is POSITIVELY confirmed.
    let term_lock = {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.sessions.get_mut(&entry.sid) {
            e.revoking = true;
        }
        if let Some(tok) = g.keepalives.remove(&entry.sid) {
            tok.cancel();
        }
        g.terminate_locks
            .entry(entry.sid)
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _term_guard = term_lock.lock().await;
    {
        let g = reg().lock().unwrap_or_else(|e| e.into_inner());
        if !g.sessions.contains_key(&entry.sid) && g.confirmed_dead.contains(&entry.sid) {
            // An earlier serialized revoke or confirmed reap already proved termination.
            return Ok(());
        }
    }

    let mut host_confirmed_gone = false;
    match connect_host_once_io(&endpoint, Duration::from_secs(1)).await {
        Ok(mut stream) => {
            let _ = read_host_hello(&mut stream, Duration::from_millis(500)).await;
            if send_terminate(&mut stream, reason, 1500).await.is_ok() {
                // Wait for POSITIVE `WireFrame::Exited` confirmation emitted by
                // `ssh-pty-host` ONLY after its child PTY process group has been
                // reaped (and while its listener is still bound!).
                host_confirmed_gone =
                    wait_terminate_confirmed(&mut stream, Duration::from_secs(12)).await;
            }
        }
        Err(kind)
            if matches!(
                kind,
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            // NEVER treat a missing/refused socket alone as proof that the child
            // PTY exited. Accept it ONLY when `<sid>.reaped` (written strictly
            // AFTER `pty_task` confirms `waitpid` reap) is present for an
            // unscoped session, or when `stop_os_handle` confirms systemd
            // `"inactive"` below for a scoped session!
            if entry.scope_unit.is_none()
                && (reaped_marker.is_file()
                    || (entry.child_pid.is_none() && nochild_marker.is_file()))
            {
                host_confirmed_gone = true;
            }
        }
        Err(_) => {
            // Inconclusive / transient connect failure — verify via stop_os_handle.
        }
    }
    let os_confirmed = stop_os_handle(entry.scope_unit.clone(), entry.job_name.clone()).await;
    // For systemd-scoped sessions, `os_confirmed` (`systemctl show` terminal
    // state) is authoritative over the entire cgroup — never let an IPC `Exited`
    // alone override a failed scope check!
    if entry.scope_unit.is_some() {
        host_confirmed_gone = os_confirmed;
    } else if os_confirmed {
        host_confirmed_gone = true;
    } else if !host_confirmed_gone
        && (reaped_marker.is_file() || (entry.child_pid.is_none() && nochild_marker.is_file()))
    {
        host_confirmed_gone = true;
    }

    if !host_confirmed_gone {
        let retry_entry = {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            g.sessions.get_mut(&entry.sid).map(|cur| {
                cur.failed_revoke = true;
                cur.clone()
            })
        };
        // Ensure a failed revocation NEVER loses its cleanup owner after
        // keepalive cancellation (`Codex R5 #4`).
        if let Some(cur) = retry_entry {
            spawn_background_terminate_retry(cur);
        }
        return Err(format!(
            "SSH session {} host did not confirm child termination",
            entry.sid.to_hex()
        ));
    }

    remove_entry_with_reason(entry, reason_wire);
    {
        let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
        g.terminate_locks.remove(&entry.sid);
    }

    let _ = std::fs::remove_file(&reaped_marker);
    let _ = std::fs::remove_file(&nochild_marker);
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&endpoint);
    }
    #[cfg(windows)]
    {
        let marker = sessions_dir_for(&state_dir()).join(format!("{}.pipe", entry.sid.to_hex()));
        let _ = std::fs::remove_file(marker);
    }
    Ok(())
}

/// Wait for POSITIVE `IpcFrame::Wire(WireFrame::Exited(_))` confirmation sent
/// by `ssh-pty-host` right after reaping its child process group. Never treats
/// an arbitrary socket I/O error as confirmation.
#[cfg(feature = "ssh-server")]
async fn wait_terminate_confirmed(stream: &mut HostIpcStream, budget: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + budget;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, IpcFrame::read_from(stream)).await {
            Ok(Ok(Some(IpcFrame::Wire(
                meshharbor_node_core::pty_resume::frame::WireFrame::Exited(_),
            )))) => {
                return true;
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return false,
        }
    }
    false
}

#[cfg(feature = "ssh-server")]
async fn send_terminate(
    stream: &mut HostIpcStream,
    reason: TerminateReason,
    grace_ms: u32,
) -> Result<(), String> {
    IpcFrame::Terminate(TerminateFrame { reason, grace_ms })
        .write_to(stream)
        .await
        .map_err(|e| format!("send 0x00 Terminate: {e}"))
}

#[cfg(feature = "ssh-server")]
pub(crate) fn host_hello_supports_resize_px(hello: &HostHelloFrame) -> bool {
    hello.ipc_max >= 2
}

#[cfg(feature = "ssh-server")]
async fn read_host_hello(
    stream: &mut HostIpcStream,
    timeout: Duration,
) -> Result<HostHelloFrame, String> {
    match tokio::time::timeout(timeout, IpcFrame::read_from(stream))
        .await
        .map_err(|_| "timed out reading HostHello".to_string())?
        .map_err(|e| format!("read HostHello: {e}"))?
    {
        Some(IpcFrame::HostHello(h)) => Ok(h),
        other => Err(format!("expected HostHello, got {other:?}")),
    }
}

#[cfg(feature = "ssh-server")]
async fn connect_host_once_io(
    endpoint: &str,
    timeout: Duration,
) -> Result<HostIpcStream, std::io::ErrorKind> {
    #[cfg(unix)]
    {
        tokio::time::timeout(timeout, tokio::net::UnixStream::connect(endpoint))
            .await
            .map_err(|_| std::io::ErrorKind::TimedOut)?
            .map_err(|e| e.kind())
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match ClientOptions::new().open(endpoint) {
                Ok(c) => return Ok(c),
                Err(e) if std::time::Instant::now() < deadline => {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        return Err(e.kind());
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(e.kind()),
            }
        }
    }
}

#[cfg(feature = "ssh-server")]
async fn connect_host_once(endpoint: &str, timeout: Duration) -> Result<HostIpcStream, String> {
    connect_host_once_io(endpoint, timeout)
        .await
        .map_err(|k| format!("connect {endpoint}: {k:?}"))
}

#[cfg(feature = "ssh-server")]
async fn connect_host_with_retry(
    endpoint: &str,
    budget: Duration,
) -> Result<HostIpcStream, String> {
    let deadline = std::time::Instant::now() + budget;
    let mut last_err = String::from("host did not bind ipc");
    while std::time::Instant::now() < deadline {
        match connect_host_once(endpoint, Duration::from_millis(250)).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                last_err = e;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    Err(last_err)
}

#[cfg(feature = "ssh-server")]
fn planned_scope_unit(sid: &SessionId) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/run/systemd/system").exists()
            && !Path::new("/.dockerenv").exists()
            && !Path::new("/run/.containerenv").exists()
            && find_systemd_run().is_some()
        {
            return Some(format!("meshharbor-ssh-{}.scope", sid.short_hex()));
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sid;
        None
    }
}

#[cfg(feature = "ssh-server")]
fn planned_job_name(sid: &SessionId) -> Option<String> {
    #[cfg(windows)]
    {
        let prefix = if crate::win_identity::process_is_local_system() {
            "Global"
        } else {
            "Local"
        };
        Some(format!(r"{prefix}\MeshHarbor.ssh.{}", sid.short_hex()))
    }
    #[cfg(not(windows))]
    {
        let _ = sid;
        None
    }
}

#[cfg(all(target_os = "linux", feature = "ssh-server"))]
fn find_systemd_run() -> Option<&'static str> {
    ["/usr/bin/systemd-run", "/bin/systemd-run"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}

#[cfg(all(target_os = "linux", feature = "ssh-server"))]
fn is_systemd_unit_confirmed_inactive_blocking(unit: &str) -> bool {
    let is_user = unsafe { libc::geteuid() } != 0;
    let mut check = std::process::Command::new("systemctl");
    if is_user {
        check.arg("--user");
    }
    match check
        .args(["show", "-p", "ActiveState", "-p", "SubState", unit])
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            let Ok(stdout) = std::str::from_utf8(&out.stdout) else {
                return false;
            };
            let mut active_state: Option<&str> = None;
            let mut sub_state: Option<&str> = None;
            for line in stdout.lines() {
                if let Some(v) = line.strip_prefix("ActiveState=") {
                    active_state = Some(v.trim());
                } else if let Some(v) = line.strip_prefix("SubState=") {
                    sub_state = Some(v.trim());
                }
            }
            matches!(active_state, Some("inactive" | "failed"))
                && matches!(sub_state, Some("dead" | "failed"))
        }
        _ => false,
    }
}

/// Read-only probe returning `true` ONLY when systemd positively confirms the
/// scope unit has already reached a terminal stopped state (`ActiveState` in
/// `{"inactive", "failed"}` AND `SubState` in `{"dead", "failed"}`). NEVER
/// kills or disrupts a live scope (safe for attach & keepalive probes!).
#[cfg(feature = "ssh-server")]
async fn is_os_scope_confirmed_inactive(scope_unit: Option<String>) -> bool {
    #[cfg(target_os = "linux")]
    if let Some(unit) = scope_unit {
        return tokio::task::spawn_blocking(move || {
            is_systemd_unit_confirmed_inactive_blocking(&unit)
        })
        .await
        .unwrap_or(false);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = scope_unit;
    }
    false
}

/// Explicit OS-level unit teardown (Linux systemd scope). Sends `SIGKILL` to
/// the scope cgroup and returns `true` ONLY when systemd positively confirms
/// via `systemctl show` (exit 0) that the scope unit reached a terminal stopped
/// state (`ActiveState` in `{"inactive", "failed"}` AND `SubState` in
/// `{"dead", "failed"}`).
#[cfg(feature = "ssh-server")]
async fn stop_os_handle(scope_unit: Option<String>, job_name: Option<String>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = job_name;
        if let Some(unit) = scope_unit {
            return tokio::task::spawn_blocking(move || {
                let is_user = unsafe { libc::geteuid() } != 0;
                let mut kill_cmd = std::process::Command::new("systemctl");
                if is_user {
                    kill_cmd.arg("--user");
                }
                let kill_ok = kill_cmd
                    .args(["kill", "-s", "KILL", &unit])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
                if !kill_ok {
                    return is_systemd_unit_confirmed_inactive_blocking(&unit);
                }
                // Wait up to 3s for systemd to positively report the unit dead.
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while std::time::Instant::now() < deadline {
                    if is_systemd_unit_confirmed_inactive_blocking(&unit) {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                false
            })
            .await
            .unwrap_or(false);
        }
    }
    #[cfg(windows)]
    {
        let _ = scope_unit;
        if let Some(job) = job_name {
            return crate::pty::PtyProcess::stop_named_job(&job)
                .await
                .unwrap_or(false);
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (scope_unit, job_name);
    }
    false
}

#[cfg(feature = "ssh-server")]
fn write_private_json<T: Serialize>(path: &Path, val: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(val).map_err(std::io::Error::other)?;
    write_private_file(path, &bytes)
}

/// Reset the in-memory registry (simulating a daemon restart without killing
/// detached `ssh-pty-host` processes). Used only by integration tests.
#[cfg(feature = "ssh-server")]
#[doc(hidden)]
pub fn reset_in_memory_registry_for_restart_simulation() {
    let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
    for (_, tok) in g.keepalives.drain() {
        tok.cancel();
    }
    g.sessions.clear();
    g.open_requests.clear();
    g.tombstones.clear();
    g.master = None;
}

#[cfg(all(test, feature = "ssh-server"))]
type TestHostSpawnerFn = Box<dyn Fn(&Path, &Path) -> Result<bool, String> + Send + Sync>;

#[cfg(all(test, feature = "ssh-server"))]
static TEST_HOST_SPAWNER: std::sync::Mutex<Option<TestHostSpawnerFn>> =
    std::sync::Mutex::new(None);

#[cfg(feature = "ssh-server")]
#[derive(Debug, Clone, Default)]
struct DetachedHostSpawnOutcome {
    used_systemd_run: bool,
    windows_breakaway_ok: Option<bool>,
    windows_staging_fallback: bool,
    spawned_pid: Option<u32>,
}

#[cfg(feature = "ssh-server")]
fn assess_adopted_persistence_caps(
    hello: &HostHelloFrame,
) -> meshharbor_node_core::session::PersistenceCapabilities {
    #[cfg(target_os = "linux")]
    {
        if let Some(pid) = hello.host_pid {
            return survival::probe_linux_live_survival(hello.scope_unit.clone(), Some(pid), true);
        }
        fallback_persistence_caps(&hello.persist)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = hello;
        survival::probe_macos_live_survival(true)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        fallback_persistence_caps(&hello.persist)
    }
}

#[cfg(feature = "ssh-server")]
fn assess_spawned_persistence_caps(
    hello: &HostHelloFrame,
    spawn: &DetachedHostSpawnOutcome,
    child_pid: Option<u32>,
) -> meshharbor_node_core::session::PersistenceCapabilities {
    #[cfg(target_os = "linux")]
    {
        let _ = child_pid;
        // Pass the ACTUAL spawned/reported `ssh-pty-host` PID so Linux cgroup probing
        // verifies the detached host process rather than substituting the daemon (`P2 #6`).
        let host_pid = hello.host_pid.or(spawn.spawned_pid);
        survival::probe_linux_live_survival(hello.scope_unit.clone(), host_pid, true)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (hello, spawn, child_pid);
        survival::probe_macos_live_survival(true)
    }
    #[cfg(windows)]
    {
        let _ = (hello, child_pid);
        let breakaway_ok = spawn.windows_breakaway_ok.unwrap_or(false);
        let escape = match spawn.spawned_pid {
            Some(pid) => survival::probe_windows_parent_job_escape(pid, breakaway_ok),
            None => survival::WindowsParentJobEscape::Unverified,
        };
        let (is_local_system, win_session_id) = survival::probe_windows_token_session();
        survival::assess_windows_survival(&survival::WindowsSurvivalInputs {
            parent_job_escape: escape,
            breakaway_flag_succeeded: breakaway_ok,
            staging_fallback_used: spawn.windows_staging_fallback,
            ipc_ready: true,
            is_local_system,
            win_session_id,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (spawn, child_pid);
        fallback_persistence_caps(&hello.persist)
    }
}

/// Launch `meshharbord ssh-pty-host --meta-file <meta_path>` outside the
/// daemon's restart/update kill domain.
#[cfg(feature = "ssh-server")]
fn spawn_detached_host(
    base_dir: &Path,
    meta_path: &Path,
    scope_unit: Option<&str>,
) -> Result<DetachedHostSpawnOutcome, String> {
    #[cfg(test)]
    if let Some(spawner) = TEST_HOST_SPAWNER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
    {
        return spawner(base_dir, meta_path).map(|used_systemd_run| DetachedHostSpawnOutcome {
            used_systemd_run,
            ..Default::default()
        });
    }
    let exe = if cfg!(debug_assertions)
        && let Ok(override_bin) = std::env::var("MESHHARBORD_SSH_PTY_HOST_BIN")
        && !override_bin.trim().is_empty()
    {
        PathBuf::from(override_bin.trim())
    } else {
        std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?
    };

    #[cfg(target_os = "linux")]
    {
        let _ = base_dir;
        if let Some(unit) = scope_unit
            && let Some(srun) = find_systemd_run()
        {
            let mut cmd = std::process::Command::new(srun);
            if unsafe { libc::geteuid() } != 0 {
                cmd.arg("--user");
            }
            cmd.args(["--scope", "--collect", &format!("--unit={unit}"), "--"])
                .arg(&exe)
                .arg(crate::ssh_pty_host::SUBCOMMAND)
                .arg("--meta-file")
                .arg(meta_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            match cmd.spawn() {
                Ok(mut child) => {
                    let pid = child.id();
                    // Reap launcher child in background so it never sits as a zombie.
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                    return Ok(DetachedHostSpawnOutcome {
                        used_systemd_run: true,
                        spawned_pid: Some(pid),
                        ..Default::default()
                    });
                }
                Err(e) => {
                    debug!(%e, "ssh-persist: systemd-run --scope failed; falling back to setsid");
                }
            }
        }
        // Fallback for non-systemd Linux, WSL, containers, or tests.
        let pid = spawn_unix_setsid(&exe, meta_path)?;
        Ok(DetachedHostSpawnOutcome {
            used_systemd_run: false,
            spawned_pid: Some(pid),
            ..Default::default()
        })
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (base_dir, scope_unit);
        let pid = spawn_unix_setsid(&exe, meta_path)?;
        Ok(DetachedHostSpawnOutcome {
            used_systemd_run: false,
            spawned_pid: Some(pid),
            ..Default::default()
        })
    }

    #[cfg(windows)]
    {
        let _ = scope_unit;
        use std::os::windows::process::CommandExt;
        // Stage binary outside MSI install dir so Restart Manager never terminates it.
        // Track fallback honestly so `survives_package_upgrade` is marked `Degraded`!
        let (staged, windows_staging_fallback) = match stage_windows_host_binary(base_dir, &exe) {
            Ok(path) => (path, false),
            Err(e) => {
                warn!(%e, "ssh-persist: Windows host binary staging failed; falling back to install binary (upgrade survival degraded)");
                (exe, true)
            }
        };
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let try_flags = |flags: u32, breakaway_degraded: bool| {
            let mut cmd = std::process::Command::new(&staged);
            cmd.arg(crate::ssh_pty_host::SUBCOMMAND)
                .arg("--meta-file")
                .arg(meta_path);
            if breakaway_degraded {
                cmd.arg("--breakaway-degraded");
            }
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(flags)
                .spawn()
        };
        // Try job breakaway FIRST; if Windows forbids breakaway, pass
        // `--breakaway-degraded` so the host reports `SurvivesNetworkOnly` honestly!
        match try_flags(
            DETACHED_PROCESS
                | CREATE_NEW_PROCESS_GROUP
                | CREATE_BREAKAWAY_FROM_JOB
                | CREATE_NO_WINDOW,
            false,
        ) {
            Ok(child) => Ok(DetachedHostSpawnOutcome {
                used_systemd_run: false,
                windows_breakaway_ok: Some(true),
                windows_staging_fallback,
                spawned_pid: Some(child.id()),
            }),
            Err(_) => try_flags(
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                true,
            )
            .map(|child| DetachedHostSpawnOutcome {
                used_systemd_run: false,
                windows_breakaway_ok: Some(false),
                windows_staging_fallback,
                spawned_pid: Some(child.id()),
            })
            .map_err(|e| format!("CreateProcess ssh-pty-host: {e}")),
        }
    }
}

#[cfg(all(unix, feature = "ssh-server"))]
fn spawn_unix_setsid(exe: &Path, meta_path: &Path) -> Result<u32, String> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg(crate::ssh_pty_host::SUBCOMMAND)
        .arg("--meta-file")
        .arg(meta_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: `setsid` is async-signal-safe with zero heap allocations.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn setsid ssh-pty-host: {e}"))?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

#[cfg(all(windows, feature = "ssh-server"))]
fn stage_windows_host_binary(base_dir: &Path, exe: &Path) -> std::io::Result<PathBuf> {
    let hosts_dir = base_dir
        .join("session-hosts")
        .join(env!("CARGO_PKG_VERSION"));
    std::fs::create_dir_all(&hosts_dir)?;
    let dst = hosts_dir.join("meshharbord-session-host.exe");
    let need_copy = match (std::fs::metadata(exe), std::fs::metadata(&dst)) {
        (Ok(src_m), Ok(dst_m)) => src_m.len() != dst_m.len(),
        _ => true,
    };
    if need_copy {
        let tmp = hosts_dir.join(format!("stage-{}.tmp", std::process::id()));
        std::fs::copy(exe, &tmp)?;
        let _ = std::fs::rename(&tmp, &dst).or_else(|_| std::fs::copy(&tmp, &dst).map(|_| ()));
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(dst)
}

#[cfg(all(test, unix, feature = "ssh-server"))]
mod tests {
    use super::*;
    use meshharbor_node_core::pty_resume::{
        DEFAULT_RING_BYTES, ExitStatusInfo, RunAsDescriptor, STREAM_STDIN, STREAM_STDOUT,
        SessionMode,
        frame::WireFrame,
        proof::{compute_client_proof, derive_resume_secret, seal_descriptor},
    };
    use tokio::sync::Mutex as AsyncMutex;

    /// Serialize real-PTY registry tests because `REGISTRY` is process-global.
    pub(super) static SSH_PERSIST_TEST_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

    fn make_test_descriptor(org_id: &str, client_key_fp: &str, deadline_offset_ms: u64) -> SessionDescriptor {
        let now = now_unix_ms();
        SessionDescriptor {
            sid: SessionId::generate(),
            org_id: org_id.to_string(),
            agent_id: "69f000000000000000000001".to_string(),
            principal: "tester@example.com".to_string(),
            grant_id: Some(format!("grant-{}", SessionId::generate().short_hex())),
            client_key_fp: client_key_fp.to_string(),
            host_key_fp: "SHA256:host-fp".to_string(),
            run_as: RunAsDescriptor::Daemon,
            mode: SessionMode::Pty,
            cmd_digest: None,
            created_ms: now,
            deadline_ms: now.saturating_add(deadline_offset_ms),
            detach_ttl_ms: 300_000,
            orphan_ttl_ms: 300_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: compute_live_policy_digest(false),
            epoch: 1,
        }
    }

    /// Spawn a real `ssh_pty_host` over a real Unix domain socket inside this
    /// test runtime, issue `Spawn`, register it in `ssh_persist`, and arm its
    /// keepalive monitor — exercising the real IPC protocol, PTY, ByteRing,
    /// `verify_and_attach`, `adopt_all`, and termination paths without needing
    /// an external installed binary.
    async fn start_real_pty_host_session(
        desc: SessionDescriptor,
        command: Option<String>,
    ) -> (SessionEntry, Zeroizing<[u8; 32]>, HostIpcStream, tokio::task::JoinHandle<Result<(), String>>) {
        let master = master_key().expect("master_key");
        let base_dir = state_dir();
        let sessions_dir = sessions_dir_for(&base_dir);
        let sid = desc.sid;
        let descriptor_json = serde_json::to_vec(&desc).unwrap();
        let seal = seal_descriptor(&master, &descriptor_json);
        let resume_secret = derive_resume_secret(&master, &sid, &descriptor_json);
        let endpoint = endpoint_for(&base_dir, &sid);

        let meta = HostBootstrapMeta {
            endpoint: endpoint.clone(),
            descriptor_json: descriptor_json.clone(),
            seal,
            scope_unit: None,
            job_name: None,
            allowed_uid: Some(unsafe { libc::geteuid() }),
            allowed_sid: None,
            resume_secret: Some(*resume_secret),
            sessions_dir: Some(sessions_dir),
            v2_ttl: None,
            v2_expires_at_ms: None,
            windows_breakaway_ok: None,
            host_incarnation: None,
            windows_staging_fallback: None,
            record_opt_out: false,
            recording_dir: None,
            local_recording_blob_budget_bytes: 0,
            recording_session_cap_bytes: None,
        };
        let host_task = tokio::spawn(crate::ssh_pty_host::run_host_for_test(meta));

        let mut stream = connect_host_with_retry(&endpoint, Duration::from_secs(3))
            .await
            .expect("connect to real ssh-pty-host UDS");
        let hello = read_host_hello(&mut stream, Duration::from_secs(2))
            .await
            .expect("read HostHello");

        let spec = SpawnSpec {
            mode: SessionMode::Pty,
            command,
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            run_as: RunAsDescriptor::Daemon,
            env: Vec::new(),
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        IpcFrame::Spawn(spec).write_to(&mut stream).await.unwrap();
        let child_pid = match tokio::time::timeout(Duration::from_secs(5), IpcFrame::read_from(&mut stream))
            .await
            .unwrap()
            .unwrap()
        {
            Some(IpcFrame::Spawned(s)) => Some(s.child_pid),
            other => panic!("expected Spawned, got {other:?}"),
        };

        let host_supports_resize_px = host_hello_supports_resize_px(&hello);
        let host_supports_v2 = hello.ipc_max >= HOST_IPC_MAX_V2;
        let meta = catalog_ops::build_session_metadata(
            &desc,
            &hello.persist,
            true,
            DEFAULT_RING_BYTES as u32,
            &SpawnV2Options::default(),
            None,
        );
        let entry = SessionEntry {
            sid,
            host_incarnation: hello
                .host_incarnation
                .unwrap_or_else(|| uuid::Uuid::from_bytes(sid.0)),
            endpoint: endpoint.clone(),
            descriptor: desc,
            descriptor_json,
            seal,
            persist: hello.persist.clone(),
            persistence_caps: fallback_persistence_caps(&hello.persist),
            host_supports_resize_px,
            host_supports_v2,
            scope_unit: None,
            job_name: None,
            child_pid,
            attached: true,
            attach_gen: 1,
            last_detached_ms: now_unix_ms(),
            revoking: false,
            failed_revoke: false,
            meta: meta.clone(),
        };
        let broker = resource_broker();
        let _ = broker.admit_session(uuid::Uuid::from_bytes(sid.0), 256 * 1024, 512 * 1024);
        reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .insert(sid, entry.clone());
        catalog_ops::persist_meta(&meta);
        start_keepalive_monitor(sid, endpoint);
        (entry, resume_secret, stream, host_task)
    }

    async fn read_stdout_until(
        stream: &mut HostIpcStream,
        needle: &[u8],
        budget: Duration,
    ) -> (Vec<u8>, u64) {
        let mut collected = Vec::new();
        let mut last_rx = 0u64;
        let deadline = tokio::time::Instant::now() + budget;
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, IpcFrame::read_from(stream)).await {
                Ok(Ok(Some(IpcFrame::Wire(WireFrame::Data { stream: STREAM_STDOUT, seq, bytes })))) => {
                    last_rx = last_rx.max(seq + bytes.len() as u64);
                    collected.extend_from_slice(&bytes);
                    if collected.windows(needle.len()).any(|w| w == needle) {
                        break;
                    }
                }
                Ok(Ok(Some(_))) => continue,
                _ => break,
            }
        }
        (collected, last_rx)
    }

    #[tokio::test]
    async fn real_pty_detach_daemon_restart_adopt_and_lossless_reattach() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc = make_test_descriptor("org-real-1", "SHA256:client-fp-alpha", 600_000);
        let (entry, secret, mut stream1, host_task) = start_real_pty_host_session(
            desc.clone(),
            Some("stty -echo; while IFS= read -r line; do echo \"ECHO:$line\"; done".into()),
        )
        .await;

        // Initial attach on stream1.
        let s_nonce = [1u8; 32];
        let c_nonce = [2u8; 32];
        let server_proof = compute_server_proof(&secret, &entry.sid, &c_nonce, &s_nonce);
        send_host_attach_sequence(
            &mut stream1,
            &entry.sid,
            &s_nonce,
            &c_nonce,
            &[0u8; 32],
            0,
            0,
            80,
            24,
            0,
            0,
            server_proof,
        )
        .await
        .unwrap();

        // Send a line and verify real PTY output arrives.
        let cmd1 = b"BEFORE_DROP\n";
        IpcFrame::Wire(WireFrame::Data {
            stream: STREAM_STDIN,
            seq: 0,
            bytes: cmd1.to_vec(),
        })
        .write_to(&mut stream1)
        .await
        .unwrap();
        let (out1, rx1) = read_stdout_until(&mut stream1, b"ECHO:BEFORE_DROP", Duration::from_secs(4)).await;
        assert!(
            String::from_utf8_lossy(&out1).contains("ECHO:BEFORE_DROP"),
            "missing initial PTY output: {}",
            String::from_utf8_lossy(&out1)
        );

        // Send a second command BEFORE dropping stream1 so output is produced while detached!
        let cmd2 = b"WHILE_DETACHED\n";
        IpcFrame::Wire(WireFrame::Data {
            stream: STREAM_STDIN,
            seq: cmd1.len() as u64,
            bytes: cmd2.to_vec(),
        })
        .write_to(&mut stream1)
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Simulate daemon restart: drop client IPC stream & wipe in-memory registry!
        drop(stream1);
        reset_in_memory_registry_for_restart_simulation();
        init_state_dir(tmp.path()).unwrap();
        assert_eq!(live_session_count(), 0);

        // Boot-time adoption MUST rediscover and adopt the surviving real PTY host!
        let adopted = adopt_all(|_| Ok(())).await;
        assert_eq!(adopted, 1, "adopt_all must adopt the surviving real PTY host");
        assert_eq!(live_session_count(), 1);

        // Reattach via real cryptographic proof starting from `rx1` and verify lossless replay!
        let s_nonce2 = [3u8; 32];
        let c_nonce2 = [4u8; 32];
        let proof2 = compute_client_proof(
            &secret,
            &entry.sid,
            &s_nonce2,
            &c_nonce2,
            "SHA256:host-fp",
            "SHA256:client-fp-alpha",
        );
        let mut attached = verify_and_attach(
            "org-real-1",
            &entry.sid,
            &s_nonce2,
            &c_nonce2,
            &proof2,
            "SHA256:host-fp",
            "SHA256:client-fp-alpha",
            true,
            rx1,
            (cmd1.len() + cmd2.len()) as u64,
            80,
            24,
        )
        .await
        .expect("verify_and_attach must succeed after daemon restart + adopt_all");

        let (replayed, _) =
            read_stdout_until(&mut attached.stream, b"ECHO:WHILE_DETACHED", Duration::from_secs(4)).await;
        assert!(
            String::from_utf8_lossy(&replayed).contains("ECHO:WHILE_DETACHED"),
            "lossless ring replay must deliver output produced while detached: {}",
            String::from_utf8_lossy(&replayed)
        );

        // Live stdin continues working after reattach!
        let cmd3 = b"AFTER_REATTACH\n";
        IpcFrame::Wire(WireFrame::Data {
            stream: STREAM_STDIN,
            seq: (cmd1.len() + cmd2.len()) as u64,
            bytes: cmd3.to_vec(),
        })
        .write_to(&mut attached.stream)
        .await
        .unwrap();
        let (out3, _) =
            read_stdout_until(&mut attached.stream, b"ECHO:AFTER_REATTACH", Duration::from_secs(4)).await;
        assert!(
            String::from_utf8_lossy(&out3).contains("ECHO:AFTER_REATTACH"),
            "live stdin must work after reattach: {}",
            String::from_utf8_lossy(&out3)
        );

        // Clean up host.
        assert_eq!(
            terminate_session_in_org("org-real-1", &entry.sid.to_hex(), TerminateReason::UserCancelled).await,
            1
        );
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[tokio::test]
    async fn adopted_legacy_tenant_id_session_normalizes_org_id_and_resumes_with_sealed_proof() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        // Simulate a <= 0.5.4 session whose sealed descriptor_json recorded
        // `org_id = tenant_id` while `agent_id` holds the enrollment's runtime key.
        let mut desc = make_test_descriptor("tid-legacy-054", "SHA256:client-fp-legacy", 600_000);
        desc.agent_id = "aid-runtime-055".to_string();
        let (entry, secret, mut stream, host_task) = start_real_pty_host_session(
            desc.clone(),
            Some("stty -echo; while IFS= read -r l; do printf 'ECHO:%s\\n' \"$l\"; done".into()),
        )
        .await;
        let s_nonce = [1u8; 32];
        let c_nonce = [2u8; 32];
        let init_proof = compute_server_proof(&secret, &entry.sid, &c_nonce, &s_nonce);
        send_host_attach_sequence(
            &mut stream,
            &entry.sid,
            &s_nonce,
            &c_nonce,
            &[0u8; 32],
            0,
            0,
            80,
            24,
            0,
            0,
            init_proof,
        )
        .await
        .unwrap();
        let cmd1 = b"BEFORE_UPGRADE\n";
        IpcFrame::Wire(WireFrame::Data {
            stream: STREAM_STDIN,
            seq: 0,
            bytes: cmd1.to_vec(),
        })
        .write_to(&mut stream)
        .await
        .unwrap();
        let (out1, rx1) =
            read_stdout_until(&mut stream, b"ECHO:BEFORE_UPGRADE", Duration::from_secs(4)).await;
        assert!(String::from_utf8_lossy(&out1).contains("ECHO:BEFORE_UPGRADE"));
        drop(stream);

        // Simulate 0.5.4 -> 0.5.6 daemon upgrade: in-memory registry clears,
        // `adopt_all` normalizes in-memory `desc.org_id` to `agent_id` WITHOUT
        // touching `descriptor_json` or `seal`.
        reset_in_memory_registry_for_restart_simulation();
        init_state_dir(tmp.path()).unwrap();
        let adopted = adopt_all(|d| {
            if d.org_id == "tid-legacy-054" && d.agent_id == "aid-runtime-055" {
                d.org_id = d.agent_id.clone();
                Ok(())
            } else {
                Err("unexpected org".into())
            }
        })
        .await;
        assert_eq!(adopted, 1);

        // Resume key lookup matches the new runtime org key (not the legacy tenant_id).
        assert!(matches!(
            lookup_resume_key("aid-runtime-055", "SHA256:client-fp-legacy"),
            ResumeLookup::Live(sid) if sid == entry.sid
        ));
        assert!(matches!(
            lookup_resume_key("tid-legacy-054", "SHA256:client-fp-legacy"),
            ResumeLookup::None
        ));

        // Client reattaches with the original sealed `secret` under the new `aid-runtime-055` key!
        let s_nonce = [7u8; 32];
        let c_nonce = [8u8; 32];
        let proof = meshharbor_node_core::pty_resume::proof::compute_client_proof(
            &secret,
            &entry.sid,
            &s_nonce,
            &c_nonce,
            "SHA256:host-fp",
            "SHA256:client-fp-legacy",
        );
        let mut attached = verify_and_attach(
            "aid-runtime-055",
            &entry.sid,
            &s_nonce,
            &c_nonce,
            &proof,
            "SHA256:host-fp",
            "SHA256:client-fp-legacy",
            true,
            rx1,
            cmd1.len() as u64,
            80,
            24,
        )
        .await
        .expect("adopted legacy session must reattach using untouched sealed descriptor_json");

        let cmd2 = b"AFTER_UPGRADE\n";
        IpcFrame::Wire(WireFrame::Data {
            stream: STREAM_STDIN,
            seq: cmd1.len() as u64,
            bytes: cmd2.to_vec(),
        })
        .write_to(&mut attached.stream)
        .await
        .unwrap();
        let (out2, _) =
            read_stdout_until(&mut attached.stream, b"ECHO:AFTER_UPGRADE", Duration::from_secs(4))
                .await;
        assert!(String::from_utf8_lossy(&out2).contains("ECHO:AFTER_UPGRADE"));

        // Org-scoped termination under the new runtime key cleanly terminates the adopted session.
        assert_eq!(
            terminate_session_in_org(
                "aid-runtime-055",
                &entry.sid.to_hex(),
                TerminateReason::Revoked,
            )
            .await,
            1
        );
        assert_eq!(live_session_count(), 0);
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[tokio::test]
    async fn adopted_expired_legacy_session_records_tombstone_under_normalized_runtime_key() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let mut desc = make_test_descriptor("tid-legacy-exp", "SHA256:client-fp-exp", 150);
        desc.agent_id = "aid-runtime-exp".to_string();
        let (entry, _secret, stream, host_task) =
            start_real_pty_host_session(desc.clone(), Some("sleep 30".into())).await;
        drop(stream);
        tokio::time::sleep(Duration::from_millis(220)).await;

        reset_in_memory_registry_for_restart_simulation();
        init_state_dir(tmp.path()).unwrap();
        let adopted = adopt_all(|d| {
            if d.org_id == "tid-legacy-exp" && d.agent_id == "aid-runtime-exp" {
                d.org_id = d.agent_id.clone();
                Ok(())
            } else {
                Err("unjoined".into())
            }
        })
        .await;
        assert_eq!(adopted, 0);
        assert!(matches!(
            lookup_resume_key("aid-runtime-exp", "SHA256:client-fp-exp"),
            ResumeLookup::Tombstone {
                sid,
                reason: RefuseReason::Expired
            } if sid == entry.sid
        ));
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[tokio::test]
    async fn bug7_terminate_kills_and_reaps_sigterm_trapping_child_before_returning() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc = make_test_descriptor("org-kill-1", "SHA256:client-fp-trap", 600_000);
        // Child explicitly ignores SIGHUP and SIGTERM — ONLY SIGKILL can end it!
        let (entry, secret, _stream, host_task) = start_real_pty_host_session(
            desc.clone(),
            Some("trap '' HUP TERM; echo READY; sleep 60".into()),
        )
        .await;
        let child_pid = entry.child_pid.expect("real child PID");
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Confirm child is alive right now.
        assert_eq!(unsafe { libc::kill(child_pid as libc::pid_t, 0) }, 0, "child must be alive before revoke");

        // Admin disconnect / terminate MUST wait for SIGKILL + reap BEFORE returning!
        let killed = terminate_session_in_org(
            "org-kill-1",
            &entry.sid.to_hex(),
            TerminateReason::Revoked,
        )
        .await;
        assert_eq!(killed, 1);

        // Child process MUST ALREADY be dead & reaped the instant revoke returns
        // (do NOT wait on `host_task` first — proving IPC stayed open until reap!).
        let alive = unsafe { libc::kill(child_pid as libc::pid_t, 0) };
        let err = std::io::Error::last_os_error();
        assert!(
            alive != 0 && err.raw_os_error() == Some(libc::ESRCH),
            "SIGTERM/SIGHUP-trapping child pid {child_pid} MUST be dead & reaped BEFORE terminate_session_in_org returns (kill={alive}, err={err})"
        );
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task)
            .await
            .expect("host task must finish cleanly");

        // Subsequent attach MUST receive exact Revoked tombstone!
        let proof = compute_client_proof(
            &secret,
            &entry.sid,
            &[9u8; 32],
            &[8u8; 32],
            "SHA256:host",
            "SHA256:client-fp-trap",
        );
        let refuse = verify_and_attach(
            "org-kill-1",
            &entry.sid,
            &[9u8; 32],
            &[8u8; 32],
            &proof,
            "SHA256:host",
            "SHA256:client-fp-trap",
            true,
            0,
            0,
            80,
            24,
        )
        .await
        .err()
        .expect("revoked session attach must be refused");
        assert!(matches!(refuse, RefuseReason::Revoked { .. }), "got {refuse:?}");
    }

    #[tokio::test]
    async fn bug6_same_client_key_tombstones_never_collide_and_dead_host_evicts_slot() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let shared_fp = "SHA256:shared-authorized-key";
        let desc_a = make_test_descriptor("org-iso", shared_fp, 600_000);
        let desc_b = make_test_descriptor("org-iso", shared_fp, 600_000);
        let (entry_a, secret_a, _s_a, host_a) =
            start_real_pty_host_session(desc_a.clone(), Some("sleep 30".into())).await;
        let (entry_b, secret_b, _s_b, host_b) =
            start_real_pty_host_session(desc_b.clone(), Some("sleep 30".into())).await;
        assert_eq!(live_session_count(), 2);

        // Mark session A ended cleanly (ExitStatus 0), while revoking session B!
        mark_ended(&entry_a.sid, ExitStatusInfo::from_ssh_u32(0));
        let _ = terminate_session_in_org("org-iso", &entry_b.sid.to_hex(), TerminateReason::Revoked).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), host_b).await;

        // Session A MUST still return `Ended`, and Session B MUST return `Revoked` — zero collision!
        let proof_a = compute_client_proof(&secret_a, &entry_a.sid, &[1u8; 32], &[2u8; 32], "h", shared_fp);
        let ref_a = verify_and_attach("org-iso", &entry_a.sid, &[1u8; 32], &[2u8; 32], &proof_a, "h", shared_fp, true, 0, 0, 80, 24)
            .await
            .err()
            .unwrap();
        assert!(matches!(ref_a, RefuseReason::Ended { .. }), "session A must keep Ended, got {ref_a:?}");

        let proof_b = compute_client_proof(&secret_b, &entry_b.sid, &[1u8; 32], &[2u8; 32], "h", shared_fp);
        let ref_b = verify_and_attach("org-iso", &entry_b.sid, &[1u8; 32], &[2u8; 32], &proof_b, "h", shared_fp, true, 0, 0, 80, 24)
            .await
            .err()
            .unwrap();
        assert!(matches!(ref_b, RefuseReason::Revoked { .. }), "session B must keep Revoked, got {ref_b:?}");

        // Clean up host_a.
        if let Ok(mut s) = connect_host_once(&entry_a.endpoint, Duration::from_secs(1)).await {
            let _ = read_host_hello(&mut s, Duration::from_secs(1)).await;
            let _ = send_terminate(&mut s, TerminateReason::UserCancelled, 200).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), host_a).await;

        // Bug 6 part 2: if a host dies independently, keepalive monitor MUST evict its slot automatically!
        let desc_c = make_test_descriptor("org-iso", "SHA256:evict-key", 600_000);
        let (entry_c, _secret_c, _s_c, host_c) =
            start_real_pty_host_session(desc_c, Some("sleep 30".into())).await;
        assert_eq!(live_session_count(), 1);
        // Terminate host_c directly over IPC WITHOUT going through `terminate_entry` (simulates crash/self-exit).
        {
            let mut raw = connect_host_once(&entry_c.endpoint, Duration::from_secs(1)).await.unwrap();
            let _ = read_host_hello(&mut raw, Duration::from_secs(1)).await.unwrap();
            send_terminate(&mut raw, TerminateReason::OrphanTimeout, 100).await.unwrap();
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), host_c).await;
        // Keepalive observes EOF immediately, probes endpoint, and evicts the dead session!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while live_session_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            live_session_count(),
            0,
            "keepalive monitor must evict dead ssh-pty-host slot automatically"
        );
    }

    #[tokio::test]
    async fn audit_remove_live_entry_preserves_revoked_tombstone() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc = make_test_descriptor("org-tomb", "SHA256:tomb-key", 600_000);
        let (entry, _secret, _s, host_task) =
            start_real_pty_host_session(desc, Some("sleep 30".into())).await;

        // Explicitly revoke the session first (writes Revoked tombstone).
        let _ = terminate_session_in_org("org-tomb", &entry.sid.to_hex(), TerminateReason::Revoked)
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;

        // A stale attach attempt calling remove_live_entry_with_reason(..., UnknownSession)
        // MUST preserve and return the Revoked tombstone instead of overwriting it!
        let reason = remove_live_entry_with_reason(&entry, RefuseReason::UnknownSession);
        assert!(
            matches!(reason, RefuseReason::Revoked { .. }),
            "expected preserved Revoked tombstone, got {reason:?}"
        );
    }

    #[tokio::test]
    async fn r3_unauthenticated_attach_cannot_kill_live_session_and_terminate_confirms_exit() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc = make_test_descriptor("org-auth", "SHA256:real-owner-key", 600_000);
        let (entry, _secret, _s, host_task) =
            start_real_pty_host_session(desc, Some("sleep 30".into())).await;
        assert_eq!(live_session_count(), 1);

        // An unauthenticated caller passing a WRONG fingerprint + key_still_authorized=false
        // MUST fail with ProofFailed WITHOUT terminating the live session!
        let bad_refuse = verify_and_attach(
            "org-auth",
            &entry.sid,
            &[9u8; 32],
            &[8u8; 32],
            &[0u8; 32],
            "h",
            "SHA256:attacker-wrong-key",
            false,
            0,
            0,
            80,
            24,
        )
        .await
        .err()
        .expect("wrong key must be rejected");
        assert!(
            matches!(bad_refuse, RefuseReason::BadProof),
            "must reject unauthenticated claimant with BadProof before policy checks, got {bad_refuse:?}"
        );
        assert_eq!(
            live_session_count(),
            1,
            "failed unauthenticated attach must NEVER kill the live session"
        );

        // Positive revoke MUST confirm exit and report 1 killed.
        let killed = terminate_session_in_org(
            "org-auth",
            &entry.sid.to_hex(),
            TerminateReason::Revoked,
        )
        .await;
        assert_eq!(killed, 1);
        assert_eq!(live_session_count(), 0);
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[tokio::test]
    async fn fr141_policy_digest_change_revokes_ephemeral_grant_session_on_reattach() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let mut desc = make_test_descriptor("org-policy", "SHA256:grant-client-fp", 600_000);
        desc.key_list_auth = false;
        desc.grant_id = Some("grant-policy-check".into());
        let (entry, secret, mut stream, host_task) =
            start_real_pty_host_session(desc.clone(), Some("sleep 30".into())).await;
        let init_proof = compute_server_proof(&secret, &entry.sid, &[2u8; 32], &[1u8; 32]);
        send_host_attach_sequence(
            &mut stream,
            &entry.sid,
            &[1u8; 32],
            &[2u8; 32],
            &[0u8; 32],
            0,
            0,
            80,
            24,
            0,
            0,
            init_proof,
        )
        .await
        .unwrap();
        drop(stream);

        // Mutate live device policy epoch after Open (simulates 2FA/ssh_enabled/config change).
        bump_policy_epoch_for_test();

        let s_nonce = [5u8; 32];
        let c_nonce = [6u8; 32];
        let client_proof = compute_client_proof(
            &secret,
            &entry.sid,
            &s_nonce,
            &c_nonce,
            "SHA256:host-fp",
            "SHA256:grant-client-fp",
        );
        let err = verify_and_attach(
            "org-policy",
            &entry.sid,
            &s_nonce,
            &c_nonce,
            &client_proof,
            "SHA256:host-fp",
            "SHA256:grant-client-fp",
            false,
            0,
            0,
            80,
            24,
        )
        .await
        .err()
        .expect("policy change must revoke grant session on reattach");
        assert!(matches!(err, RefuseReason::Revoked { .. }), "got {err:?}");
        assert_eq!(live_session_count(), 0);
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[tokio::test]
    async fn fr141_idempotent_open_deduplicates_retries_without_duplicate_spawn() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let open_req = SessionId::generate();
        let desc = make_test_descriptor("org-idemp", "SHA256:idemp-fp", 600_000);
        let entry = SessionEntry {
            sid: desc.sid,
            host_incarnation: uuid::Uuid::new_v4(),
            endpoint: endpoint_for(tmp.path(), &desc.sid),
            descriptor_json: serde_json::to_vec(&desc).unwrap(),
            descriptor: desc.clone(),
            seal: [0u8; 32],
            persist: PersistStatus::survives(),
            persistence_caps: fallback_persistence_caps(&PersistStatus::survives()),
            host_supports_resize_px: true,
            host_supports_v2: true,
            scope_unit: None,
            job_name: None,
            child_pid: None,
            attached: false,
            attach_gen: 0,
            last_detached_ms: now_unix_ms(),
            revoking: false,
            failed_revoke: false,
            meta: catalog_ops::build_session_metadata(
                &desc,
                &PersistStatus::survives(),
                false,
                DEFAULT_RING_BYTES as u32,
                &SpawnV2Options::default(),
                Some(open_req),
            ),
        };
        {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            g.open_requests.insert(
                ("org-idemp".into(), "SHA256:idemp-fp".into(), open_req),
                OpenRequestRecord::Started {
                    sid: entry.sid,
                    request_digest: None,
                    recorded_ms: now_unix_ms(),
                },
            );
            g.sessions.insert(entry.sid, entry.clone());
        }

        let spec = SpawnSpec {
            mode: SessionMode::Pty,
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            command: Some("touch /tmp/should-never-run-twice".into()),
            env: Vec::new(),
            run_as: RunAsDescriptor::Daemon,
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        let second_desc = make_test_descriptor("org-idemp", "SHA256:idemp-fp", 600_000);
        match spawn_session_idempotent(second_desc, spec, Some(open_req))
            .await
            .expect("idempotent retry must return AlreadyStarted")
        {
            IdempotentSpawnOutcome::AlreadyStarted(sid) => assert_eq!(sid, entry.sid),
            IdempotentSpawnOutcome::Fresh(_) => panic!("must NOT spawn a second session!"),
        }

        // Pre-spawn policy rejection is also memoized cleanly without launching a host.
        let rejected_req = SessionId::generate();
        let prev = std::env::var_os("MESHHARBORD_SSH_RESUME");
        unsafe {
            std::env::set_var("MESHHARBORD_SSH_RESUME", "0");
        }
        let d3 = make_test_descriptor("org-idemp", "SHA256:idemp-fp", 600_000);
        let spec3 = SpawnSpec {
            mode: SessionMode::Pty,
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            command: Some("echo test".into()),
            env: Vec::new(),
            run_as: RunAsDescriptor::Daemon,
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        let err = spawn_session_idempotent(d3, spec3, Some(rejected_req))
            .await
            .err()
            .expect("disabled resume must refuse");
        assert!(matches!(err, RefuseReason::Policy { .. }));
        unsafe {
            if let Some(v) = prev {
                std::env::set_var("MESHHARBORD_SSH_RESUME", v);
            } else {
                std::env::remove_var("MESHHARBORD_SSH_RESUME");
            }
        }
        reset_in_memory_registry_for_restart_simulation();
    }

    struct TestSpawnerGuard;
    impl Drop for TestSpawnerGuard {
        fn drop(&mut self) {
            *TEST_HOST_SPAWNER.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    #[tokio::test]
    async fn fr141_concurrent_idempotent_open_waits_for_boot_and_attaches_without_unknown_session() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let spawned_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawned_flag_hook = spawned_flag.clone();
        let handle = tokio::runtime::Handle::current();
        *TEST_HOST_SPAWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move |_base, meta_path| {
            let raw = std::fs::read(meta_path).map_err(|e| format!("read meta: {e}"))?;
            let _ = std::fs::remove_file(meta_path);
            let meta: HostBootstrapMeta =
                serde_json::from_slice(&raw).map_err(|e| format!("parse meta: {e}"))?;
            spawned_flag_hook.store(true, std::sync::atomic::Ordering::Release);
            handle.spawn(async move {
                // Delay HostHello/bind to keep the first Open inside boot_res while
                // the second concurrent Open with the same open_request_id arrives.
                tokio::time::sleep(Duration::from_millis(180)).await;
                let _ = crate::ssh_pty_host::run_host_for_test(meta).await;
            });
            Ok(false)
        }));
        let _guard = TestSpawnerGuard;

        let req_id = SessionId::generate();
        let desc1 = make_test_descriptor("org-conc", "SHA256:conc-fp", 600_000);
        let desc2 = make_test_descriptor("org-conc", "SHA256:conc-fp", 600_000);
        let spec1 = SpawnSpec {
            mode: SessionMode::Pty,
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            command: Some("sleep 30".into()),
            env: Vec::new(),
            run_as: RunAsDescriptor::Daemon,
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        let spec2 = spec1.clone();

        let task1 = tokio::spawn(spawn_session_idempotent(desc1, spec1, Some(req_id)));
        // Wait until task1 launched the host and is inside `boot_res`.
        let wait_dl = tokio::time::Instant::now() + Duration::from_secs(2);
        while !spawned_flag.load(std::sync::atomic::Ordering::Acquire)
            && tokio::time::Instant::now() < wait_dl
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(spawned_flag.load(std::sync::atomic::Ordering::Acquire));

        {
            let g = reg().lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                matches!(
                    g.open_requests.get(&("org-conc".into(), "SHA256:conc-fp".into(), req_id)),
                    Some(OpenRequestRecord::InFlight { .. })
                ),
                "open_requests MUST stay InFlight until host boot + g.sessions insert commits"
            );
            assert_eq!(
                g.sessions.len(),
                0,
                "sessions must still be empty before boot finishes"
            );
        }

        // Launch concurrent retry while task1 is still booting!
        let task2 = tokio::spawn(spawn_session_idempotent(desc2, spec2, Some(req_id)));
        let (res1, res2) = tokio::join!(task1, task2);
        let spawned = match res1.unwrap().expect("first open must succeed") {
            IdempotentSpawnOutcome::Fresh(s) => s,
            IdempotentSpawnOutcome::AlreadyStarted(_) => panic!("first open must be Fresh"),
        };
        let already_sid = match res2.unwrap().expect("second open must succeed") {
            IdempotentSpawnOutcome::AlreadyStarted(sid) => sid,
            IdempotentSpawnOutcome::Fresh(_) => panic!("retry must reuse first open"),
        };
        assert_eq!(already_sid, spawned.entry.sid);
        assert!(spawned.entry.host_supports_resize_px);

        // Attaching via `attach_started_session` must succeed immediately (NEVER UnknownSession).
        let c_nonce = [0x33u8; 32];
        let s_nonce = [0x44u8; 32];
        let (attached, _secret) = attach_started_session(
            "org-conc",
            &already_sid,
            &s_nonce,
            &c_nonce,
            "SHA256:conc-fp",
            true,
            80,
            24,
            0,
            0,
        )
        .await
        .expect("attach_started_session must succeed without UnknownSession");
        assert_eq!(attached.entry.sid, spawned.entry.sid);
        drop(attached);
        drop(spawned.stream);

        assert_eq!(
            terminate_session_in_org("org-conc", &already_sid.to_hex(), TerminateReason::UserCancelled).await,
            1
        );
        reset_in_memory_registry_for_restart_simulation();
    }

    #[tokio::test]
    async fn fr141_open_requests_evicts_oldest_terminal_without_dropping_inflight_or_caching_failed_as_started() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        // 1. Over-512 eviction must preserve ALL InFlight entries and evict ONLY oldest terminal ones.
        let inflight_req = SessionId::generate();
        let (inflight_tx, _inflight_rx) = tokio::sync::watch::channel(false);
        let inflight_tx = std::sync::Arc::new(inflight_tx);
        let oldest_req = SessionId::generate();
        let newest_req = SessionId::generate();
        let base_now = now_unix_ms();
        {
            let mut g = reg().lock().unwrap_or_else(|e| e.into_inner());
            g.open_requests.insert(
                ("org-ev".into(), "fp".into(), inflight_req),
                OpenRequestRecord::InFlight {
                    done: inflight_tx.clone(),
                },
            );
            g.open_requests.insert(
                ("org-ev".into(), "fp".into(), oldest_req),
                OpenRequestRecord::Started {
                    sid: SessionId::generate(),
                    request_digest: None,
                    recorded_ms: base_now.saturating_sub(1000),
                },
            );
            for i in 0..520u64 {
                g.open_requests.insert(
                    ("org-ev".into(), "fp".into(), SessionId::generate()),
                    OpenRequestRecord::Failed {
                        reason: RefuseReason::Internal {
                            detail: format!("err-{i}"),
                        },
                        recorded_ms: base_now.saturating_sub(500).saturating_add(i),
                    },
                );
            }
            g.open_requests.insert(
                ("org-ev".into(), "fp".into(), newest_req),
                OpenRequestRecord::Started {
                    sid: SessionId::generate(),
                    request_digest: None,
                    recorded_ms: base_now + 1000,
                },
            );
        }

        // Trigger a new open (rejected pre-spawn or via hook) to run cap enforcement on insert.
        let handle = tokio::runtime::Handle::current();
        *TEST_HOST_SPAWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(move |_base, meta_path| {
            let raw = std::fs::read(meta_path).map_err(|e| format!("read meta: {e}"))?;
            let _ = std::fs::remove_file(meta_path);
            let meta: HostBootstrapMeta =
                serde_json::from_slice(&raw).map_err(|e| format!("parse meta: {e}"))?;
            // Spawn host that exits immediately without serving Spawned -> boot_res fails!
            handle.spawn(async move {
                let _ = meta;
            });
            Ok(false)
        }));
        let _guard = TestSpawnerGuard;

        let failed_req = SessionId::generate();
        let desc = make_test_descriptor("org-ev", "fp", 600_000);
        let spec = SpawnSpec {
            mode: SessionMode::Pty,
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            command: None,
            env: Vec::new(),
            run_as: RunAsDescriptor::Daemon,
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        let err1 = spawn_session_idempotent(desc.clone(), spec.clone(), Some(failed_req))
            .await
            .err()
            .expect("host exit without listener must fail boot_res");
        assert!(matches!(err1, RefuseReason::Internal { .. }));

        {
            let g = reg().lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                matches!(
                    g.open_requests.get(&("org-ev".into(), "fp".into(), inflight_req)),
                    Some(OpenRequestRecord::InFlight { .. })
                ),
                "InFlight entry MUST be preserved across >512 eviction"
            );
            assert!(
                !g.open_requests
                    .contains_key(&("org-ev".into(), "fp".into(), oldest_req)),
                "oldest terminal entry should be evicted when over 512"
            );
            assert!(
                g.open_requests
                    .contains_key(&("org-ev".into(), "fp".into(), newest_req)),
                "newest terminal entry should be retained"
            );
            assert!(
                matches!(
                    g.open_requests.get(&("org-ev".into(), "fp".into(), failed_req)),
                    Some(OpenRequestRecord::Failed { .. })
                ),
                "failed boot_res MUST record Failed, NEVER Started"
            );
            assert!(g.open_requests.len() <= MAX_OPEN_REQUEST_RECORDS);
        }

        // Retrying `failed_req` returns the recorded Failed error instead of AlreadyStarted -> UnknownSession.
        let err2 = spawn_session_idempotent(desc, spec, Some(failed_req))
            .await
            .err()
            .expect("retried failed_req must return recorded failure");
        assert_eq!(err1, err2);
        reset_in_memory_registry_for_restart_simulation();
    }

    #[tokio::test]
    async fn fr141_adopt_all_defaults_legacy_v1_host_to_no_resize_px() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let master = master_key().unwrap();
        let desc = make_test_descriptor("org-v1", "SHA256:v1-fp", 600_000);
        let desc_json = serde_json::to_vec(&desc).unwrap();
        let seal = seal_descriptor(&master, &desc_json);
        let endpoint = endpoint_for(tmp.path(), &desc.sid);

        let listener = tokio::net::UnixListener::bind(&endpoint).unwrap();
        let v1_hello = HostHelloFrame {
            ipc_min: 1,
            ipc_max: 1,
            build: "0.5.1".into(),
            descriptor_json: desc_json,
            seal,
            state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
            s2c_head: 0,
            c2s_next: 0,
            attached: false,
            child_pid: Some(4242),
            exit_status: None,
            persist: PersistStatus::survives(),
            scope_unit: None,
            job_name: None,
            host_incarnation: None,
            host_pid: None,
        };
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hello = v1_hello.clone();
                tokio::spawn(async move {
                    let _ = IpcFrame::HostHello(hello).write_to(&mut stream).await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
            }
        });

        let adopted = adopt_all(|_| Ok(())).await;
        assert_eq!(adopted, 1);
        let supports = reg()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(&desc.sid)
            .expect("adopted entry")
            .host_supports_resize_px;
        assert!(
            !supports,
            "adopted v1 host (ipc_max=1) must default host_supports_resize_px to false"
        );

        reset_in_memory_registry_for_restart_simulation();
        srv.abort();
    }

    #[tokio::test]
    async fn v2_no_silent_lru_eviction_preserves_detached_sessions_and_emits_warnings() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        // Register 6 detached sessions for the SAME principal (previously
        // `MAX_DETACHED_PER_PRINCIPAL=4` silently evicted older sessions!).
        let mut sids = Vec::new();
        for i in 0..6 {
            let desc = make_test_descriptor("org-v2-nolru", "SHA256:fp-nolru", 7 * 86_400_000);
            let mut opts = SpawnV2Options::default();
            opts.name = Some(format!("work-{i}"));
            opts.ttl = Some(SessionTtl::default());
            let meta = catalog_ops::build_session_metadata(
                &desc,
                &PersistStatus::survives(),
                false,
                DEFAULT_RING_BYTES as u32,
                &opts,
                None,
            );
            let entry = SessionEntry {
                sid: desc.sid,
                host_incarnation: uuid::Uuid::new_v4(),
                endpoint: endpoint_for(tmp.path(), &desc.sid),
                descriptor_json: serde_json::to_vec(&desc).unwrap(),
                descriptor: desc.clone(),
                seal: [0u8; 32],
                persist: PersistStatus::survives(),
                persistence_caps: fallback_persistence_caps(&PersistStatus::survives()),
                host_supports_resize_px: true,
                host_supports_v2: true,
                scope_unit: None,
                job_name: None,
                child_pid: None,
                attached: false,
                attach_gen: 0,
                last_detached_ms: now_unix_ms(),
                revoking: false,
                failed_revoke: false,
                meta: meta.clone(),
            };
            sids.push(desc.sid);
            reg()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .insert(desc.sid, entry);
            catalog_ops::persist_meta(&meta);
        }

        // Default hard caps are OFF -> all 6 sessions survive with zero eviction!
        let (sessions, _warnings) = list_sessions_v2(Some("org-v2-nolru"), Some("tester@example.com"), false);
        assert_eq!(sessions.len(), 6, "no detached session may be silently LRU-evicted");

        let policy_low =
            meshharbor_node_core::pty_resume::v2::SessionWarningPolicy::for_effective_ram(
                512 * 1024 * 1024,
            );
        assert!(catalog_ops::check_opt_in_hard_caps(&policy_low, &sessions, "tester@example.com").is_ok());

        // Tiered warning evaluation surfaces UserDetachedCount cleanly without evicting.
        let snap = meshharbor_node_core::pty_resume::v2::HostResourceSnapshot {
            effective_ram_bytes: 512 * 1024 * 1024,
            available_ram_bytes: Some(256 * 1024 * 1024),
            session_memory_bytes: 16 * 1024 * 1024,
            pty_or_fd_used: None,
            pty_or_fd_limit: None,
            now_ms: now_unix_ms(),
        };
        let eval_warnings = meshharbor_node_core::pty_resume::v2::evaluate_host_warnings(
            &policy_low,
            &sessions,
            Some("tester@example.com"),
            &snap,
        );
        assert!(
            eval_warnings.iter().any(|w| {
                w.code == meshharbor_node_core::pty_resume::v2::WarningCode::UserDetachedCount
            }),
            "expected UserDetachedCount warning on Low tier with 6 detached sessions"
        );
        assert_eq!(live_session_count(), 6);
        reset_in_memory_registry_for_restart_simulation();
    }

    #[tokio::test]
    async fn v2_catalog_metadata_peek_and_non_attaching_kill_survive_adoption() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc = make_test_descriptor("org-v2-mgmt", "SHA256:fp-mgmt", 7 * 86_400_000);
        let (entry, _secret, _stream, host_task) = start_real_pty_host_session(
            desc.clone(),
            Some("echo MGMT_READY_BANNER; sleep 60".into()),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Rename, tag, and set TTL to `forever` without attaching!
        let renamed = rename_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            &entry.sid.short_hex(),
            "build-agent",
        )
        .expect("rename");
        assert_eq!(renamed.name.as_deref(), Some("build-agent"));

        let tagged = tag_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            "build-agent",
            &["gpu".into(), "long".into()],
        )
        .expect("tag");
        assert_eq!(tagged.tags, vec!["gpu".to_string(), "long".to_string()]);

        let ttl_updated = set_ttl_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            "build-agent",
            SessionTtl::Forever,
        )
        .await
        .expect("set_ttl forever");
        assert_eq!(ttl_updated.ttl, SessionTtl::Forever);
        assert_eq!(ttl_updated.expires_at_ms, None);

        // Non-attaching peek & inspect read live host output & /proc metadata!
        let peeked = peek_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            "build-agent",
            20,
        )
        .await
        .expect("peek");
        assert!(
            peeked.contains("MGMT_READY_BANNER"),
            "peek must return viewport text without attaching: {peeked:?}"
        );

        let inspected = inspect_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            "build-agent",
        )
        .await
        .expect("inspect");
        assert!(inspected.cwd.is_some(), "Linux /proc CWD must be populated");

        // Simulate daemon restart -> `adopt_all` preserves name, tags, and `forever` TTL!
        reset_in_memory_registry_for_restart_simulation();
        init_state_dir(tmp.path()).unwrap();
        assert_eq!(adopt_all(|_| Ok(())).await, 1);

        let after_adopt = inspect_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            "build-agent",
        )
        .await
        .expect("inspect by preserved name after restart");
        assert_eq!(after_adopt.name.as_deref(), Some("build-agent"));
        assert_eq!(after_adopt.tags, vec!["gpu".to_string(), "long".to_string()]);
        assert_eq!(after_adopt.ttl, SessionTtl::Forever);

        // Non-attaching verified kill terminates child & updates catalog to Terminated.
        let killed = kill_session_v2(
            Some("org-v2-mgmt"),
            Some("tester@example.com"),
            None,
            "build-agent",
            false,
        )
        .await
        .expect("non-attaching kill");
        assert_eq!(killed.state, SessionStateV2::Terminated);
        assert_eq!(live_session_count(), 0);
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[test]
    fn grant_ownership_status_tracks_pending_open_guard_and_emits_ended_only_when_complete() {
        let org = "org-bug01-ownership";
        let grant_id = format!("grant-{}", SessionId::generate().short_hex());
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let sink = crate::ssh::ActivitySink::always(tx);
        let activity = (sink, Some(grant_id.clone()), "alice@example.com".to_string());

        // Before any pending open, no live work exists.
        assert!(grant_ownership_status(org, &grant_id).is_complete());

        // Nested pending opens (e.g. concurrent multi-PTY open) keep grant incomplete until ALL drop.
        let g1 = begin_pending_open_for_grant(org, Some(&grant_id), Some(&activity));
        let g2 = begin_pending_open_for_grant(org, Some(&grant_id), Some(&activity));
        let st1 = grant_ownership_status(org, &grant_id);
        assert!(st1.pending_open);
        assert!(!st1.is_complete());

        drop(g1);
        assert!(grant_ownership_status(org, &grant_id).pending_open);
        assert!(rx.try_recv().is_err(), "must NOT emit Ended while 2nd pending open remains");

        drop(g2);
        let st_done = grant_ownership_status(org, &grant_id);
        assert!(!st_done.pending_open);
        assert!(st_done.is_complete());
        match rx.try_recv().expect("must emit Ended when final pending open drops with 0 live PTYs") {
            meshharbor_remote_control::signaling::ClientMsg::SshActivity {
                grant_id: Some(gid),
                kind: meshharbor_remote_control::models::SshActivityKind::Ended,
                ..
            } => assert_eq!(gid, grant_id),
            other => panic!("unexpected activity msg: {other:?}"),
        }
    }

    #[test]
    fn grant_ownership_status_has_no_gap_during_redemption_handoff() {
        let org = "org-p1-1-redeem";
        let grant_id = format!("grant-redeem-{}", SessionId::generate().short_hex());
        assert!(grant_ownership_status(org, &grant_id).is_complete());

        // While RedeemingGrantGuard is held (between GRANTS removal and LIVE_CLASSIC_SSH
        // registration), ownership reconciliation MUST observe grant_pending == true (`P1-1`).
        let guard = crate::ssh::begin_redeeming_grant(org, &grant_id);
        let st = grant_ownership_status(org, &grant_id);
        assert!(st.grant_pending);
        assert!(!st.is_complete());

        drop(guard);
        assert!(grant_ownership_status(org, &grant_id).is_complete());
    }

    #[tokio::test]
    async fn open_wal_reconciles_surviving_pty_host_and_absent_host_on_adopt_all() {
        let _lock = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc_alive = make_test_descriptor("org-wal-recon", "SHA256:wal-fp", 600_000);
        let sid_alive = desc_alive.sid;
        let sid_absent = SessionId::generate();
        let op_alive = uuid::Uuid::new_v4();
        let op_absent = uuid::Uuid::new_v4();
        let now = now_unix_ms();

        // Persist two OPENING records BEFORE crash simulation.
        let wal = open_session_wal().expect("open wal");
        assert_eq!(
            wal.begin_opening(
                &desc_alive.principal,
                op_alive,
                sid_alive,
                [0xA1u8; 32],
                now,
                now + 300_000,
                now,
            )
            .unwrap(),
            open_wal::BeginOpeningDecision::Proceed {
                preassigned_session_id: sid_alive
            }
        );
        assert_eq!(
            wal.begin_opening(
                &desc_alive.principal,
                op_absent,
                sid_absent,
                [0xB2u8; 32],
                now,
                now + 300_000,
                now,
            )
            .unwrap(),
            open_wal::BeginOpeningDecision::Proceed {
                preassigned_session_id: sid_absent
            }
        );

        // Only `sid_alive` actually spawned and survived daemon crash!
        let (entry_alive, _secret, stream, host_task) =
            start_real_pty_host_session(desc_alive.clone(), Some("sleep 30".into())).await;
        let original_incarnation = entry_alive.host_incarnation;
        drop(stream);

        // Simulate daemon restart (in-memory registry cleared, pty-host still running).
        reset_in_memory_registry_for_restart_simulation();
        init_state_dir(tmp.path()).unwrap();
        let adopted = adopt_all(|_| Ok(())).await;
        assert_eq!(adopted, 1);

        // Verify adoption recovered the EXACT original host_incarnation (`P1 #11`)!
        let adopted_entry = lookup_session_entry_by_uuid(uuid::Uuid::from_bytes(sid_alive.0))
            .expect("adopted entry present");
        assert_eq!(
            adopted_entry.host_incarnation, original_incarnation,
            "adopt_all must preserve exact original host_incarnation from HostHelloFrame"
        );

        // Verify WAL promoted `op_alive -> Opened(sid_alive, original_incarnation)` and marked `op_absent -> Failed`!
        let wal_after = open_session_wal().expect("reopen wal");
        let rec_alive = wal_after
            .get(&desc_alive.principal, op_alive)
            .unwrap()
            .expect("alive wal entry");
        assert!(matches!(
            rec_alive.state,
            open_wal::OpenEntryState::Opened {
                session_id,
                host_incarnation,
                ..
            } if session_id == sid_alive && host_incarnation == original_incarnation
        ));

        let rec_absent = wal_after
            .get(&desc_alive.principal, op_absent)
            .unwrap()
            .expect("absent wal entry");
        assert!(matches!(
            rec_absent.state,
            open_wal::OpenEntryState::Failed { .. }
        ));

        // Clean up live host cleanly.
        let _ = terminate_entry(&entry_alive, TerminateReason::Shutdown).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[tokio::test]
    async fn open_wal_canonical_digest_survives_restart_retry_and_rejects_payload_mismatch() {
        let _guard = SSH_PERSIST_TEST_LOCK.lock().await;
        reset_in_memory_registry_for_restart_simulation();
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc1 = make_test_descriptor("org-wal-retry", "SHA256:wal-retry", 600_000);
        let sid_original = desc1.sid;
        let spec = SpawnSpec {
            mode: SessionMode::Pty,
            command: Some("sleep 30".into()),
            term: "xterm-256color".into(),
            cols: 120,
            rows: 36,
            run_as: RunAsDescriptor::Daemon,
            env: Vec::new(),
            ring_bytes: DEFAULT_RING_BYTES as u32,
        };
        let opts = SpawnV2Options {
            name: Some("build-box".into()),
            tags: vec!["prod".into()],
            record_opt_out: false,
            ..Default::default()
        };

        // Compute canonical digest for the original request and a retried request that has
        // DIFFERENT ephemeral `sid`, `created_ms`, and `deadline_ms` (`P1 #10`).
        let mut desc_retry = make_test_descriptor("org-wal-retry", "SHA256:wal-retry", 900_000);
        desc_retry.created_ms = desc1.created_ms.saturating_add(45_000);
        desc_retry.deadline_ms = desc1.deadline_ms.saturating_add(45_000);
        assert_ne!(desc1.sid, desc_retry.sid);
        let d1 = compute_open_session_request_digest(&desc1, &spec, &opts);
        let d2 = compute_open_session_request_digest(&desc_retry, &spec, &opts);
        assert_eq!(
            d1, d2,
            "canonical WAL request_digest must be invariant across retry timestamps and random sid"
        );

        // Start a real session and commit its WAL entry with `op_id`.
        let op_id = uuid::Uuid::new_v4();
        let now = now_unix_ms();
        let wal = open_session_wal().expect("open wal");
        assert_eq!(
            wal.begin_opening(
                &desc1.principal,
                op_id,
                sid_original,
                d1,
                now,
                now + 600_000,
                now,
            )
            .unwrap(),
            open_wal::BeginOpeningDecision::Proceed {
                preassigned_session_id: sid_original
            }
        );
        let (entry, _secret, stream, host_task) =
            start_real_pty_host_session(desc1.clone(), Some("sleep 30".into())).await;
        drop(stream);
        wal.commit_opened(
            &desc1.principal,
            op_id,
            sid_original,
            entry.host_incarnation,
            now + 50,
        )
        .unwrap();

        // Simulate full daemon restart + adoption!
        reset_in_memory_registry_for_restart_simulation();
        init_state_dir(tmp.path()).unwrap();
        assert_eq!(adopt_all(|_| Ok(())).await, 1);

        // Retry `spawn_session_idempotent_v2` with the same logical request & `operation_id`
        // after restart: MUST replay `AlreadyStarted(sid_original)` without spawning a second host!
        let mut retry_opts = opts.clone();
        retry_opts.open_envelope = Some(OpenSessionWalEnvelope {
            operation_id: op_id,
            issued_at_unix_ms: now + 5_000,
            expires_at_unix_ms: now + 605_000,
            caller_request_digest: None,
        });
        let outcome = spawn_session_idempotent_v2(
            desc_retry.clone(),
            spec.clone(),
            Some(SessionId(*op_id.as_bytes())),
            retry_opts,
        )
        .await
        .expect("idempotent retry after restart should replay cleanly");
        assert!(
            matches!(outcome, IdempotentSpawnOutcome::AlreadyStarted(sid) if sid == sid_original),
            "expected AlreadyStarted({sid_original:?})"
        );

        // Reusing the SAME `operation_id` with a DIFFERENT command MUST fail closed as Conflict!
        let mut conflicting_spec = spec;
        conflicting_spec.command = Some("echo different-cmd".into());
        let mut conflict_opts = opts;
        conflict_opts.open_envelope = Some(OpenSessionWalEnvelope {
            operation_id: op_id,
            issued_at_unix_ms: now + 6_000,
            expires_at_unix_ms: now + 606_000,
            caller_request_digest: None,
        });
        let conflict_res = spawn_session_idempotent_v2(
            desc_retry,
            conflicting_spec,
            Some(SessionId(*op_id.as_bytes())),
            conflict_opts,
        )
        .await;
        assert!(
            matches!(conflict_res, Err(RefuseReason::Policy { .. })),
            "conflicting payload with same operation_id must fail closed"
        );

        let _ = terminate_entry(&entry, TerminateReason::Shutdown).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unacknowledged_recording_quota_revocation_retains_broker_reservation_until_acked() {
        let _guard = SSH_PERSIST_TEST_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        init_state_dir(tmp.path()).unwrap();

        let desc = make_test_descriptor("org-f4-ack", "SHA256:f4-ack", 600_000);
        let (entry, _secret, _stream, host_task) =
            start_real_pty_host_session(desc.clone(), Some("sleep 20".into())).await;
        let session_uuid = uuid::Uuid::from_bytes(entry.sid.0);

        // Reserve active recording quota for this session in the shared broker.
        let broker = resource_broker();
        let _ = broker.admit_session(session_uuid, 64 * 1024, 64 * 1024);
        let granted = broker
            .allocate_recording_budget_for_session(session_uuid, 4_096)
            .unwrap();
        assert!(granted > 0);
        let reserved_before = broker.usage_snapshot().reserved_recording_quota_bytes;
        assert!(reserved_before >= granted);

        // 1. Failed / unacknowledged IPC (wrong incarnation -> host never ACKs!) MUST retain reservation!
        let wrong_inc = uuid::Uuid::new_v4();
        let failed = revoke_session_recording_quota_confirmed(session_uuid, wrong_inc, 0).await;
        assert!(failed.is_err());
        assert_eq!(
            broker.usage_snapshot().reserved_recording_quota_bytes,
            reserved_before,
            "unacknowledged/failed quota revocation MUST retain broker reservation"
        );

        // 2. Confirmed IPC against live host returns explicit ACK and releases reserved quota!
        let ack =
            revoke_session_recording_quota_confirmed(session_uuid, entry.host_incarnation, 0)
                .await
                .expect("live host must ACK recording quota revocation");
        assert_eq!(ack.applied_budget_bytes, 0);
        assert!(
            broker.usage_snapshot().reserved_recording_quota_bytes
                <= reserved_before.saturating_sub(granted),
            "explicit host ACK must release unused reserved recording quota"
        );

        let _ = terminate_entry(&entry, TerminateReason::Shutdown).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), host_task).await;
        broker.release_session(session_uuid);
    }
}
