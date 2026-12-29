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
        c2s_gen: u64,
        base_offset: u64,
        upto: u64,
        bytes: Vec<u8>,
    },
    /// FIFO barrier signalling that all preceding `StdinOp::Data` writes have
    /// finished writing to the PTY and emitted their `StdinAck` events.
    DrainBarrier,
    Eof,
}

#[cfg(feature = "ssh-server")]
struct PendingControllerAttach {
    conn_id: u64,
    req: AttachStartV2,
    v2_reply: bool,
    deadline: tokio::time::Instant,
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
    /// Set to `true` once this IPC connection opts into v2 frames (`0x90..=0x94`).
    /// Prevents sending unknown `IPC_V2_META_PUSH` (`0x93`) frames to legacy v1
    /// `IpcFrame::read_from` callers!
    v2_capable: bool,
}

#[cfg(feature = "ssh-server")]
enum InternalEvent {
    PtyOutput(Vec<u8>),
    PtyExited(ExitStatusInfo),
    StdinAck { conn_id: u64, c2s_gen: u64, upto: u64 },
    StdinWriteFailed { conn_id: u64, c2s_gen: u64, written_upto: u64 },
    StdinDrainComplete,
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
    c2s: C2sWriteTracker,
    /// Monotonic generation bumped whenever unconfirmed in-flight c2s writes are
    /// rolled back on controller takeover/switch so stale late `StdinAck`s from
    /// an abandoned generation can never corrupt the new controller's offset.
    c2s_gen: u64,
    /// Controller attach parked briefly while draining in-flight PTY stdin writes
    /// before publishing `c2s_acked` to the incoming controller.
    pending_controller_attach: Option<PendingControllerAttach>,
    /// Highest contiguous c2s byte offset accepted into host tracker / spillover.
    received_offset: u64,
    /// Highest c2s byte offset handed to the PTY writer task.
    queued_offset: u64,
    /// Highest c2s byte offset actually written & flushed to the PTY slave fd.
    written_offset: u64,
    /// Highest s2c stdout offset acknowledged by the active viewer.
    s2c_acked: u64,
    stdin_eof: bool,
    pty_handle: Option<crate::pty::PtyHandle>,
    /// Bounded non-blocking channel to dedicated PTY stdin writer task so full
    /// PTY stdin buffers NEVER stall `Terminate` or deadline ticks!
    stdin_tx: Option<mpsc::Sender<StdinOp>>,
    /// Spillover queue when `stdin_tx` is momentarily full: prevents silently
    /// dropping an in-order input chunk.
    pending_stdin: std::collections::VecDeque<(u64, u64, Vec<u8>)>,
    sig_tx: Option<mpsc::Sender<SignalKind>>,
    pty_kill_tx: Option<tokio::sync::oneshot::Sender<u32>>,
    pty_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    child_pid: Option<u32>,
    /// Set to `true` the instant `PtyProcess::spawn_with_env` succeeds so we
    /// know with certainty whether a child process was ever created.
    child_ever_spawned: bool,
    exit_status: Option<ExitStatusInfo>,
    /// Monotonic attachment fence preventing stale epochs & make-before-break self-supersession.
    fence: AttachmentFence,
    /// Active attached controller IPC connection `(conn_id, candidate_id, tx)`.
    active_attach: Option<(u64, [u8; 16], mpsc::Sender<OutboundIpc>)>,
    /// Read-only watcher connections (`AttachRole::Watch`) — never renew writer lease or reset detach TTL.
    watchers: std::collections::HashMap<u64, mpsc::Sender<OutboundIpc>>,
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
    /// Bounded recent completed command blocks (`<= 100`) ready for directory emission.
    completed_command_blocks:
        std::collections::VecDeque<meshharbor_node_core::session::CommandBlockRecord>,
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
            c2s: C2sWriteTracker::new(),
            c2s_gen: 0,
            pending_controller_attach: None,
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
            fence: AttachmentFence::new(),
            active_attach: None,
            watchers: std::collections::HashMap::new(),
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
        })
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
            c2s_next: self.c2s.written_offset(),
            attached: self.active_attach.is_some(),
            child_pid: self.child_pid,
            exit_status: self.exit_status.clone(),
            persist: self.persist.clone(),
            scope_unit: self.scope_unit.clone(),
            job_name: self.job_name.clone(),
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

    /// Ingest raw PTY output bytes with exact `[0, N)` snapshot ordering (`I7`, `I12`):
    ///
    /// 1. Flush any elapsed flood-coalescer window BEFORE pushing or applying `data`,
    ///    so a `SnapshotNeeded { end_seq }` for the prior window captures state
    ///    strictly after `[0, end_seq)` and BEFORE byte `end_seq`!
    /// 2. Push `data` into `ring` and enqueue bounded `64 KiB` slices for `profile_vt`.
    /// 3. Apply at most one `64 KiB` slice immediately, yielding remaining slices to
    ///    the event loop so control/input/terminate are never starved.
    fn ingest_pty_output(&mut self, data: Vec<u8>, now_ms: u64) {
        if let Some(prev_flushed) = self.flood_coalescer.flush_due(now_ms) {
            self.emit_coalesced(prev_flushed);
        }
        let seq = self.ring.push(&data);
        self.vt.process(&data);
        for blk in self.command_tracker.feed_pty_output(&data, now_ms) {
            self.record_completed_command_block(blk);
        }
        if !data.is_empty() {
            self.vt_parse_backlog.push_back(data.clone());
            self.drain_one_vt_slice();
        }
        self.arbiter.set_output_cursor(
            self.profile_vt.output_generation(),
            self.ring.head_offset(),
        );
        if let Some(coalesced) = self.flood_coalescer.ingest(seq, &data, now_ms) {
            self.emit_coalesced(coalesced);
        }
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
            c2s_acked: self.c2s.written_offset(),
            attached_clients: u32::from(self.active_attach.is_some()),
            watcher_clients: self.watchers.len() as u32,
            alt_screen: self.vt.is_alternate_screen(),
            child_pid: self.child_pid,
            state: self.state,
            persistence: self.persistence.clone(),
            ttl: self.ttl,
            expires_at_ms: self.expires_at_ms,
            text,
        }
    }

    fn record_completed_command_block(
        &mut self,
        block: meshharbor_node_core::session::CommandBlockRecord,
    ) {
        if self.completed_command_blocks.len() >= 100 {
            self.completed_command_blocks.pop_front();
        }
        self.completed_command_blocks.push_back(block);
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
            self.cached_cwd = cwd;
            self.cached_fg_process = fg_process;
            self.cached_fg_cmdline = fg_cmdline;
            self.cached_title = title;
            self.meta_revision = self.meta_revision.saturating_add(1);
        }
        changed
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
                    let _ = tx.try_send(signal);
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
                    self.fence.release_owner(old_cand);
                    self.enter_detached_state();
                    self.disconnect_conn(old_id);
                    self.meta_revision = self.meta_revision.saturating_add(1);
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

        // Dedicated single-owner OS writer task (`I5`): executes single low-level
        // `write_once()` (`libc::write` / `WriteFile`) calls and reports exact
        // `written_offset += n` IMMEDIATELY on every partial or full write return
        // so a mid-buffer error NEVER replays an already-written prefix!
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(256);
        self.stdin_tx = Some(stdin_tx);
        let ack_tx = ev_tx.clone();
        tokio::spawn(async move {
            while let Some(op) = stdin_rx.recv().await {
                match op {
                    StdinOp::Data {
                        conn_id: cid,
                        c2s_gen,
                        base_offset,
                        upto,
                        bytes,
                    } => {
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
                                    let partial_upto = base_offset
                                        .saturating_add(written as u64)
                                        .min(upto);
                                    let _ = ack_tx
                                        .send(InternalEvent::StdinAck {
                                            conn_id: cid,
                                            c2s_gen,
                                            upto: partial_upto,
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
                            let written_upto = base_offset
                                .saturating_add(written as u64)
                                .min(upto);
                            let _ = ack_tx
                                .send(InternalEvent::StdinWriteFailed {
                                    conn_id: cid,
                                    c2s_gen,
                                    written_upto,
                                })
                                .await;
                            break;
                        }
                        if bytes.is_empty() {
                            let _ = ack_tx
                                .send(InternalEvent::StdinAck {
                                    conn_id: cid,
                                    c2s_gen,
                                    upto,
                                })
                                .await;
                        }
                    }
                    StdinOp::DrainBarrier => {
                        let _ = ack_tx.send(InternalEvent::StdinDrainComplete).await;
                    }
                    StdinOp::Eof => {
                        break;
                    }
                }
            }
            let _ = ack_tx.send(InternalEvent::StdinWriterClosed).await;
        });

        let (sig_tx, mut sig_rx) = mpsc::channel::<SignalKind>(16);
        self.sig_tx = Some(sig_tx);

        // Spawn reader + waiter task owning `pty` so kill signal works cleanly.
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
                                SignalKind::Int => libc::SIGINT,
                                SignalKind::Term => libc::SIGTERM,
                                SignalKind::Hup => libc::SIGHUP,
                                SignalKind::Kill => libc::SIGKILL,
                            };
                            let _ = pty.signal_group(c_sig);
                        }
                        #[cfg(windows)]
                        {
                            match sig {
                                SignalKind::Int => {
                                    let _ = pty.handle().send_ctrl_c();
                                }
                                SignalKind::Term | SignalKind::Hup | SignalKind::Kill => {
                                    break pty
                                        .terminate_and_wait()
                                        .await
                                        .map_err(|e| format!("child PTY terminate_and_wait failed: {e}"))?;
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
            let _ = out_tx
                .send(InternalEvent::PtyExited(ExitStatusInfo::from_ssh_u32(
                    exit_code,
                )))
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

    fn has_unconfirmed_stdin(&self) -> bool {
        self.c2s.in_flight_end() > self.c2s.written_offset()
    }

    fn verify_conn_proof_peek(&self, conn_id: u64, server_proof: &[u8; 32]) -> bool {
        let Some(auth) = self.conn_auth.get(&conn_id) else {
            return false;
        };
        match (
            self.resume_secret.as_deref(),
            auth.server_nonce,
            auth.client_nonce,
        ) {
            (Some(secret), Some(server_nonce), Some(client_nonce)) => verify_server_proof(
                secret,
                &self.descriptor.sid,
                &client_nonce,
                &server_nonce,
                server_proof,
            ),
            _ => false,
        }
    }

    /// Park an authenticated non-watcher controller attach briefly if in-flight
    /// PTY stdin writes are draining, so `c2s_acked` reflects the exact drained
    /// `written_offset` before publishing `Attached` / `AttachedV2` to the new
    /// controller!
    fn schedule_or_handle_attach(&mut self, conn_id: u64, req: AttachStartV2, v2_reply: bool) {
        if req.role != AttachRole::Watch
            && self.stdin_tx.is_some()
            && self.has_unconfirmed_stdin()
            && self.verify_conn_proof_peek(conn_id, &req.server_proof)
        {
            self.pending_stdin.clear();
            if self.pending_controller_attach.is_some() {
                self.complete_pending_controller_attach();
            }
            if self.has_unconfirmed_stdin() {
                if let Some(tx) = &self.stdin_tx {
                    let _ = tx.try_send(StdinOp::DrainBarrier);
                }
                self.pending_controller_attach = Some(PendingControllerAttach {
                    conn_id,
                    req,
                    v2_reply,
                    deadline: tokio::time::Instant::now() + Duration::from_millis(200),
                });
                return;
            }
        }
        self.handle_attach_inner(conn_id, req, v2_reply);
    }

    fn complete_pending_controller_attach(&mut self) {
        if let Some(pending) = self.pending_controller_attach.take() {
            if self.conns.contains_key(&pending.conn_id) {
                self.handle_attach_inner(pending.conn_id, pending.req, pending.v2_reply);
            }
        }
    }

    fn apply_stdin_ack(&mut self, conn_id: u64, c2s_gen: u64, upto: u64) {
        if c2s_gen != self.c2s_gen {
            return;
        }
        let confirmed = self.c2s.confirm_written(upto);
        self.written_offset = confirmed;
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
        if self.pending_controller_attach.is_some() {
            if !self.has_unconfirmed_stdin() {
                self.complete_pending_controller_attach();
            }
        } else {
            self.drain_pending_stdin();
        }
    }

    fn apply_stdin_write_failed(&mut self, conn_id: u64, c2s_gen: u64, written_upto: u64) {
        if c2s_gen != self.c2s_gen {
            return;
        }
        let committed = self.c2s.rollback_unwritten_after(written_upto);
        self.written_offset = committed;
        self.queued_offset = committed;
        self.received_offset = committed;
        self.send_to_conn(
            conn_id,
            IpcFrame::Wire(WireFrame::Ack {
                stream: STREAM_STDIN,
                upto: committed,
            }),
        );
        if self.pending_controller_attach.is_some() {
            self.complete_pending_controller_attach();
        }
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

        let is_watcher = matches!(action, CandidateAction::AttachedWatcher { .. });
        let effective_epoch = if is_watcher {
            self.fence.current_epoch().value()
        } else {
            let Ok(promoted) = self.fence.promote_candidate(req.candidate_id) else {
                self.disconnect_conn(conn_id);
                return;
            };
            // Preempt any prior active attachment cleanly:
            // - `SameOwnerStaged` (make-before-break candidate dial from the SAME
            //   client): hand over quietly WITHOUT sending `NoticeKind::Superseded`
            //   (prevents self-supersession!).
            // - `TakeoverStaged`: explicitly notify the old controller with `Superseded`!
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
            promoted.value()
        };

        // Flush any buffered flood coalescer bytes into the live stream before snapshot/replay.
        let _ = self.flood_coalescer.force_flush();

        let offline_secs = self
            .detached_since
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        if !is_watcher {
            self.detached_since = None;
            self.orphan_since = None;
        }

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
        // On controller switch / takeover, clear unsubmitted spillover from the
        // previous controller and align dedup `in_flight_end` strictly to the
        // exact committed `written_offset` BEFORE publishing `c2s_acked` so the
        // new controller's first command (e.g. `echo\n`) can NEVER be sliced!
        if !is_watcher {
            self.pending_stdin.clear();
            if self.c2s.in_flight_end() > self.c2s.written_offset() {
                self.c2s.rollback_unwritten();
                self.queued_offset = self.c2s.written_offset();
                self.received_offset = self.c2s.written_offset();
                self.c2s_gen = self.c2s_gen.wrapping_add(1);
            }
        }
        let c2s_acked = self.c2s.written_offset();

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
            if !is_watcher {
                self.fence.release_owner(req.candidate_id);
                self.enter_detached_state();
            }
            return;
        }

        match snapshot_payload {
            Some((exact_snap, bytes)) => {
                let alt = exact_snap.terminal_profile.active_is_alternate;
                if tx
                    .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Snapshot {
                        at_seq: exact_snap.at_offset,
                        alt_screen: alt,
                        cols: exact_snap.cols,
                        rows: exact_snap.rows,
                        bytes,
                    })))
                    .is_err()
                {
                    self.disconnect_conn(conn_id);
                    if !is_watcher {
                        self.fence.release_owner(req.candidate_id);
                        self.enter_detached_state();
                    }
                    return;
                }
                // Force SIGWINCH redraw in alternate-screen TUI apps (controller only).
                if !is_watcher && alt && let Some(handle) = &self.pty_handle {
                    let tweak = if cols > 2 { cols - 1 } else { cols + 1 };
                    let _ = handle.resize(crate::pty::WinSize { cols: tweak, rows });
                }
            }
            None => {
                let start = req.last_rx.max(self.ring.base_offset());
                if let Some(missed) = self.ring.read_from(start) {
                    // Suppress historical OSC 52 clipboard side effects during replay.
                    let is_replaying_history = start < self.ring.head_offset();
                    let replay_bytes = if is_replaying_history {
                        suppress_osc52_in_replay(&missed)
                    } else {
                        missed
                    };
                    // Advance seq using the original ring length so client cursor aligns
                    // accurately with `self.ring.head_offset()` even when OSC 52 was stripped!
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
                            self.disconnect_conn(conn_id);
                            if !is_watcher {
                                self.fence.release_owner(req.candidate_id);
                                self.enter_detached_state();
                            }
                            return;
                        }
                        seq = send_seq.saturating_add(chunk.len() as u64);
                    }
                }
            }
        }

        // Apply controller's current geometry (watchers NEVER resize the PTY!).
        if !is_watcher {
            let xp = if req.xpixel > 0 { req.xpixel } else { auth.xpixel };
            let yp = if req.ypixel > 0 { req.ypixel } else { auth.ypixel };
            self.vt.resize(cols, rows);
            self.profile_vt.resize(cols, rows, 0);
            if let Some(handle) = &self.pty_handle {
                let _ = handle.resize_with_pixels(crate::pty::WinSize { cols, rows }, xp, yp);
            }
        }

        if let Some(status) = &self.exit_status
            && tx
                .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Exited(
                    status.clone(),
                ))))
                .is_err()
        {
            self.disconnect_conn(conn_id);
            if !is_watcher {
                self.fence.release_owner(req.candidate_id);
                self.enter_detached_state();
            }
            return;
        }

        if is_watcher {
            self.watchers.insert(conn_id, tx);
        } else {
            self.active_attach = Some((conn_id, req.candidate_id, tx));
        }
        self.meta_revision = self.meta_revision.saturating_add(1);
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
                if self.stdin_eof || self.pending_controller_attach.is_some() {
                    self.send_to_conn(
                        conn_id,
                        IpcFrame::Wire(WireFrame::Ack {
                            stream: STREAM_STDIN,
                            upto: self.written_offset,
                        }),
                    );
                } else if self.stdin_tx.is_some() {
                    self.drain_pending_stdin();
                    if self.pending_stdin.is_empty()
                        && let Some(tx) = &self.stdin_tx
                        && let Ok(permit) = tx.try_reserve()
                    {
                        let (fresh_slice, upto) = self.c2s.queue_fresh(seq, &bytes);
                        let fresh = fresh_slice.to_vec();
                        self.queued_offset = upto;
                        self.received_offset = self.received_offset.max(upto);
                        if fresh.is_empty() {
                            drop(permit);
                            self.send_to_conn(
                                conn_id,
                                IpcFrame::Wire(WireFrame::Ack {
                                    stream: STREAM_STDIN,
                                    upto: self.c2s.written_offset(),
                                }),
                            );
                        } else {
                            let base_offset = upto.saturating_sub(fresh.len() as u64);
                            permit.send(StdinOp::Data {
                                conn_id,
                                c2s_gen: self.c2s_gen,
                                base_offset,
                                upto,
                                bytes: fresh,
                            });
                        }
                    } else if self.pending_stdin.len() < 256 {
                        if seq <= self.received_offset {
                            self.received_offset =
                                self.received_offset.max(seq.saturating_add(bytes.len() as u64));
                        }
                        self.pending_stdin.push_back((conn_id, seq, bytes));
                        self.drain_pending_stdin();
                    } else {
                        // Overflow past bounded spillover: do NOT advance dedup
                        // or written_offset past the rejected chunk.
                        self.send_to_conn(
                            conn_id,
                            IpcFrame::Wire(WireFrame::Ack {
                                stream: STREAM_STDIN,
                                upto: self.written_offset,
                            }),
                        );
                    }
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
                let (cols, rows) = clamp_dims(cols, rows);
                self.vt.resize(cols, rows);
                self.profile_vt.resize(cols, rows, 0);
                if let Some(handle) = &self.pty_handle {
                    let _ = handle.resize(crate::pty::WinSize { cols, rows });
                }
            }
            WireFrame::ResizePx {
                cols,
                rows,
                xpixel,
                ypixel,
            } if is_active => {
                let (cols, rows) = clamp_dims(cols, rows);
                self.vt.resize(cols, rows);
                self.profile_vt.resize(cols, rows, 0);
                if let Some(handle) = &self.pty_handle {
                    let _ = handle.resize_with_pixels(
                        crate::pty::WinSize { cols, rows },
                        xpixel,
                        ypixel,
                    );
                }
            }
            WireFrame::Signal { signal } if is_active => {
                if let Some(tx) = &self.sig_tx {
                    let _ = tx.try_send(signal);
                }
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
                self.enter_detached_state();
                self.meta_revision = self.meta_revision.saturating_add(1);
            }
            WireFrame::Terminate if is_active => {
                if let Some(status) = self.exit_status.clone() {
                    self.termination_phase = TerminationPhase::Closed;
                    self.send_to_active(IpcFrame::Wire(WireFrame::Exited(status)));
                    return true;
                }
                self.terminating_for_client = true;
                self.terminating_deadline = Some(Instant::now() + Duration::from_secs(2));
                self.terminate_child(1500);
            }
            _ => {}
        }
        false
    }

    fn drain_pending_stdin(&mut self) {
        while let Some((conn_id, seq, bytes)) = self.pending_stdin.front() {
            let Some(tx) = &self.stdin_tx else {
                self.pending_stdin.clear();
                break;
            };
            let Ok(permit) = tx.try_reserve() else {
                break;
            };
            let (fresh_slice, upto) = self.c2s.queue_fresh(*seq, bytes);
            let fresh = fresh_slice.to_vec();
            self.queued_offset = upto;
            self.received_offset = self.received_offset.max(upto);
            let cid = *conn_id;
            self.pending_stdin.pop_front();
            if fresh.is_empty() {
                drop(permit);
                self.send_to_conn(
                    cid,
                    IpcFrame::Wire(WireFrame::Ack {
                        stream: STREAM_STDIN,
                        upto: self.c2s.written_offset(),
                    }),
                );
            } else {
                let base_offset = upto.saturating_sub(fresh.len() as u64);
                permit.send(StdinOp::Data {
                    conn_id: cid,
                    c2s_gen: self.c2s_gen,
                    base_offset,
                    upto,
                    bytes: fresh,
                });
            }
        }
        self.try_close_stdin_on_eof();
    }

    fn try_close_stdin_on_eof(&mut self) {
        if self.stdin_eof && self.pending_stdin.is_empty() {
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

    loop {
        let is_flooding = core.flood_coalescer.is_flooding();
        let has_vt_backlog = !core.vt_parse_backlog.is_empty();
        let pending_attach_deadline = core.pending_controller_attach.as_ref().map(|p| p.deadline);
        tokio::select! {
            biased;
            _ = async {
                match pending_attach_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            }, if pending_attach_deadline.is_some() => {
                core.complete_pending_controller_attach();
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
                    InternalEvent::PtyExited(status) => {
                        if let Some(flushed) = core.flood_coalescer.force_flush() {
                            core.emit_coalesced(flushed);
                        }
                        core.flush_vt_backlog();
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
                        core.broadcast_output_frame(IpcFrame::Wire(WireFrame::Exited(status)));
                        if core.terminating_for_client {
                            flush_terminal_frame = true;
                            break;
                        }
                    }
                    InternalEvent::StdinAck {
                        conn_id,
                        c2s_gen,
                        upto,
                    } => {
                        // Advance `c2s_acked` STRICTLY AFTER low-level OS write_once accepts bytes!
                        core.apply_stdin_ack(conn_id, c2s_gen, upto);
                    }
                    InternalEvent::StdinWriteFailed { conn_id, c2s_gen, written_upto } => {
                        // Commit partial prefix accepted before error and roll back ONLY the unwritten suffix (`I5`)!
                        core.apply_stdin_write_failed(conn_id, c2s_gen, written_upto);
                    }
                    InternalEvent::StdinDrainComplete => {
                        core.complete_pending_controller_attach();
                    }
                    InternalEvent::StdinWriterClosed => {
                        core.c2s.rollback_unwritten();
                        core.queued_offset = core.c2s.written_offset();
                        core.received_offset = core.c2s.written_offset();
                        core.c2s_gen = core.c2s_gen.wrapping_add(1);
                        core.stdin_tx = None;
                        core.pending_stdin.clear();
                        core.complete_pending_controller_attach();
                    }
                    InternalEvent::ConnDropped(conn_id) => {
                        core.conn_auth.remove(&conn_id);
                        core.watchers.remove(&conn_id);
                        core.conns.remove(&conn_id);
                        if core
                            .pending_controller_attach
                            .as_ref()
                            .is_some_and(|p| p.conn_id == conn_id)
                        {
                            core.pending_controller_attach = None;
                        }
                        if core
                            .active_attach
                            .as_ref()
                            .is_some_and(|(id, _, _)| *id == conn_id)
                        {
                            if let Some((_, cand, _)) = core.active_attach.take() {
                                core.fence.release_owner(cand);
                            }
                            core.enter_detached_state();
                        }
                        if core.conns.is_empty() {
                            core.enter_orphan_state();
                        }
                    }
                    InternalEvent::ClientFrame { conn_id, frame } => {
                        match frame {
                            IpcFrame::Terminate(t) => {
                                exit_wait_budget =
                                    Duration::from_millis(u64::from(t.grace_ms.min(5000)) + 1500);
                                terminate_ack_tx = core.conn_tx(conn_id);
                                core.terminate_child(t.grace_ms);
                                break;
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
                            _ => {}
                        }
                    }
                }
            }
            _ = flood_tick.tick(), if is_flooding => {
                if let Some(flushed) = core.flood_coalescer.flush_due(now_unix_ms()) {
                    core.emit_coalesced(flushed);
                }
            }
            _ = tokio::task::yield_now(), if has_vt_backlog => {
                core.drain_one_vt_slice();
            }
            _ = tick.tick() => {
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
                if core.terminating_deadline.is_some_and(|d| Instant::now() >= d) {
                    // Client terminate grace elapsed: force-terminate & reap child
                    // below and still deliver `WireFrame::Exited` before closing.
                    flush_terminal_frame = true;
                    exit_wait_budget = Duration::from_millis(1500);
                    core.terminate_child(0);
                    break;
                }
                if core.should_expire().is_some() {
                    exit_wait_budget = Duration::from_millis(3000);
                    core.terminate_child(1500);
                    break;
                }
            }
        }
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
                    Ok(Some((ty, body))) if (0x90..=0x9F).contains(&ty) => {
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
        assert!(stdin_rx.try_recv().is_ok());

        // Reattaching BEFORE StdinAck must report c2s_acked == 0, NOT 8!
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
        match rx1.try_recv().unwrap() {
            OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Attached(a))) => {
                assert_eq!(a.c2s_acked, 0);
            }
            _ => panic!("expected Attached"),
        }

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

        // 2. Controller 1 writes 3 unconfirmed bytes ("abc") — NOT yet confirmed by StdinAck!
        assert!(!core.handle_wire(
            1,
            WireFrame::Data {
                stream: STREAM_STDIN,
                seq: 0,
                bytes: b"abc".to_vec(),
            },
        ));
        assert_eq!(core.c2s.in_flight_end(), 3);
        assert_eq!(core.c2s.written_offset(), 0);
        let stale_gen = match stdin_rx.try_recv().unwrap() {
            StdinOp::Data {
                c2s_gen,
                upto,
                bytes,
                ..
            } => {
                assert_eq!(upto, 3);
                assert_eq!(bytes, b"abc");
                c2s_gen
            }
            _ => panic!("expected StdinOp::Data"),
        };

        // 3. Controller 2 takes over while those 3 bytes remain unconfirmed!
        let (mut rx2, _c2) = insert_conn(&mut core, 2);
        let req2 = prep_attach(&mut core, 2, AttachRole::Takeover, 2, cand_b);
        core.handle_attach_v2(2, req2);
        let attached_v2: AttachedV2Host = match rx2.try_recv().unwrap() {
            OutboundIpc::Raw(IPC_V2_ATTACHED, body) => serde_json::from_slice(&body).unwrap(),
            other => panic!("expected AttachedV2Host, got {:?}", std::mem::discriminant(&other)),
        };
        assert_eq!(attached_v2.c2s_acked, 0);
        assert_eq!(
            core.c2s.in_flight_end(),
            attached_v2.c2s_acked,
            "dedup offset must equal published c2s_acked after takeover"
        );

        // Late stale StdinAck from gen 0 MUST be ignored and not corrupt controller 2's offsets!
        core.apply_stdin_ack(1, stale_gen, 3);
        assert_eq!(core.c2s.written_offset(), 0);
        assert_eq!(core.c2s.in_flight_end(), 0);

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
                c2s_gen,
                upto,
                bytes,
                ..
            } => {
                assert_eq!(conn_id, 2);
                assert_ne!(c2s_gen, stale_gen);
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
        let (gen1, upto1) = match stdin_rx.try_recv().unwrap() {
            StdinOp::Data {
                c2s_gen,
                upto,
                bytes,
                ..
            } => {
                assert_eq!(bytes, b"xyz");
                (c2s_gen, upto)
            }
            _ => panic!("expected StdinOp::Data"),
        };

        // Controller 2 requests Takeover while those 3 bytes are draining -> parks and queues DrainBarrier!
        let (mut rx2, _c2) = insert_conn(&mut core, 2);
        let req2 = prep_attach(&mut core, 2, AttachRole::Takeover, 2, cand_b);
        core.schedule_or_handle_attach(2, req2, true);
        assert!(core.pending_controller_attach.is_some());
        assert!(
            rx2.try_recv().is_err(),
            "AttachedV2 must NOT be published until in-flight writes finish draining"
        );
        assert!(matches!(stdin_rx.try_recv().unwrap(), StdinOp::DrainBarrier));

        // Once writer finishes those 3 bytes and emits StdinAck, Takeover completes with c2s_acked == 3!
        core.apply_stdin_ack(1, gen1, upto1);
        assert!(core.pending_controller_attach.is_none());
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
}
