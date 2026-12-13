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
    frame::WireFrame,
    ipc::{
        AttachStartFrame, HostHelloFrame, HostState, IpcFrame, SpawnErrorFrame, SpawnSpec,
        SpawnedFrame,
    },
    now_unix_ms,
    proof::{verify_server_proof, write_private_file},
    seq::{ByteRing, C2sHostDedup, VtScreenTracker},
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
#[cfg(feature = "ssh-server")]
pub(crate) const HOST_IPC_MAX_RESIZE_PX: u16 = 2;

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

    // 1. Parse `--meta-file <path>` BEFORE closing fds or creating runtime.
    let meta_path = match parse_meta_file_arg() {
        Some(p) => p,
        None => std::process::exit(2),
    };

    // 2. Read & immediately remove bootstrap metadata file.
    let mut meta_bytes = match std::fs::read(&meta_path) {
        Ok(b) => {
            let _ = std::fs::remove_file(&meta_path);
            b
        }
        Err(_) => std::process::exit(3),
    };
    let meta: HostBootstrapMeta = match serde_json::from_slice(&meta_bytes) {
        Ok(m) => {
            meta_bytes.zeroize();
            m
        }
        Err(_) => {
            meta_bytes.zeroize();
            std::process::exit(4);
        }
    };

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
fn parse_meta_file_arg() -> Option<PathBuf> {
    let mut it = std::env::args_os().skip(2);
    while let Some(arg) = it.next() {
        if arg == OsStr::new("--meta-file") {
            return it.next().map(PathBuf::from);
        }
    }
    None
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

/// Measure actual OS restart-survival isolation from inside the host process.
#[cfg(feature = "ssh-server")]
fn measure_persist_status(scope_unit: Option<&str>) -> PersistStatus {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
            return PersistStatus::degraded("container");
        }
        if let Some(unit) = scope_unit {
            if let Ok(cg) = std::fs::read_to_string("/proc/self/cgroup")
                && cg.contains(unit)
            {
                return PersistStatus::survives();
            }
            return PersistStatus::degraded("cgroup_escape_unverified");
        }
        if !Path::new("/run/systemd/system").exists() {
            return PersistStatus::survives();
        }
        PersistStatus::degraded("systemd_same_cgroup")
    }
    #[cfg(target_os = "macos")]
    {
        let _ = scope_unit;
        PersistStatus::survives()
    }
    #[cfg(windows)]
    {
        let _ = scope_unit;
        PersistStatus::survives()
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
        upto: u64,
        bytes: Vec<u8>,
    },
    Eof,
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
}

#[cfg(feature = "ssh-server")]
enum InternalEvent {
    PtyOutput(Vec<u8>),
    PtyExited(ExitStatusInfo),
    StdinAck { conn_id: u64, upto: u64 },
    StdinWriterClosed,
    ConnDropped(u64),
    ClientFrame { conn_id: u64, frame: IpcFrame },
}

#[cfg(feature = "ssh-server")]
enum OutboundIpc {
    Frame(IpcFrame),
    Flush(tokio::sync::oneshot::Sender<bool>),
}

#[cfg(feature = "ssh-server")]
struct HostCore {
    descriptor_json: Vec<u8>,
    descriptor: SessionDescriptor,
    seal: [u8; 32],
    resume_secret: Option<Zeroizing<[u8; 32]>>,
    persist: PersistStatus,
    scope_unit: Option<String>,
    job_name: Option<String>,
    state: HostState,
    termination_phase: TerminationPhase,
    ring: ByteRing,
    vt: VtScreenTracker,
    dedup: C2sHostDedup,
    /// Highest contiguous c2s byte offset accepted into host dedup / queued toward PTY.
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
    /// dropping an in-order input chunk (which would leave a permanent hole in
    /// `C2sHostDedup` and freeze all subsequent typing).
    pending_stdin: std::collections::VecDeque<(u64, u64, Vec<u8>)>,
    sig_tx: Option<mpsc::Sender<SignalKind>>,
    pty_kill_tx: Option<tokio::sync::oneshot::Sender<u32>>,
    pty_task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    child_pid: Option<u32>,
    /// Set to `true` the instant `PtyProcess::spawn_with_env` succeeds so we
    /// know with certainty whether a child process was ever created.
    child_ever_spawned: bool,
    exit_status: Option<ExitStatusInfo>,
    /// Active attached daemon IPC connection (at most ONE client attached).
    active_attach: Option<(u64, mpsc::Sender<OutboundIpc>)>,
    /// All currently open daemon IPC control/attach connections.
    conns: std::collections::HashMap<u64, ConnHandle>,
    /// Per-connection attach nonces & pixel geometry received before `AttachStart`.
    conn_auth: std::collections::HashMap<u64, ConnAuthState>,
    /// When the last client detached (for snapshot offline duration + detach TTL).
    detached_since: Option<Instant>,
    /// When the last daemon connection dropped (for fail-closed 10 min orphan TTL).
    orphan_since: Option<Instant>,
    /// When the child process exited (for exit linger TTL).
    exited_since: Option<Instant>,
    /// Client requested `WireFrame::Terminate`; exit host right after delivering `Exited`.
    terminating_for_client: bool,
    terminating_deadline: Option<Instant>,
    /// Monotonic deadline mirroring wall-clock `descriptor.deadline_ms`.
    deadline_at: Instant,
    deadline_warned: bool,
    detach_ttl: Duration,
    orphan_ttl: Duration,
}

#[cfg(feature = "ssh-server")]
impl HostCore {
    fn new(mut meta: HostBootstrapMeta) -> Result<Self, String> {
        let descriptor: SessionDescriptor = serde_json::from_slice(&meta.descriptor_json)
            .map_err(|e| format!("invalid descriptor json: {e}"))?;
        let resume_secret = meta.resume_secret.take().map(Zeroizing::new);
        meta.resume_secret.zeroize();
        let now_ms = now_unix_ms();
        let rem_deadline_ms = descriptor.deadline_ms.saturating_sub(now_ms);
        let max_ms = meshharbor_remote_control::models::ssh_limits::MAX_SESSION_SECS * 1000;
        let deadline_dur = Duration::from_millis(rem_deadline_ms.min(max_ms));
        let detach_ttl = Duration::from_millis(descriptor.detach_ttl_ms.min(max_ms).max(10_000));
        let orphan_ttl = Duration::from_millis(descriptor.orphan_ttl_ms.clamp(30_000, 3_600_000));
        let persist = measure_persist_status(meta.scope_unit.as_deref());
        // Only advertise `scope_unit` when we verified our own process actually
        // landed inside that systemd scope cgroup. If `systemd-run` failed and
        // fell back to `setsid`, clear `scope_unit` so the daemon never relies
        // on an inactive unit probe for an unscoped fallback process!
        let effective_scope_unit = if persist.survives_restart {
            meta.scope_unit
        } else {
            None
        };

        Ok(Self {
            descriptor_json: meta.descriptor_json,
            descriptor,
            seal: meta.seal,
            resume_secret,
            persist,
            scope_unit: effective_scope_unit,
            job_name: meta.job_name,
            state: HostState::AwaitingSpawn,
            termination_phase: TerminationPhase::Running,
            ring: ByteRing::new(DEFAULT_RING_BYTES),
            vt: VtScreenTracker::new(80, 24, 1000),
            dedup: C2sHostDedup::new(),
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
            active_attach: None,
            conns: std::collections::HashMap::new(),
            conn_auth: std::collections::HashMap::new(),
            detached_since: Some(Instant::now()),
            orphan_since: Some(Instant::now()),
            exited_since: None,
            terminating_for_client: false,
            terminating_deadline: None,
            deadline_at: Instant::now() + deadline_dur,
            deadline_warned: false,
            detach_ttl,
            orphan_ttl,
        })
    }

    fn make_hello(&self) -> IpcFrame {
        IpcFrame::HostHello(HostHelloFrame {
            ipc_min: IPC_VERSION,
            ipc_max: HOST_IPC_MAX_RESIZE_PX,
            build: env!("CARGO_PKG_VERSION").to_string(),
            descriptor_json: self.descriptor_json.clone(),
            seal: self.seal,
            state: self.state,
            s2c_head: self.ring.head_offset(),
            c2s_next: self.written_offset,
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

    fn disconnect_conn(&mut self, conn_id: u64) {
        self.conn_auth.remove(&conn_id);
        if let Some(ch) = self.conns.remove(&conn_id) {
            ch.reader_cancel.cancel();
        }
        if self.conns.is_empty() {
            self.orphan_since = Some(Instant::now());
        }
    }

    /// Send to the active viewer; if its channel is saturated or closed, drop
    /// that lagging attachment cleanly and cancel its IPC reader half so it
    /// reconnects and replays losslessly from `last_rx`.
    fn send_to_active(&mut self, frame: IpcFrame) {
        if let Some((conn_id, tx)) = &self.active_attach
            && tx.try_send(OutboundIpc::Frame(frame)).is_err()
        {
            let cid = *conn_id;
            self.active_attach = None;
            self.detached_since = Some(Instant::now());
            self.disconnect_conn(cid);
        }
    }

    fn active_tx(&self) -> Option<mpsc::Sender<OutboundIpc>> {
        self.active_attach.as_ref().map(|(_, tx)| tx.clone())
    }

    fn conn_tx(&self, conn_id: u64) -> Option<mpsc::Sender<OutboundIpc>> {
        self.conns.get(&conn_id).map(|ch| ch.tx.clone())
    }

    fn is_active_conn(&self, conn_id: u64) -> bool {
        self.active_attach
            .as_ref()
            .is_some_and(|(id, _)| *id == conn_id)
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

        // Dedicated non-blocking stdin writer task: writes to PTY slave without
        // ever stalling `HostCore` control/terminate/deadline processing!
        let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinOp>(256);
        self.stdin_tx = Some(stdin_tx);
        let ack_tx = ev_tx.clone();
        tokio::spawn(async move {
            while let Some(op) = stdin_rx.recv().await {
                match op {
                    StdinOp::Data { conn_id: cid, upto, bytes } => {
                        if !bytes.is_empty() && write_handle.write_all(&bytes).await.is_err() {
                            break;
                        }
                        let _ = ack_tx
                            .send(InternalEvent::StdinAck { conn_id: cid, upto })
                            .await;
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

    fn handle_attach(&mut self, conn_id: u64, req: AttachStartFrame) {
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

        // Preempt any prior active attachment cleanly (make-before-break!).
        if let Some((old_id, old_tx)) = self.active_attach.take()
            && old_id != conn_id
        {
            let _ = old_tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Notice(
                NoticeKind::Superseded,
            ))));
        }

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
        } else if req.snapshot_allowed && self.vt.is_healthy() {
            match self.vt.build_snapshot(gap_bytes, offline_secs) {
                Some(snap) if snap.len() <= max_snap_bytes => (ReplayKind::Snapshot, Some(snap)),
                _ => (ReplayKind::Bytes, None),
            }
        } else {
            (ReplayKind::Bytes, None)
        };

        let attached =
            WireFrame::Attached(meshharbor_node_core::pty_resume::frame::AttachedFrame {
                server_proof: req.server_proof,
                replay: replay_kind,
                gap_bytes,
                c2s_acked: self.written_offset,
            });
        if tx.try_send(OutboundIpc::Frame(IpcFrame::Wire(attached))).is_err() {
            self.disconnect_conn(conn_id);
            self.detached_since = Some(Instant::now());
            return;
        }

        match snapshot_payload {
            Some(bytes) => {
                let alt = self.vt.is_alternate_screen();
                let (vt_cols, vt_rows) = self.vt.size();
                if tx
                    .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Snapshot {
                        at_seq: self.ring.head_offset(),
                        alt_screen: alt,
                        cols: vt_cols,
                        rows: vt_rows,
                        bytes,
                    })))
                    .is_err()
                {
                    self.disconnect_conn(conn_id);
                    self.detached_since = Some(Instant::now());
                    return;
                }
                // Force SIGWINCH redraw in alternate-screen TUI apps (vim/htop/nvitop).
                if alt && let Some(handle) = &self.pty_handle {
                    let tweak = if cols > 2 { cols - 1 } else { cols + 1 };
                    let _ = handle.resize(crate::pty::WinSize { cols: tweak, rows });
                }
            }
            None => {
                let start = req.last_rx.max(self.ring.base_offset());
                if let Some(missed) = self.ring.read_from(start) {
                    let mut seq = start;
                    for chunk in missed.chunks(MAX_DATA_CHUNK) {
                        if tx
                            .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Data {
                                stream: STREAM_STDOUT,
                                seq,
                                bytes: chunk.to_vec(),
                            })))
                            .is_err()
                        {
                            self.disconnect_conn(conn_id);
                            self.detached_since = Some(Instant::now());
                            return;
                        }
                        seq = seq.saturating_add(chunk.len() as u64);
                    }
                }
            }
        }

        // Apply client's current geometry (including pixel dimensions when available).
        self.vt.resize(cols, rows);
        if let Some(handle) = &self.pty_handle {
            let _ = handle.resize_with_pixels(
                crate::pty::WinSize { cols, rows },
                auth.xpixel,
                auth.ypixel,
            );
        }

        if let Some(status) = &self.exit_status
            && tx
                .try_send(OutboundIpc::Frame(IpcFrame::Wire(WireFrame::Exited(
                    status.clone(),
                ))))
                .is_err()
        {
            self.disconnect_conn(conn_id);
            self.detached_since = Some(Instant::now());
            return;
        }

        self.active_attach = Some((conn_id, tx));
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
                if self.stdin_eof {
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
                        let fresh = self.dedup.accept(seq, &bytes).to_vec();
                        let upto = self.dedup.next_expected();
                        self.queued_offset = upto;
                        self.received_offset = self.received_offset.max(upto);
                        if fresh.is_empty() {
                            drop(permit);
                            self.send_to_conn(
                                conn_id,
                                IpcFrame::Wire(WireFrame::Ack {
                                    stream: STREAM_STDIN,
                                    upto: self.written_offset,
                                }),
                            );
                        } else {
                            permit.send(StdinOp::Data {
                                conn_id,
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
                self.active_attach = None;
                self.detached_since = Some(Instant::now());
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
            let fresh = self.dedup.accept(*seq, bytes).to_vec();
            let upto = self.dedup.next_expected();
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
                        upto: self.written_offset,
                    }),
                );
            } else {
                permit.send(StdinOp::Data {
                    conn_id: cid,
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

        // Hard deadline check (both monotonic & wall clock).
        if now >= self.deadline_at || wall_now >= self.descriptor.deadline_ms {
            return Some(TerminateReason::Expired);
        }
        if !self.deadline_warned
            && self.deadline_at.saturating_duration_since(now) <= Duration::from_secs(60)
        {
            self.deadline_warned = true;
            let in_ms = self.deadline_at.saturating_duration_since(now).as_millis() as u64;
            self.send_to_active(IpcFrame::Wire(WireFrame::Notice(
                NoticeKind::DeadlineSoon { in_ms },
            )));
        }

        // Fail-closed orphan TTL when no daemon is connected.
        if let Some(since) = self.orphan_since
            && self.conns.is_empty()
            && since.elapsed() >= self.orphan_ttl
        {
            return Some(TerminateReason::OrphanTimeout);
        }

        // Detach TTL when no client is attached.
        if let Some(since) = self.detached_since
            && self.active_attach.is_none()
            && since.elapsed() >= self.detach_ttl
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
    let mut exit_wait_budget = Duration::from_millis(2000);
    let mut flush_terminal_frame = false;
    let mut terminate_ack_tx: Option<mpsc::Sender<OutboundIpc>> = None;

    loop {
        tokio::select! {
            Some((conn_id, out_tx, reader_cancel)) = new_conn_rx.recv() => {
                core.orphan_since = None;
                let hello = core.make_hello();
                let _ = out_tx.try_send(OutboundIpc::Frame(hello));
                core.conns.insert(conn_id, ConnHandle { tx: out_tx, reader_cancel });
            }
            Some(ev) = ev_rx.recv() => {
                match ev {
                    InternalEvent::PtyOutput(data) => {
                        let seq = core.ring.push(&data);
                        core.vt.process(&data);
                        if core.active_attach.is_some() {
                            let mut off = seq;
                            for chunk in data.chunks(MAX_DATA_CHUNK) {
                                core.send_to_active(IpcFrame::Wire(WireFrame::Data {
                                    stream: STREAM_STDOUT,
                                    seq: off,
                                    bytes: chunk.to_vec(),
                                }));
                                off = off.saturating_add(chunk.len() as u64);
                            }
                        }
                    }
                    InternalEvent::PtyExited(status) => {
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
                        core.send_to_active(IpcFrame::Wire(WireFrame::Exited(status)));
                        if core.terminating_for_client {
                            flush_terminal_frame = true;
                            break;
                        }
                    }
                    InternalEvent::StdinAck { conn_id, upto } => {
                        core.written_offset = core.written_offset.max(upto);
                        core.send_to_active(IpcFrame::Wire(WireFrame::Ack {
                            stream: STREAM_STDIN,
                            upto: core.written_offset,
                        }));
                        if !core.is_active_conn(conn_id) {
                            core.send_to_conn(
                                conn_id,
                                IpcFrame::Wire(WireFrame::Ack {
                                    stream: STREAM_STDIN,
                                    upto: core.written_offset,
                                }),
                            );
                        }
                        core.drain_pending_stdin();
                    }
                    InternalEvent::StdinWriterClosed => {
                        core.stdin_tx = None;
                        core.pending_stdin.clear();
                    }
                    InternalEvent::ConnDropped(conn_id) => {
                        core.conn_auth.remove(&conn_id);
                        core.conns.remove(&conn_id);
                        if core.active_attach.as_ref().is_some_and(|(id, _)| *id == conn_id) {
                            core.active_attach = None;
                            core.detached_since = Some(Instant::now());
                        }
                        if core.conns.is_empty() {
                            core.orphan_since = Some(Instant::now());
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
                                core.send_to_active(IpcFrame::Wire(WireFrame::Notice(
                                    NoticeKind::TargetRestarting {
                                        reason: d.reason,
                                        eta_ms: d.eta_ms,
                                        to_version: d.to_version,
                                    },
                                )));
                                core.orphan_since = Some(Instant::now());
                            }
                            IpcFrame::Spawn(spec) => {
                                core.handle_spawn(conn_id, spec, &ev_tx);
                            }
                            IpcFrame::AttachStart(req) => {
                                core.handle_attach(conn_id, req);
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
                }
            }
            _ = tick.tick() => {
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
            res = IpcFrame::read_from(&mut rd) => {
                match res {
                    Ok(Some(frame)) => {
                        if ev_tx
                            .send(InternalEvent::ClientFrame { conn_id, frame })
                            .await
                            .is_err()
                        {
                            break;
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
    }
}
