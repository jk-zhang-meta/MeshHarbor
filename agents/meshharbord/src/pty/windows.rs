// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! The Windows half of [`crate::pty`] — ConPTY.
//!
//! Windows has no pty pair to open. Instead the console host owns the terminal:
//! [`CreatePseudoConsole`] hands back an `HPCON`, and a process is attached to
//! it by passing that handle through a **process-thread attribute list** on
//! `CreateProcess`. The child then talks to a real console, and the console
//! host renders VT sequences into the pipe we read.
//!
//! Three consequences worth knowing, because none of them have Unix analogues:
//!
//! * **The pipe ends are crossed.** `CreatePseudoConsole` takes the handles IT
//!   will use — the READ end of our input pipe and the WRITE end of our output
//!   pipe — and we keep the opposite ends. Handing it the wrong ones produces a
//!   session that connects and never echoes, which is a miserable thing to
//!   debug.
//! * **We must close our copies of the child's ends** after `CreateProcess`,
//!   exactly as Unix must close the pty slave: while any handle to the write
//!   end survives, our read never reports EOF and a finished session hangs.
//! * **There are no process groups.** Teardown is a job object, so closing it
//!   kills the shell *and everything it started* — the same guarantee
//!   `killpg` gives, obtained differently.
//!
//! # Async
//!
//! Anonymous pipes on Windows are synchronous, and there is no `AsyncFd`
//! equivalent to register them with. Both directions therefore run on
//! [`spawn_blocking`](tokio::task::spawn_blocking) threads with a small channel
//! in front — the same shape the Unix pumps have, one layer lower. A session is
//! two blocking threads; sessions are counted in single digits, so that is a
//! fair trade against the complexity of overlapped I/O on named pipes.

use std::io;
use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation, OpenJobObjectW,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{PtyOutputDrainStatus, WinSize, drain_output_channel_until_eof};

/// An owned Win32 handle. Closing is the only thing we need from it, but we
/// need that to be automatic — a leaked pipe end is exactly the bug that turns
/// "the session ended" into "the session hangs".
#[derive(Debug)]
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: we own this handle and drop runs once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// SAFETY: a Win32 HANDLE is just a kernel-object index; the API is thread-safe
// for the operations used here (ReadFile/WriteFile on distinct handles,
// CloseHandle once). The raw pointer inside is what makes the compiler
// conservative, not any real thread affinity.
unsafe impl Send for Owned {}
unsafe impl Sync for Owned {}

/// A pseudoconsole.
///
/// ⚠️ **Closing this is what ends the session's output stream**, and that is the
/// single biggest difference from a Unix pty. A pty master reports `EIO` — read
/// as EOF — as soon as the last process holding the slave exits. ConPTY does
/// not: the **console host** owns the write end of our output pipe and keeps it
/// open for as long as the pseudoconsole exists. A reader waiting for EOF after
/// the shell exits therefore waits forever.
///
/// So the session spawns a waiter that closes this the moment the child exits,
/// which is what lets the read pump drain and finish. Closing is idempotent
/// (the waiter and `Drop` both do it), hence the atomic rather than a plain
/// `HPCON`.
///
/// ⚠️ `HPCON` is an `isize` in windows-sys, NOT a pointer — so "empty" is `0`
/// and it is initialised with `0`, not `null_mut()`. Easy to get wrong by
/// analogy with `HANDLE`, declared right beside it as `*mut c_void`.
#[derive(Debug)]
struct PseudoConsole(std::sync::atomic::AtomicIsize);

impl PseudoConsole {
    fn get(&self) -> HPCON {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Close once, whoever gets there first.
    fn close(&self) {
        let h = self.0.swap(0, std::sync::atomic::Ordering::AcqRel);
        if h != 0 {
            // ⚠️ BLOCKS until the console host has drained what it still owes
            // the output pipe — which is why teardown kills the shell FIRST.
            // A live child keeps refilling, and this would wait on it.
            unsafe { ClosePseudoConsole(h) };
        }
    }
}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        self.close();
    }
}

unsafe impl Send for PseudoConsole {}
unsafe impl Sync for PseudoConsole {}

/// A pseudoconsole with a shell attached.
#[derive(Debug)]
pub struct PtyProcess {
    /// Kept alive for the session; the waiter closes it when the child exits.
    _pc: Arc<PseudoConsole>,
    /// Our end of the child's stdout/stderr.
    out_rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    /// Leftover bytes from a chunk larger than the caller's buffer.
    pending: Vec<u8>,
    /// The child's exit status, published by the waiter. `None` once taken.
    exit_rx: Option<tokio::sync::oneshot::Receiver<u32>>,
    /// Cached once awaited, so `wait` is safe to call more than once.
    exit: Option<u32>,
    /// Killing this kills the shell and everything it started. The HANDLE is
    /// only closed on drop — teardown goes through `TerminateJobObject`, which
    /// is idempotent and leaves the handle valid.
    job: Arc<Owned>,
    child_pid: u32,
    handle: PtyHandle,
}

#[derive(Debug)]
enum PtyWriteCmd {
    WriteAll {
        bytes: Vec<u8>,
        done: Option<tokio::sync::oneshot::Sender<io::Result<()>>>,
    },
    WriteOnce {
        bytes: Vec<u8>,
        done: tokio::sync::oneshot::Sender<io::Result<usize>>,
    },
}

/// Write + resize half, cloneable across tasks.
#[derive(Clone, Debug)]
pub struct PtyHandle {
    in_tx: mpsc::Sender<PtyWriteCmd>,
    pc: Arc<PseudoConsole>,
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", io::Error::last_os_error())
}

/// Which shell to run when the client asked for a login shell.
///
/// PowerShell 7 (`pwsh.exe`) first if installed, then Windows PowerShell
/// (`powershell.exe`), else `cmd.exe`. `%COMSPEC%` is deliberately NOT
/// consulted: it describes the DAEMON's environment (SYSTEM's), not the
/// session's.
fn default_shell() -> String {
    let mut pwsh_candidates = Vec::new();
    for var in ["ProgramFiles", "ProgramW6432"] {
        if let Ok(root) = std::env::var(var)
            && !root.trim().is_empty()
        {
            let base = root.trim_end_matches(['\\', '/']);
            pwsh_candidates.push(format!(r"{base}\PowerShell\7\pwsh.exe"));
            pwsh_candidates.push(format!(r"{base}\PowerShell\7-preview\pwsh.exe"));
            pwsh_candidates.push(format!(r"{base}\PowerShell\pwsh.exe"));
        }
    }
    pwsh_candidates.push(r"C:\Program Files\PowerShell\7\pwsh.exe".to_string());
    for cand in pwsh_candidates {
        if std::path::Path::new(&cand).exists() {
            return cand;
        }
    }
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let ps = format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\powershell.exe");
    if std::path::Path::new(&ps).exists() {
        return ps;
    }
    format!(r"{sysroot}\System32\cmd.exe")
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn clean_term_value(term: &str) -> String {
    let cleaned: String = term
        .chars()
        .filter(|&c| c != '\0' && c != '\r' && c != '\n')
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "xterm-256color".to_string()
    } else {
        cleaned
    }
}

fn build_merged_env_block(
    base_entries: Vec<Vec<u16>>,
    term: &str,
    extra_env: &[(String, String)],
) -> Vec<u16> {
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(base_entries.len() + 18);
    for raw in base_entries {
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(&raw);
        let s = String::from_utf16_lossy(trimmed);
        if let Some((k, v)) = s.split_once('=')
            && !k.is_empty()
            && !k.contains('\0')
            && !v.contains('\0')
        {
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    let mut upsert = |k: String, v: String| {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return;
        }
        if let Some(existing) = pairs.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
            existing.0 = k;
            existing.1 = v;
        } else {
            pairs.push((k, v));
        }
    };
    upsert("TERM".to_string(), clean_term_value(term));
    for (k, v) in meshharbor_node_core::pty_resume::filter_open_env(extra_env) {
        upsert(k, v);
    }
    pairs.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut block = Vec::new();
    for (k, v) in pairs {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn current_process_env_entries() -> Vec<Vec<u16>> {
    std::env::vars()
        .filter(|(k, v)| !k.is_empty() && !k.contains('\0') && !v.contains('\0'))
        .map(|(k, v)| wide(&format!("{k}={v}")))
        .collect()
}

impl PtyProcess {
    /// Start a shell (or `shell -c <command>`) on a fresh pseudoconsole.
    pub fn spawn(
        command: Option<&str>,
        term: &str,
        size: WinSize,
        run_as: &crate::exec::RunAs,
    ) -> Result<Self, String> {
        Self::spawn_with_env(command, term, size, run_as, &[])
    }

    /// Start a shell on a fresh pseudoconsole, passing `TERM` and allowlisted
    /// environment variables (`LANG`, `LC_*`, `TZ`, `COLORTERM`).
    pub fn spawn_with_env(
        command: Option<&str>,
        term: &str,
        size: WinSize,
        run_as: &crate::exec::RunAs,
        extra_env: &[(String, String)],
    ) -> Result<Self, String> {
        Self::spawn_with_env_and_job(command, term, size, run_as, extra_env, None)
    }

    /// Start a shell on a fresh pseudoconsole attached to an optionally named
    /// Win32 Job Object (`Global\...` / `Local\...`) so the daemon can
    /// confirm process-tree death out-of-band.
    pub fn spawn_with_env_and_job(
        command: Option<&str>,
        term: &str,
        size: WinSize,
        run_as: &crate::exec::RunAs,
        extra_env: &[(String, String)],
        job_name: Option<&str>,
    ) -> Result<Self, String> {
        // Which identity — decided BEFORE anything is allocated, so a session
        // that will be refused never gets a pseudoconsole or a process.
        //
        // `Named` is refused here for the same reason `exec::apply_run_as`
        // refuses it: becoming an arbitrary local user on Windows needs that
        // user's credentials, which this daemon does not have and will not ask
        // for. Refusing is the point — quietly running as SYSTEM instead is
        // precisely the lie P5c/P5d exist to prevent.
        let as_console_user = match run_as {
            crate::exec::RunAs::Daemon => false,
            crate::exec::RunAs::ConsoleUser => true,
            other => {
                return Err(format!(
                    "cannot open an interactive session as {}: becoming an arbitrary local \
                     account on Windows requires that user's credentials, which this daemon \
                     does not have. Use account_mode `console_user` for the signed-in user, \
                     or `daemon` to accept running as SYSTEM.",
                    other.label()
                ));
            }
        };

        let size = size.sane();
        let (in_read, in_write) = pipe()?;
        let (out_read, out_write) = pipe()?;

        // ⚠️ CROSSED ON PURPOSE: the console gets the ends IT uses — it READS
        // the input pipe and WRITES the output pipe. We keep the opposites.
        let mut hpc: HPCON = 0;
        let coord = COORD {
            X: size.cols as i16,
            Y: size.rows as i16,
        };
        // SAFETY: both handles are live and owned; `hpc` is a valid out-param.
        let hr = unsafe { CreatePseudoConsole(coord, in_read.0, out_write.0, 0, &mut hpc) };
        if hr != 0 {
            return Err(format!("CreatePseudoConsole failed (hr={hr:#x})"));
        }
        let pc = Arc::new(PseudoConsole(std::sync::atomic::AtomicIsize::new(hpc)));

        let shell = default_shell();
        let cmdline = match command {
            Some(c) if shell.ends_with("cmd.exe") => format!("\"{shell}\" /C {c}"),
            Some(c) => format!("\"{shell}\" -NoLogo -Command {c}"),
            None if shell.ends_with("cmd.exe") => format!("\"{shell}\""),
            None => format!("\"{shell}\" -NoLogo"),
        };

        let pi = if as_console_user {
            spawn_attached_as_console_user(&pc, &cmdline, in_read.0, out_write.0, term, extra_env)?
        } else {
            spawn_attached(&pc, &cmdline, in_read.0, out_write.0, term, extra_env)?
        };
        let child_pid = pi.dwProcessId;
        let process = Owned(pi.hProcess);
        // The thread handle is of no use to us and would leak.
        let _thread = Owned(pi.hThread);

        // Everything the child started dies with the job. Windows has no
        // process group to signal, so this IS the `killpg` equivalent — and it
        // must be set up before anything can escape.
        let job = match make_job(pi.hProcess, job_name) {
            Ok(job) => Arc::new(job),
            Err(error) => {
                unsafe {
                    TerminateProcess(pi.hProcess, 1);
                    WaitForSingleObject(pi.hProcess, INFINITE);
                }
                return Err(error);
            }
        };
        if unsafe { ResumeThread(pi.hThread) } == u32::MAX {
            unsafe {
                TerminateJobObject(job.0, 1);
                WaitForSingleObject(pi.hProcess, INFINITE);
            }
            return Err(last_error("ResumeThread"));
        }

        // THE WAITER. Without this the session never ends: the console host
        // holds the output pipe's write end for as long as the pseudoconsole
        // lives, so the read pump would block on a `ReadFile` that can never
        // return 0 even though the shell exited minutes ago. Closing the
        // pseudoconsole here is what produces EOF.
        //
        // It also owns the process handle outright and publishes the exit code,
        // which avoids the alternative — duplicating the handle so two owners
        // can both wait on it, and racing over which one closes it.
        let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<u32>();
        let pc_for_waiter = pc.clone();
        tokio::task::spawn_blocking(move || {
            let process = process; // whole-value capture; see the pumps below
            // SAFETY: a handle this closure owns for its whole lifetime.
            let code = unsafe {
                WaitForSingleObject(process.0, INFINITE);
                let mut code: u32 = 1;
                if GetExitCodeProcess(process.0, &mut code) == 0 {
                    1
                } else {
                    code
                }
            };

            // Closing the pseudoconsole is what ends the output stream, and it
            // is ORDERED, not timed: `ClosePseudoConsole` blocks until the
            // console host has finished writing what it owes the pipe, so the
            // read pump sees every byte and then EOF.
            //
            // ⚠️ An earlier revision waited here for the byte counter to go
            // quiet before closing, believing the close truncated buffered
            // output. It did not: the missing output was the child writing to
            // the PARENT's std handles (see `spawn_attached`), so the drain was
            // a timing workaround for a handle bug and never delivered a byte.
            // Removed rather than kept "just in case" — a sleep whose purpose
            // is misremembered is how teardown latency becomes permanent.
            pc_for_waiter.close();
            let _ = exit_tx.send(code);
        });

        // Close OUR copies of the child's ends. While either survives, the
        // reader never sees EOF and a finished session hangs — the same trap as
        // failing to close the pty slave on Unix.
        drop(in_read);
        drop(out_write);

        let (out_tx, out_rx) = mpsc::channel::<io::Result<Vec<u8>>>(64);
        let reader = out_read;
        tokio::task::spawn_blocking(move || {
            // ⚠️ Rust 2021 captures closure state by FIELD, so writing only
            // `reader.0` would capture the raw `HANDLE` — a `*mut c_void`,
            // which is not `Send` — and the `unsafe impl Send for Owned` above
            // would never apply. Re-binding the whole value forces it to be
            // captured as an `Owned`, which is both `Send` and the thing whose
            // `Drop` closes the handle.
            let reader = reader;
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let mut read: u32 = 0;
                // SAFETY: `buf` is valid for `buf.len()` writes; the handle is
                // owned by this closure for its whole lifetime.
                let ok = unsafe {
                    ReadFile(
                        reader.0,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read,
                        std::ptr::null_mut(),
                    )
                };
                // A broken pipe here is the normal end of a session — the
                // console host closed its side because the pseudoconsole was
                // closed, which the waiter does once the child has exited AND
                // the host has gone quiet.
                if ok == 0 || read == 0 {
                    break;
                }
                if out_tx
                    .blocking_send(Ok(buf[..read as usize].to_vec()))
                    .is_err()
                {
                    break; // nobody is reading; the session is being torn down
                }
            }
        });

        let (in_tx, mut in_rx) = mpsc::channel::<PtyWriteCmd>(64);
        let writer = in_write;
        tokio::task::spawn_blocking(move || {
            // Whole-value capture, for the same reason as the reader above.
            let writer = writer;
            while let Some(cmd) = in_rx.blocking_recv() {
                match cmd {
                    PtyWriteCmd::WriteAll { bytes, done } => {
                        let res = write_pipe_all(writer.0, &bytes);
                        let failed = res.is_err();
                        if let Some(tx) = done {
                            let _ = tx.send(res);
                        }
                        if failed {
                            return;
                        }
                    }
                    PtyWriteCmd::WriteOnce { bytes, done } => {
                        let res = write_pipe_once(writer.0, &bytes);
                        let failed = res.is_err();
                        let _ = done.send(res);
                        if failed {
                            return;
                        }
                    }
                }
            }
        });

        debug!(
            %shell, cols = size.cols, rows = size.rows,
            console_user = as_console_user,
            "ssh: conpty session started"
        );
        Ok(Self {
            handle: PtyHandle {
                in_tx,
                pc: pc.clone(),
            },
            _pc: pc,
            out_rx,
            pending: Vec::new(),
            exit_rx: Some(exit_rx),
            exit: None,
            job,
            child_pid,
        })
    }

    pub fn child_pid(&self) -> Option<u32> {
        (self.child_pid != 0).then_some(self.child_pid)
    }

    pub fn handle(&self) -> PtyHandle {
        self.handle.clone()
    }

    /// Read one chunk of terminal output. `Ok(0)` means the session ended.
    ///
    /// A chunk larger than the caller's buffer is kept in `pending` rather than
    /// truncated — dropping the tail would corrupt the VT stream, and a torn
    /// escape sequence is the kind of bug that shows up as an occasional
    /// garbled prompt long after the session that caused it.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let n = self.pending.len().min(buf.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Ok(n);
        }
        match self.out_rx.recv().await {
            None => Ok(0),
            Some(Err(e)) => Err(e),
            Some(Ok(chunk)) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.pending.extend_from_slice(&chunk[n..]);
                }
                Ok(n)
            }
        }
    }

    /// The shell's exit status, in SSH's unsigned form.
    ///
    /// Cached, so calling it twice is safe — the pump awaits it and `Drop` must
    /// not care whether anyone already did.
    pub async fn wait(&mut self) -> u32 {
        if let Some(code) = self.exit {
            return code;
        }
        let code = match self.exit_rx.take() {
            // The waiter is gone without sending, which can only happen if the
            // runtime is shutting down. `1` is the honest answer: we do not
            // know that it succeeded.
            None => 1,
            Some(rx) => rx.await.unwrap_or(1),
        };
        // A Windows exit code is a full u32 and can carry an NTSTATUS
        // (0xC0000005 …). SSH's status is unsigned too, but anything outside
        // 0..=255 is not an exit code a shell would report, so map it to a
        // plain failure rather than something meaningless.
        let code = if code <= 255 { code } else { 1 };
        self.exit = Some(code);
        code
    }

    /// Kill the shell and everything it started.
    ///
    /// `TerminateJobObject` rather than closing the handle: it is idempotent,
    /// it leaves the handle valid for `Drop`, and one call reaches every
    /// process in the job — no enumeration, and no race with a child that
    /// spawns while a snapshot is being walked.
    pub(crate) async fn terminate_and_wait(&mut self) -> Result<u32, String> {
        if !self.job.0.is_null() && unsafe { TerminateJobObject(self.job.0, 1) } == 0 {
            return Err(format!(
                "PTY job termination: {}",
                std::io::Error::last_os_error()
            ));
        }
        wait_job_empty(&self.job).await?;
        if let Some(code) = self.exit {
            return Ok(code);
        }
        let rx = self.exit_rx.take().ok_or("PTY waiter missing")?;
        let code = rx
            .await
            .map_err(|_| "PTY waiter ended without reaping evidence")?;
        self.exit = Some(code);
        Ok(code)
    }

    /// Drain remaining ConPTY output until pipe EOF after child exit / non-blocking
    /// `ClosePseudoConsole` (Windows 11 24H2+), bounded by `timeout`.
    ///
    /// If the output pipe does not reach EOF within `timeout` (e.g., an inherited
    /// handle held open by a grandchild), forces pseudo-console close and reports
    /// [`PtyOutputDrainStatus::IncompleteForcedClose`] truthfully.
    pub async fn drain_until_eof(
        &mut self,
        timeout: std::time::Duration,
        max_bytes: usize,
    ) -> (Vec<u8>, PtyOutputDrainStatus) {
        let mut out = Vec::new();
        let mut clipped_pending = false;
        if !self.pending.is_empty() {
            let take = self.pending.len().min(max_bytes);
            out.extend_from_slice(&self.pending[..take]);
            if take < self.pending.len() {
                clipped_pending = true;
            }
            self.pending.clear();
        }
        let rem_cap = max_bytes.saturating_sub(out.len());
        let (rest, mut status) =
            drain_output_channel_until_eof(&mut self.out_rx, timeout, rem_cap).await;
        out.extend_from_slice(&rest);
        if clipped_pending && status == PtyOutputDrainStatus::Complete {
            status = PtyOutputDrainStatus::Clipped;
        }
        if matches!(status, PtyOutputDrainStatus::IncompleteForcedClose) {
            self._pc.close();
        }
        (out, status)
    }

    pub fn kill_group(&self) {
        if !self.job.0.is_null() {
            // SAFETY: a job handle this struct owns.
            unsafe { TerminateJobObject(self.job.0, 1) };
        }
    }

    /// Terminate an existing named Job Object and wait until `ActiveProcesses == 0`.
    /// Returns `Ok(true)` if the named job existed and is confirmed empty, or
    /// `Ok(false)` if the kernel reports the named job does not exist.
    pub(crate) async fn stop_named_job(job_name: &str) -> Result<bool, String> {
        const JOB_OBJECT_QUERY: u32 = 0x0004;
        const JOB_OBJECT_TERMINATE: u32 = 0x0008;
        let wide_name = wide(job_name);
        let h = unsafe { OpenJobObjectW(JOB_OBJECT_TERMINATE | JOB_OBJECT_QUERY, 0, wide_name.as_ptr()) };
        if h.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_FILE_NOT_FOUND {
                return Ok(false);
            }
            return Err(format!("OpenJobObjectW({job_name}): {}", io::Error::from_raw_os_error(err as i32)));
        }
        let job = Owned(h);
        if unsafe { TerminateJobObject(job.0, 1) } == 0 {
            return Err(last_error("TerminateJobObject"));
        }
        wait_job_empty(&job).await?;
        Ok(true)
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        // ORDER MATTERS: kill the job first so the shell stops producing, and
        // only then let `_pc` drop. `ClosePseudoConsole` blocks until the
        // console host has drained its output, which a live child would keep
        // refilling — the reason a naive teardown hangs.
        self.kill_group();
    }
}

impl PtyHandle {
    /// Execute a SINGLE low-level `WriteFile` against the ConPTY input pipe on
    /// the dedicated single-owner writer thread, immediately reporting the exact
    /// byte count accepted by Windows (`I5`).
    pub async fn write_once(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        self.in_tx
            .send(PtyWriteCmd::WriteOnce {
                bytes: buf.to_vec(),
                done: done_tx,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pty input closed"))?;
        done_rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pty input closed"))?
    }

    pub async fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        self.in_tx
            .send(PtyWriteCmd::WriteAll {
                bytes: buf.to_vec(),
                done: Some(done_tx),
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pty input closed"))?;
        done_rx
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pty input closed"))?
    }

    /// Deliver Ctrl-C (`0x03`) through ConPTY input without tearing down the session.
    pub fn send_ctrl_c(&self) -> io::Result<()> {
        self.in_tx
            .try_send(PtyWriteCmd::WriteAll {
                bytes: vec![0x03],
                done: None,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "pty input closed/full"))
    }

    pub fn resize(&self, size: WinSize) -> io::Result<()> {
        let size = size.sane();
        let coord = COORD {
            X: size.cols as i16,
            Y: size.rows as i16,
        };
        // SAFETY: a pseudoconsole this struct keeps alive via the Arc.
        let hr = unsafe { ResizePseudoConsole(self.pc.get(), coord) };
        if hr != 0 {
            return Err(io::Error::other(format!(
                "ResizePseudoConsole failed (hr={hr:#x})"
            )));
        }
        Ok(())
    }

    pub fn resize_with_pixels(
        &self,
        size: WinSize,
        _xpixel: u16,
        _ypixel: u16,
    ) -> io::Result<()> {
        self.resize(size)
    }
}

/// Execute a SINGLE synchronous `WriteFile` against a Win32 pipe handle and
/// immediately return the exact number of bytes written (`I5`).
fn write_pipe_once(handle: HANDLE, bytes: &[u8]) -> io::Result<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut wrote: u32 = 0;
    let len = bytes.len().min(u32::MAX as usize) as u32;
    // SAFETY: writing a slice we own to a handle we own.
    let ok = unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            len,
            &mut wrote,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if wrote == 0 {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    Ok(wrote as usize)
}

/// Synchronously drain `bytes` to a Win32 pipe handle using repeated [`write_pipe_once`].
fn write_pipe_all(handle: HANDLE, bytes: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < bytes.len() {
        let n = write_pipe_once(handle, &bytes[off..])?;
        off += n;
    }
    Ok(())
}

/// An inheritable anonymous pipe, `(read, write)`.
fn pipe() -> Result<(Owned, Owned), String> {
    let mut r: HANDLE = std::ptr::null_mut();
    let mut w: HANDLE = std::ptr::null_mut();
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: both out-params are valid; `sa` outlives the call.
    if unsafe { CreatePipe(&mut r, &mut w, &sa, 0) } == 0 {
        return Err(last_error("CreatePipe"));
    }
    Ok((Owned(r), Owned(w)))
}

/// A `STARTUPINFOEXW` wired to a pseudoconsole, ready for either
/// `CreateProcessW` (daemon identity) or `CreateProcessAsUserW` (the signed-in
/// console user).
///
/// Built once and shared by both, because everything that is easy to get
/// catastrophically wrong here — the by-value HPCON, the bounded handle list,
/// the std handles — is identical for the two, and a second copy would be a
/// second chance to get one of them wrong in only one of them.
///
/// Owns the attribute-list buffer, so the `si` it hands out must not outlive
/// it. `Drop` runs `DeleteProcThreadAttributeList`.
struct AttachedStartupInfo {
    si: STARTUPINFOEXW,
    // Kept alive because `si.lpAttributeList` points INTO it.
    _buf: Vec<u8>,
    // Same: the handle list attribute points at this array.
    _inherit: Box<[HANDLE; 2]>,
}

impl Drop for AttachedStartupInfo {
    fn drop(&mut self) {
        if !self.si.lpAttributeList.is_null() {
            // SAFETY: initialised in `new`, deleted once.
            unsafe { DeleteProcThreadAttributeList(self.si.lpAttributeList) };
        }
    }
}

impl AttachedStartupInfo {
    fn new(pc: &PseudoConsole, child_in: HANDLE, child_out: HANDLE) -> Result<Self, String> {
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;

        // TWO attributes: the pseudoconsole, and the handle list that bounds
        // what inheritance actually hands over (see the `STARTF_USESTDHANDLES`
        // note below for why inheritance has to be on at all).
        let mut bytes: usize = 0;
        // SAFETY: the first call is DOCUMENTED to fail with the size written out.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut bytes) };
        if bytes == 0 {
            return Err(last_error("InitializeProcThreadAttributeList (sizing)"));
        }
        let mut attr_buf = vec![0u8; bytes];
        let attr_list = attr_buf.as_mut_ptr() as *mut _;
        // SAFETY: buffer is exactly the size the sizing call asked for.
        if unsafe { InitializeProcThreadAttributeList(attr_list, 2, 0, &mut bytes) } == 0 {
            return Err(last_error("InitializeProcThreadAttributeList"));
        }
        // Owned from here on, so every early return below frees the list.
        let mut this = Self {
            si,
            _buf: attr_buf,
            _inherit: Box::new([child_in, child_out]),
        };
        this.si.lpAttributeList = attr_list;

        // ⚠️ `bInheritHandles=TRUE` alone hands the child EVERY inheritable
        // handle in this process — not just the two it needs. In a daemon that
        // is other sessions' pipes; whoever inherits a write end keeps it open,
        // so the owner's reader never EOFs and that session hangs forever.
        // Measured 2026-08-20: unscoped inheritance turned an 8 s test suite
        // into 41 min with three hangs. The handle list is what makes
        // inheritance mean "exactly these two".
        //
        // SAFETY: `_inherit` is owned by `this` and outlives the CreateProcess
        // call the caller makes with this `si`.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                this._inherit.as_mut_ptr() as *const core::ffi::c_void,
                std::mem::size_of::<HANDLE>() * 2,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("UpdateProcThreadAttribute(HANDLE_LIST)"));
        }
        // SAFETY: `pc` outlives the CreateProcess call, which is the only
        // requirement on the value an attribute points at.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                // ⚠️ The HPCON **VALUE**, cast to a pointer — NOT a pointer to
                // it. `lpValue` is by-value for this attribute (Microsoft's own
                // sample passes `hPC` directly with `cbSize = sizeof(HPCON)`),
                // and getting it wrong is silent: `CreateProcessW` SUCCEEDS and
                // the child dies instantly with `0xC0000142`
                // STATUS_DLL_INIT_FAILED because its console never initialised.
                // The only visible symptom is an empty session, so check the
                // child's exit code before suspecting the pipes.
                pc.get() as *const core::ffi::c_void,
                std::mem::size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("UpdateProcThreadAttribute(PSEUDOCONSOLE)"));
        }

        // ⚠️ `USESTDHANDLES` with THREE NULLS. Both halves matter.
        //
        // WITHOUT the flag, the child inherits the PARENT's std-handle VALUES.
        // For a GUI app or a SYSTEM service those are null and the console
        // subsystem fills in console handles — which is why Microsoft's sample
        // omits the flag and why this looked fine. For a parent whose stdout is
        // a PIPE (a daemon started from a shell, or `cargo test` under a
        // runner) the child gets a handle value that means nothing to it, and
        // everything it writes to stdout vanishes. The console still attaches,
        // so the symptom is maximally misleading: the title is set, `ESC[2J`
        // renders, `> CON` works, the exit status is right, and only the
        // program's own output is missing. Measured 2026-08-20 —
        // `echo con-4417 > CON` came back and `echo stdout-4417` did not.
        //
        // NULL rather than the pseudoconsole's pipe ends, which is the obvious
        // thing to reach for and is WRONG: those ends belong to the console
        // HOST. Handing the child `in_read` puts two readers on one pipe, so
        // the child and the host race for the operator's keystrokes and an
        // interactive shell never reliably sees its input — measured, the
        // session hung instead of exiting. NULL is what lets ConDrv assign
        // real CONSOLE handles, which is what a console program wants in both
        // directions.
        this.si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        this.si.StartupInfo.hStdInput = std::ptr::null_mut();
        this.si.StartupInfo.hStdOutput = std::ptr::null_mut();
        this.si.StartupInfo.hStdError = std::ptr::null_mut();
        Ok(this)
    }
}

/// `CreateProcessW` with the pseudoconsole attached — the DAEMON identity:
/// the worker's, which is the signed-in user on an attended install and SYSTEM
/// in SystemContext mode (FR-94 §2).
fn spawn_attached(
    pc: &PseudoConsole,
    cmdline: &str,
    child_in: HANDLE,
    child_out: HANDLE,
    term: &str,
    extra_env: &[(String, String)],
) -> Result<PROCESS_INFORMATION, String> {
    let mut startup = AttachedStartupInfo::new(pc, child_in, child_out)?;
    let si = &mut startup.si;
    let env_block = build_merged_env_block(current_process_env_entries(), term, extra_env);

    let mut cmd = wide(cmdline);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `cmd` is a NUL-terminated mutable UTF-16 buffer, as
    // CreateProcessW requires (it may write to it).
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            // Inheritance is ON because `STARTF_USESTDHANDLES` above requires
            // it — a std handle the child cannot inherit is a std handle it
            // cannot use. EOF is unaffected: the ends handed over here are the
            // CONSOLE's (`CreatePseudoConsole` owns them), and what ends the
            // output stream is `ClosePseudoConsole`, not the child's copies.
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env_block.as_ptr().cast(),
            std::ptr::null(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    // `startup` drops here, freeing the attribute list.
    if ok == 0 {
        return Err(last_error("CreateProcessW"));
    }
    Ok(pi)
}

/// `CreateProcessAsUserW` with the pseudoconsole attached — an interactive
/// shell as the user signed in at the console, which is what a device policy
/// of `account_mode = console_user` promises.
///
/// This exists because the promise has to be kept on the INTERACTIVE path too.
/// One-shot commands have honoured `console_user` since P5b; before this, a
/// shell on the same device silently could not, and the only honest thing the
/// server could do was refuse. On a corp-managed laptop that cannot host
/// `sshd` at all, "as the signed-in domain user" is the whole point.
///
/// Requires the daemon to be SYSTEM — `WTSQueryUserToken` returns
/// `ERROR_PRIVILEGE_NOT_HELD` otherwise. Only a SystemContext worker is: an
/// attended worker, which serves SSH, runs as the signed-in user even under a
/// perMachine install (FR-94 §2). Reported as a refusal with that reason,
/// never as a fallback to the daemon's own identity.
fn spawn_attached_as_console_user(
    pc: &PseudoConsole,
    cmdline: &str,
    child_in: HANDLE,
    child_out: HANDLE,
    term: &str,
    extra_env: &[(String, String)],
) -> Result<PROCESS_INFORMATION, String> {
    use crate::win_service::supervisor;

    let Some(session) = supervisor::active_console_session_id() else {
        return Err(
            "no user is signed in at the console, so there is no session to open a shell in. \
             Set this device's SSH policy to `daemon` if a SYSTEM shell is intended."
                .into(),
        );
    };
    let token = match supervisor::query_user_token(session) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return Err(format!(
                "console session {session} has no user token (nobody is signed in at the \
                 console); there is no identity to open a shell as"
            ));
        }
        Err(e) => {
            return Err(format!(
                "cannot obtain the console user's token ({e}): only a daemon running as SYSTEM \
                 may, and on an attended Windows install the worker that serves SSH runs as the \
                 signed-in user. Its `daemon` mode already opens shells as that user."
            ));
        }
    };

    // The user's OWN environment, exactly as the one-shot path builds it: a
    // shell started without it has no PATH and no USERPROFILE, which does not
    // read as a policy decision to the person typing into it — it reads as a
    // broken shell. Merge `TERM` and allowlisted `extra_env` on top.
    let env = supervisor::EnvBlock::for_token(token.raw())
        .map_err(|e| format!("CreateEnvironmentBlock for the console user failed: {e}"))?;
    let merged_env = build_merged_env_block(env.entries(), term, extra_env);

    let mut startup = AttachedStartupInfo::new(pc, child_in, child_out)?;
    // Interactive desktop, matching every other console-user spawn: the shell's
    // profile may touch things that need one.
    let mut desktop = wide(r"winsta0\default");
    startup.si.StartupInfo.lpDesktop = desktop.as_mut_ptr();

    // FR-97 P5b — in the person's profile, where OpenSSH starts their shell,
    // read from the token the shell runs under. Unreadable (or switched off),
    // it starts where this process is, as before: the shell is still the
    // person, so that costs a directory, never a privilege.
    let profile = if crate::exec::ssh_starts_in_home() {
        let dir = crate::win_identity::profile_dir_of_token(token.raw());
        if dir.is_none() {
            warn!(session, "console user's profile directory unreadable");
        }
        dir.map(|d| wide(&d))
    } else {
        None
    };
    let mut cmd = wide(cmdline);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `token` is a live primary token for the console session; `cmd`
    // is a NUL-terminated mutable UTF-16 buffer; the env block, the attribute
    // list and the directory all outlive the call.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            // Bounded by the handle list — see `AttachedStartupInfo`.
            1,
            // No `CREATE_NO_WINDOW`: the pseudoconsole IS this child's console,
            // and suppressing console creation fights the attribute that just
            // gave it one.
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            merged_env.as_ptr().cast(),
            profile.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            &startup.si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(last_error("CreateProcessAsUserW"));
    }
    Ok(pi)
}

/// A job object that kills its members when the last handle closes.
fn make_job(process: HANDLE, job_name: Option<&str>) -> Result<Owned, String> {
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    let job = if let Some(name) = job_name {
        let sddl = meshharbor_node_core::pty_resume::proof::build_windows_owner_private_sddl()
            .map_err(|e| format!("build job SD: {e}"))?;
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(last_error("ConvertStringSecurityDescriptorToSecurityDescriptorW(job)"));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wide_name = wide(name);
        // SAFETY: `sa` and `wide_name` outlive the call.
        let h = unsafe { CreateJobObjectW(&sa, wide_name.as_ptr()) };
        let err = unsafe { GetLastError() };
        unsafe { LocalFree(sd) };
        if h.is_null() {
            return Err(last_error("CreateJobObjectW"));
        }
        if err == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(h) };
            return Err(format!("named job object `{name}` already exists"));
        }
        h
    } else {
        // SAFETY: an unnamed job object with default security.
        let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if h.is_null() {
            return Err(last_error("CreateJobObjectW"));
        }
        h
    };
    let job = Owned(job);
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `info` matches the class being set and outlives the call.
    let ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("SetInformationJobObject"));
    }
    // SAFETY: both handles are live and owned.
    if unsafe { AssignProcessToJobObject(job.0, process) } == 0 {
        return Err(last_error("AssignProcessToJobObject"));
    }
    Ok(job)
}

/// Reuse the same kill-on-close containment for the trusted SFTP executable.
/// Unlike PTY's suspended launch, tokio exposes only the process handle here.
pub(crate) struct SftpJob(Owned);
impl SftpJob {
    pub(crate) fn attach(child: &tokio::process::Child) -> Result<Self, String> {
        make_job(child.raw_handle().ok_or("SFTP child already reaped")? as HANDLE, None).map(Self)
    }
    pub(crate) async fn terminate_and_wait(&self) -> Result<(), String> {
        if unsafe { TerminateJobObject(self.0.0, 1) } == 0 {
            return Err(last_error("TerminateJobObject"));
        }
        wait_job_empty(&self.0).await
    }
}
async fn wait_job_empty(job: &Owned) -> Result<(), String> {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe {
                QueryInformationJobObject(
                    job.0,
                    JobObjectBasicAccountingInformation,
                    &mut info as *mut _ as *mut _,
                    std::mem::size_of_val(&info) as u32,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(last_error("QueryInformationJobObject"));
            }
            if info.ActiveProcesses == 0 {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "SSH job still has active processes".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `named:<account>` is refused on Windows for the same reason
    /// `exec::apply_run_as` refuses it: becoming an arbitrary local user needs
    /// that user's credentials. The refusal must SAY that — and must never be
    /// a quiet downgrade to the daemon's own (SYSTEM) identity, which is the
    /// exact failure P5c and P5d exist to prevent.
    #[test]
    fn a_named_account_is_refused_rather_than_silently_downgraded() {
        let who = crate::exec::RunAs::Named("someone".into());
        let err = PtyProcess::spawn(None, "xterm", WinSize { cols: 80, rows: 24 }, &who)
            .expect_err("a named local account cannot be assumed on Windows");
        assert!(
            err.contains("credentials"),
            "the refusal must be explicit about WHY, got {err:?}"
        );
    }

    /// `console_user` is now ATTEMPTED (P4b) rather than refused outright — but
    /// only a SYSTEM daemon can obtain the console token, and a test process is
    /// not one. So this asserts the shape of the failure: it must name the
    /// SYSTEM requirement, and it must NOT hand back a working shell, because a
    /// shell running as SYSTEM when the policy said `console_user` is precisely
    /// the lie this design exists to prevent.
    ///
    /// The success side of the same path is field-proven, not unit-tested:
    /// `WTSQueryUserToken` needs a real signed-in console session, which CI
    /// does not have.
    #[test]
    fn console_user_is_attempted_and_fails_loudly_without_system() {
        let who = crate::exec::RunAs::ConsoleUser;
        match PtyProcess::spawn(None, "xterm", WinSize { cols: 80, rows: 24 }, &who) {
            Err(e) => assert!(
                e.contains("SYSTEM") || e.contains("signed in"),
                "the failure must explain what console_user needs, got {e:?}"
            ),
            // Only reachable if the suite is run AS SYSTEM with a user signed
            // in — then the session is genuinely the console user's, which is
            // the feature working.
            Ok(p) => p.kill_group(),
        }
    }

    /// P4b (shipped in rc.429): a ConPTY session streams the application's
    /// output through the pipes and reports its exit status (`exit 3` → 3).
    ///
    /// The defect this test was written to catch, and now guards against: a
    /// session that came back holding only the console host's own
    /// init/teardown VT (`ESC[?9001h … ESC[2J … title`) and none of the
    /// application's output, on cmd.exe and PowerShell alike, however long the
    /// post-exit drain waited. Until that was fixed the test was ignored and
    /// the SSH server refused Windows PTY requests, so nothing shipped a
    /// session that would come back empty.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_session_streams_output_and_reports_its_exit_status() {
        let mut pty = PtyProcess::spawn(
            Some("Write-Output conpty-marker-4417; exit 3"),
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a conpty session");

        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match pty.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("conpty-marker-4417"),
            "expected the command's output, got {text:?}"
        );
        assert_eq!(pty.wait().await, 3, "the shell's exit code must survive");
    }

    /// Resizing a live pseudoconsole is accepted — a client window change must
    /// not fail the session.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_live_console_can_be_resized() {
        let mut pty = PtyProcess::spawn(
            None,
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a conpty session");
        pty.handle()
            .resize(WinSize {
                cols: 160,
                rows: 50,
            })
            .expect("resizing a live pseudoconsole");
        pty.kill_group();
        let _ = pty.wait().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_all_waits_for_writer_completion_and_propagates_errors() {
        let (in_tx, mut in_rx) = mpsc::channel::<PtyWriteCmd>(8);
        let handle = PtyHandle {
            in_tx,
            pc: Arc::new(PseudoConsole(std::sync::atomic::AtomicIsize::new(0))),
        };

        let h1 = handle.clone();
        let w1 = tokio::spawn(async move { h1.write_all(b"abc").await });
        let cmd1 = in_rx.recv().await.expect("receive write cmd");
        assert_eq!(cmd1.bytes, b"abc");
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(
            !w1.is_finished(),
            "write_all must not resolve on channel enqueue before WriteFile completes"
        );
        cmd1.done.unwrap().send(Ok(())).unwrap();
        w1.await.unwrap().expect("write_all succeeds after writer ack");

        let h2 = handle.clone();
        let w2 = tokio::spawn(async move { h2.write_all(b"xyz").await });
        let cmd2 = in_rx.recv().await.expect("receive second write cmd");
        cmd2.done
            .unwrap()
            .send(Err(io::Error::new(io::ErrorKind::BrokenPipe, "simulated WriteFile failure")))
            .unwrap();
        assert!(w2.await.unwrap().is_err(), "write_all must surface WriteFile errors");
    }
}
