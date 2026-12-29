// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! The Unix half of [`crate::pty`] — `openpty`, a login shell, and two pumps.
//!
//! # Why `openpty` and not `posix_openpt`
//!
//! The `posix_openpt` + `grantpt` + `unlockpt` + `ptsname_r` sequence needs a
//! platform split: `ptsname_r` does not exist on macOS. `openpty` is one call,
//! is declared for both Linux and Apple in `libc`, and on glibc ≥ 2.34 lives in
//! `libc.so.6` itself so no `-lutil` link flag is needed (our Linux targets are
//! ubuntu-22.04 / glibc 2.35 and newer). Fewer moving parts across a platform
//! boundary that CI compiles only at release-tag time — and one of the two
//! remaining `libc` calls here still managed to differ (see `open_pty`).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use tokio::io::unix::AsyncFd;
use tracing::{debug, warn};

use super::WinSize;

/// A pseudo-terminal with a process attached to its slave side.
///
/// Dropping this kills the process group — see [`PtyProcess::kill_group`] for
/// why that is the group and not just the child.
#[derive(Debug)]
pub struct PtyProcess {
    /// The master side, non-blocking, shared by the read and write pumps.
    /// `AsyncFd` permits concurrent readable/writable interest on one fd,
    /// which is exactly the two-pump shape an interactive session needs.
    master: Arc<AsyncFd<OwnedFd>>,
    child: tokio::process::Child,
    /// The child is a session leader (it called `setsid`), so its pid IS the
    /// process-group id. Kept separately because `child.id()` returns `None`
    /// once the child has been reaped.
    pgid: libc::pid_t,
    /// Opt-in only for shared SSH: a revoked lease cannot be ignored as HUP.
    hard_kill: bool,
}

/// Serializes the tiny `openpty() -> fcntl(FD_CLOEXEC)` window (write lock)
/// against concurrent `fork()/exec()` inside `PtyProcess::spawn_for_ssh` (read
/// lock) so no spawned child can ever inherit another thread's not-yet-CLOEXEC
/// `/dev/ptmx` descriptor on either Linux or macOS.
static PTY_CLOEXEC_GATE: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Open a pty pair. Returns `(master, slave)` as owned fds.
fn open_pty(size: WinSize) -> io::Result<(OwnedFd, OwnedFd)> {
    let _cloexec_write_guard = PTY_CLOEXEC_GATE.write().unwrap_or_else(|e| e.into_inner());
    let size = size.sane();
    // ⚠️ `mut`, and `*mut` pointers below, because the two platforms declare
    // this differently: Linux takes `termp`/`winp` as `*const`, macOS as
    // `*mut`. A `*mut` weakens to `*const` implicitly, so passing `*mut`
    // satisfies BOTH; passing `*const` compiles on Linux and fails on macOS —
    // which CI would never catch, since macOS only builds at release-tag time.
    // (It didn't: this shape broke the rc.422 release and nothing before it.)
    let mut ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    // SAFETY: both out-params are valid for writes; the name pointer is null
    // (we never need the slave's path) and the termios pointer is null
    // (kernel defaults are what a login shell expects).
    //
    // ⚠️ The `allow` is load-bearing, not laziness. On LINUX these really are
    // `*const`, so clippy is right that `&mut` is unnecessary — and taking its
    // advice reintroduces the exact bug that broke the rc.422 and rc.423
    // releases, because on macOS they are `*mut`. Passing `*mut` satisfies both
    // (it weakens implicitly); passing `*const` compiles here and fails there,
    // where CI never looks.
    #[allow(clippy::unnecessary_mut_passed)]
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openpty succeeded, so both are fresh fds this process owns.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    // openpty does NOT set close-on-exec. Closing only the parent's slave
    // leaves the ORIGINAL descriptors inherited by the shell and its children,
    // even though Command dup2s separate Stdio clones onto 0/1/2. A detached
    // stdout child can then keep the terminal alive indefinitely. Mark both
    // originals; dup2 still leaves the intended standard descriptors open.
    // Own both first so any fcntl error closes the complete fresh pair.
    for fd in [&master, &slave] {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((master, slave))
}

fn is_locale_env_key(key: &str) -> bool {
    key == "LANG" || key.starts_with("LC_")
}

/// `libc` defines no `LC_ALL_MASK` for musl; the value is the one in musl's
/// own `locale.h`.
#[cfg(target_env = "musl")]
const LC_ALL_MASK: libc::c_int = 0x7fff_ffff;
#[cfg(not(target_env = "musl"))]
const LC_ALL_MASK: libc::c_int = libc::LC_ALL_MASK;

/// Probe whether `value` is an installed locale on this host for `key` via
/// thread-safe POSIX `newlocale(3)` / `freelocale(3)`.
fn locale_is_available(key: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let Ok(c_val) = std::ffi::CString::new(value) else {
        return false;
    };
    let mask = match key {
        "LC_CTYPE" => libc::LC_CTYPE_MASK,
        "LC_NUMERIC" => libc::LC_NUMERIC_MASK,
        "LC_TIME" => libc::LC_TIME_MASK,
        "LC_COLLATE" => libc::LC_COLLATE_MASK,
        "LC_MONETARY" => libc::LC_MONETARY_MASK,
        "LC_MESSAGES" => libc::LC_MESSAGES_MASK,
        _ => LC_ALL_MASK,
    };
    // SAFETY: `c_val` is NUL-terminated; `newlocale` with a null base tests the
    // locale without mutating global process state, and we immediately free it.
    let loc = unsafe { libc::newlocale(mask, c_val.as_ptr(), std::ptr::null_mut()) };
    if loc.is_null() {
        false
    } else {
        unsafe { libc::freelocale(loc) };
        true
    }
}

fn fallback_utf8_locale() -> Option<&'static str> {
    ["C.UTF-8", "C.utf8", "en_US.UTF-8"]
        .into_iter()
        .find(|cand| locale_is_available("LANG", cand))
}

/// Which shell to run when the client asked for a login shell.
///
/// `$SHELL` is deliberately NOT consulted: it describes the DAEMON's
/// environment (root's, or SYSTEM's), not the session's, and honouring it would
/// mean a session's shell depends on how the service happened to be started.
fn default_shell() -> String {
    for candidate in ["/bin/bash", "/bin/sh"] {
        if std::path::Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "/bin/sh".to_string()
}

impl PtyProcess {
    /// Spawn a login shell (or `shell -c <command>`) attached to a new pty.
    ///
    /// `run_as` goes through the same [`crate::exec::apply_run_as`] rules as
    /// every other execution path (by [`crate::exec::apply_run_as_at_home`],
    /// which also starts a person's shell in their home, FR-97 P5b), so the
    /// identity rules — and every refusal, such as `console_user` with nobody
    /// at the screen — are identical here. There is deliberately no separate
    /// privilege story for interactive sessions.
    pub fn spawn(
        command: Option<&str>,
        term: &str,
        size: WinSize,
        run_as: &crate::exec::RunAs,
    ) -> Result<Self, String> {
        Self::spawn_with_env(command, term, size, run_as, &[])
    }

    /// Spawn a login shell (or `shell -c <command>`) attached to a new pty,
    /// passing an allowlisted set of environment variables (`LANG`, `LC_*`,
    /// `TZ`, `COLORTERM`).
    pub fn spawn_with_env(
        command: Option<&str>,
        term: &str,
        size: WinSize,
        run_as: &crate::exec::RunAs,
        extra_env: &[(String, String)],
    ) -> Result<Self, String> {
        Self::spawn_for_ssh(command, term, size, run_as, extra_env)
    }

    /// The work handle is consumed on the authenticated, classic SSH path.
    /// Keep it separate from the client-controlled and resumable PTY env.
    pub(crate) fn spawn_for_ssh(
        command: Option<&str>,
        term: &str,
        size: WinSize,
        run_as: &crate::exec::RunAs,
        extra_env: &[(String, String)],
    ) -> Result<Self, String> {
        let (master, slave) = open_pty(size).map_err(|e| format!("could not open a pty: {e}"))?;

        let shell = default_shell();
        let mut cmd = tokio::process::Command::new(&shell);
        match command {
            // `-c` matches what sshd does for `ssh -t <node> <cmd>`.
            Some(c) => {
                cmd.arg("-c").arg(c);
            }
            // A leading `-` in argv[0] is how a shell is told it is a LOGIN
            // shell, which is what makes it read the profile files an operator
            // expects to have run.
            None => {
                let base = std::path::Path::new(&shell)
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "sh".into());
                cmd.arg0(format!("-{base}"));
            }
        }

        // The three standard fds all point at the slave; that is what makes it
        // a terminal rather than three pipes. `Stdio::from` dup2s them into
        // place, so the pre_exec closure below does not have to.
        let dup = |what: &str| -> Result<std::process::Stdio, String> {
            slave
                .try_clone()
                .map(std::process::Stdio::from)
                .map_err(|e| format!("could not duplicate the pty slave for {what}: {e}"))
        };
        cmd.stdin(dup("stdin")?)
            .stdout(dup("stdout")?)
            .stderr(dup("stderr")?);

        // TERM is the one environment variable an interactive session cannot
        // do without — without it, anything curses-based refuses to draw.
        cmd.env(
            "TERM",
            if term.is_empty() {
                "xterm-256color"
            } else {
                term
            },
        );
        // Strip inherited locale variables that are not installed on this host
        // (e.g. a daemon inheriting `LANG=en_SG.UTF-8` when glibc only ships
        // `C.UTF-8`/`en_US.UTF-8`), falling back to an installed UTF-8 locale
        // when no valid `LANG` survives.
        let mut lang_valid = false;
        for (k, v) in std::env::vars() {
            if is_locale_env_key(&k) {
                if locale_is_available(&k, &v) {
                    if k == "LANG" {
                        lang_valid = true;
                    }
                } else {
                    cmd.env_remove(&k);
                }
            }
        }
        if !lang_valid && let Some(fallback) = fallback_utf8_locale() {
            cmd.env("LANG", fallback);
        }
        for (k, v) in meshharbor_node_core::pty_resume::filter_open_env(extra_env) {
            if is_locale_env_key(&k) && !locale_is_available(&k, &v) {
                debug!(key = %k, value = %v, "dropping unsupported client locale");
                continue;
            }
            cmd.env(k, v);
        }

        // Registered BEFORE `apply_run_as`'s own pre_exec so the terminal is
        // claimed while still privileged. Not strictly required (TIOCSCTTY
        // needs session leadership, not root) but it is the conventional order
        // and it keeps the drop as the last thing that happens before exec.
        //
        // SAFETY: every call below (`setsid`, `ioctl`, `sigemptyset`,
        // `sigaction`, `sigprocmask`) is async-signal-safe with no allocation
        // and no locks, which is the whole contract for `pre_exec`.
        unsafe {
            cmd.pre_exec(|| {
                // A controlling terminal can only be claimed by a session
                // leader, and the child inherits the daemon's session
                // otherwise — in which case Ctrl-C would signal the DAEMON's
                // process group rather than the session's.
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                // fd 0 is the slave (dup2'd above). `as _` because the request
                // argument is c_ulong on Linux and c_ulong-but-differently on
                // macOS — the same platform-width care the privilege drop
                // needed, and the same reason: macOS compiles at tag time only.
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // `execve` preserves `SIG_IGN` and the blocked-signal mask from
                // the parent. If the daemon was started under `nohup` or a
                // wrapper that ignores/masks `SIGHUP`..`SIGTERM`, the login
                // shell would inherit that and never exit when its terminal
                // closes. Reset interactive/hangup dispositions to `SIG_DFL`
                // and clear the signal mask before `exec`.
                let mut dfl: libc::sigaction = std::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                if libc::sigemptyset(&mut dfl.sa_mask) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // SIGCHLD too: a shell whose parent ignored it would have its
                // own children reaped behind its back and lose their status.
                for sig in [
                    libc::SIGHUP,
                    libc::SIGINT,
                    libc::SIGQUIT,
                    libc::SIGPIPE,
                    libc::SIGTERM,
                    libc::SIGCHLD,
                ] {
                    if libc::sigaction(sig, std::ptr::addr_of!(dfl), std::ptr::null_mut()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if libc::sigprocmask(
                    libc::SIG_SETMASK,
                    std::ptr::addr_of!(dfl.sa_mask),
                    std::ptr::null_mut(),
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        // FR-97 P5b — a person's shell starts in their home, as sshd's does.
        crate::exec::apply_run_as_at_home(&mut cmd, run_as)?;

        let child = {
            let _cloexec_read_guard = PTY_CLOEXEC_GATE.read().unwrap_or_else(|e| e.into_inner());
            cmd.spawn()
                .map_err(|e| format!("could not start {shell}: {e}"))?
        };

        // The PARENT must drop the slave. While any process holds it open,
        // reads on the master never report end-of-file — so a session whose
        // shell had exited would hang forever instead of closing. This is the
        // single easiest thing to get wrong in a pty implementation.
        drop(slave);

        let pgid = child.id().unwrap_or(0) as libc::pid_t;

        // Non-blocking is what makes `AsyncFd` legal: readiness tells us a read
        // will not block, and a blocking fd would stall a runtime worker if
        // that turned out to be wrong (spurious wakeups are permitted).
        set_nonblocking(master.as_raw_fd())
            .map_err(|e| format!("could not make the pty master non-blocking: {e}"))?;
        let master = Arc::new(
            AsyncFd::new(master).map_err(|e| format!("could not register the pty master: {e}"))?,
        );

        debug!(%shell, pgid, cols = size.cols, rows = size.rows, "ssh: pty session started");
        Ok(Self {
            master,
            child,
            pgid,
            hard_kill: false,
        })
    }

    /// PID of the spawned shell (session leader / process group leader).
    pub fn child_pid(&self) -> Option<u32> {
        if self.pgid > 0 {
            Some(self.pgid as u32)
        } else {
            self.child.id()
        }
    }

    /// A handle for writing client keystrokes into the terminal and resizing
    /// it, usable from a different task than the output pump.
    pub fn handle(&self) -> PtyHandle {
        PtyHandle {
            master: self.master.clone(),
        }
    }

    /// Read one chunk of terminal output. `Ok(0)` means the session ended.
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.readable().await?;
            match guard.try_io(|inner| raw_read(inner.as_raw_fd(), buf)) {
                Ok(Ok(n)) => return Ok(n),
                // ⚠️ Linux reports EIO — not EOF — on a master whose slave has
                // been closed by the last process holding it. Treating that as
                // an error would surface a normal shell exit as a transport
                // failure on every single session.
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Ok(0),
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Wait for the attached process and return its exit status in the form
    /// SSH carries (unsigned). A signal death maps to the shell convention
    /// 128+n rather than to 0, which is what `exit_status` would otherwise
    /// report for a killed process.
    pub async fn wait(&mut self) -> u32 {
        // EOF can precede a background child's exit. End the still-owned
        // group BEFORE reaping its leader releases the numeric PID reservation.
        if self.hard_kill && self.pgid > 0 && self.child.id().is_some() {
            unsafe {
                libc::killpg(self.pgid, libc::SIGKILL);
            }
        }
        match self.child.wait().await {
            Ok(status) => {
                // Reaping releases the PID reservation. Never send a hard signal
                // to this numeric PGID afterwards: it can belong to somebody else.
                if self.hard_kill {
                    self.pgid = 0;
                }
                if let Some(code) = status.code() {
                    code.clamp(0, 255) as u32
                } else {
                    use std::os::unix::process::ExitStatusExt;
                    status.signal().map(|s| 128 + s as u32).unwrap_or(1)
                }
            }
            Err(e) => {
                warn!(%e, "ssh: could not reap the pty session's process");
                1
            }
        }
    }

    /// Hard terminate this still-owned group and confirm the leader is reaped.
    pub(crate) async fn terminate_and_wait(&mut self) -> Result<u32, String> {
        self.hard_kill = true;
        if self.pgid > 0
            && self.child.id().is_some()
            && unsafe { libc::killpg(self.pgid, libc::SIGKILL) } != 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("PTY kill: {error}"));
            }
        }
        let status = self
            .child
            .wait()
            .await
            .map_err(|e| format!("PTY reap: {e}"))?;
        self.pgid = 0;
        use std::os::unix::process::ExitStatusExt;
        Ok(status
            .code()
            .map(|s| s.clamp(0, 255) as u32)
            .unwrap_or_else(|| status.signal().map(|s| 128 + s as u32).unwrap_or(1)))
    }

    /// Hard teardown fallback; set before handing this owner to the output task.
    /// The unreaped direct child pins its PID/PGID, so drop can synchronously
    /// SIGKILL the still-owned group without a delayed recycled-PGID race.
    pub(crate) fn hard_kill_on_drop(&mut self) {
        self.hard_kill = true;
    }

    /// Signal the foreground / session process group on this still-unreaped PTY.
    pub fn signal_group(&self, sig: libc::c_int) -> io::Result<()> {
        if self.pgid <= 0 || self.child.id().is_none() {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        let target_pgid = if sig == libc::SIGINT {
            let fg = unsafe { libc::tcgetpgrp(self.master.as_raw_fd()) };
            if fg > 0 { fg } else { self.pgid }
        } else {
            self.pgid
        };
        if unsafe { libc::killpg(target_pgid, sig) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Bounded post-exit drain of remaining PTY master bytes until EOF/EIO,
    /// mirroring Windows ConPTY [`PtyProcess::drain_until_eof`] so `ssh_pty_host`
    /// shares one unified exit-drain teardown path across platforms.
    pub async fn drain_until_eof(
        &mut self,
        timeout: std::time::Duration,
        max_bytes: usize,
    ) -> (Vec<u8>, super::PtyOutputDrainStatus) {
        let mut collected = Vec::new();
        let mut clipped = false;
        let mut buf = [0u8; 8192];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return (
                    collected,
                    super::PtyOutputDrainStatus::IncompleteForcedClose,
                );
            }
            let rem = deadline.saturating_duration_since(now);
            match tokio::time::timeout(rem, self.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    let status = if clipped {
                        super::PtyOutputDrainStatus::Clipped
                    } else {
                        super::PtyOutputDrainStatus::Complete
                    };
                    return (collected, status);
                }
                Ok(Ok(n)) => {
                    if collected.len() < max_bytes {
                        let take = n.min(max_bytes - collected.len());
                        collected.extend_from_slice(&buf[..take]);
                        if take < n {
                            clipped = true;
                        }
                    } else {
                        clipped = true;
                    }
                }
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => {
                    // Linux PTY master returns EIO once all slave fds close — normal EOF.
                    let status = if clipped {
                        super::PtyOutputDrainStatus::Clipped
                    } else {
                        super::PtyOutputDrainStatus::Complete
                    };
                    return (collected, status);
                }
                Ok(Err(_)) => {
                    return (collected, super::PtyOutputDrainStatus::ReadError);
                }
                Err(_) => {
                    return (
                        collected,
                        super::PtyOutputDrainStatus::IncompleteForcedClose,
                    );
                }
            }
        }
    }

    /// Signal the whole process group, not just the shell.
    ///
    /// The shell is a session leader with children of its own; killing only it
    /// would orphan whatever it was running — a `tail -f` or an editor that
    /// keeps the pty alive and the session's resources with it. SIGHUP is the
    /// signal a terminal hangup actually delivers, so a shell handles it the
    /// way it was designed to.
    pub fn kill_group(&self) {
        if self.pgid > 0 {
            // SAFETY: a plain kill(2) on a pid we started. A stale pgid can
            // only fail with ESRCH, never reach an unrelated process — the pid
            // is not reaped until `wait`, so it cannot have been recycled.
            unsafe {
                libc::killpg(self.pgid, libc::SIGHUP);
            }
        }
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        // A dropped session must not leave a shell running against a master
        // nobody reads — that is a process leak reachable from the network.
        if self.hard_kill {
            if self.pgid > 0 && self.child.id().is_some() {
                // SAFETY: this owner has not reaped its session leader, so the
                // group id cannot have been reassigned. No delayed signal task.
                unsafe {
                    libc::killpg(self.pgid, libc::SIGKILL);
                }
            }
        } else {
            self.kill_group();
        }
    }
}

/// Write and resize half of a [`PtyProcess`], separable so the input pump and
/// the output pump can run as independent tasks.
#[derive(Clone)]
pub struct PtyHandle {
    master: Arc<AsyncFd<OwnedFd>>,
}

impl PtyHandle {
    /// Execute a SINGLE low-level OS `write(2)` against the PTY master fd and
    /// immediately return the exact byte count accepted by the kernel (`I5`).
    ///
    /// Loops only on `WouldBlock` / `EINTR` (when 0 bytes were transferred);
    /// every partial or full write returns `Ok(n)` immediately so callers can
    /// advance `written_offset += n` without ever replaying already-written bytes.
    pub async fn write_once(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let mut guard = self.master.writable().await?;
            match guard.try_io(|inner| raw_write(inner.as_raw_fd(), buf)) {
                Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write client input into the terminal, looping until all of it lands —
    /// a short write on a pty is normal when the line discipline's buffer is
    /// full, and dropping the remainder would silently eat keystrokes.
    pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.write_once(buf).await?;
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Tell the terminal its new geometry (including pixel dimensions when known).
    pub fn resize_with_pixels(&self, size: WinSize, xpixel: u16, ypixel: u16) -> io::Result<()> {
        let size = size.sane();
        let ws = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: xpixel,
            ws_ypixel: ypixel,
        };
        // SAFETY: a well-formed winsize for an fd this struct owns.
        let rc = unsafe {
            libc::ioctl(
                self.master.as_raw_fd(),
                libc::TIOCSWINSZ as _,
                std::ptr::addr_of!(ws),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Tell the terminal its new geometry.
    ///
    /// This is what makes a resized client window reflow rather than keep
    /// drawing at the old size; the kernel also sends SIGWINCH to the
    /// foreground group, which is how applications learn to redraw.
    pub fn resize(&self, size: WinSize) -> io::Result<()> {
        self.resize_with_pixels(size, 0, 0)
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl on an fd we own.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn raw_read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for `buf.len()` writes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn raw_write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `buf` is valid for `buf.len()` reads.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_pty_hands_back_two_usable_fds() {
        let (master, slave) = open_pty(WinSize { cols: 80, rows: 24 }).expect("a pty pair");
        assert!(master.as_raw_fd() >= 0);
        assert!(slave.as_raw_fd() >= 0);
        assert_ne!(master.as_raw_fd(), slave.as_raw_fd());
    }

    #[test]
    fn open_pty_original_descriptors_are_close_on_exec() {
        let (master, slave) = open_pty(WinSize { cols: 80, rows: 24 }).unwrap();
        for fd in [&master, &slave] {
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_real_pty_shell_inherits_only_its_three_terminal_stdio_descriptors() {
        // Read THIS shell's fd table, not readlink's. Stdio remains a real
        // terminal, but neither original openpty fd may survive exec.
        let command = r#"test -t 0 && test -t 1 && test -t 2 || exit 7; for f in /proc/$$/fd/*; do n=${f##*/}; [ "$n" -gt 2 ] || continue; t=$(readlink "$f" 2>/dev/null) || continue; case "$t" in /dev/pts/*|/dev/ptmx) printf 'EXTRA_PTY_FD=%s:%s\n' "$n" "$t";; esac; done; printf 'FD-CHECK-DONE\n'"#;
        let mut pty = PtyProcess::spawn(
            Some(command),
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .unwrap();
        pty.hard_kill_on_drop();
        let mut bytes = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut buf = [0u8; 1024];
            loop {
                let n = pty.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("terminal must reach EOF without hidden inherited slave fds");
        assert_eq!(pty.wait().await, 0);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("FD-CHECK-DONE"));
        assert!(
            !text.contains("EXTRA_PTY_FD="),
            "unexpected inherited descriptor: {text}"
        );
    }

    /// The geometry asked for is the geometry the terminal reports — this is
    /// what `stty size` inside the session reads.
    #[tokio::test]
    async fn a_session_sees_the_geometry_it_was_given() {
        let mut pty = PtyProcess::spawn(
            Some("stty size"),
            "xterm",
            WinSize {
                cols: 132,
                rows: 43,
            },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a pty session");

        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match pty.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        let _ = pty.wait().await;
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("43 132"),
            "the session should see 43 rows by 132 cols, got {text:?}"
        );
    }

    /// The whole point of the module: output arrives as it is produced, and the
    /// session ends cleanly when the shell exits.
    #[tokio::test]
    async fn a_session_streams_output_and_reports_its_exit_status() {
        let mut pty = PtyProcess::spawn(
            Some("echo hello-from-the-tty; exit 7"),
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a pty session");

        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match pty.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        assert!(
            String::from_utf8_lossy(&out).contains("hello-from-the-tty"),
            "expected the command's output, got {:?}",
            String::from_utf8_lossy(&out)
        );
        assert_eq!(pty.wait().await, 7, "the shell's exit code must survive");
    }

    /// Input written to the handle reaches the shell's stdin. Proves the two
    /// halves can be driven from separate tasks, which is how a real session
    /// runs.
    #[tokio::test]
    async fn keystrokes_written_to_the_handle_reach_the_shell() {
        let mut pty = PtyProcess::spawn(
            None,
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a pty session");
        let handle = pty.handle();

        handle
            .write_all(b"echo marker-9271\nexit\n")
            .await
            .expect("writing to the terminal");

        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match pty.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        let _ = pty.wait().await;
        assert!(
            String::from_utf8_lossy(&out).contains("marker-9271"),
            "the shell should have run what we typed, got {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// Resizing a live terminal is accepted; a session that outlives a client
    /// window change must not fail.
    #[tokio::test]
    async fn a_live_terminal_can_be_resized() {
        let mut pty = PtyProcess::spawn(
            None,
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a pty session");
        pty.handle()
            .resize(WinSize {
                cols: 200,
                rows: 60,
            })
            .expect("resizing a live terminal");
        pty.kill_group();
        let _ = pty.wait().await;
    }

    /// Even when the daemon itself was started under `nohup` (so `SIGHUP` is
    /// `SIG_IGN`) or with signals masked, a PTY session's shell must start with
    /// default signal dispositions and an empty signal mask so closing the
    /// terminal ends the shell within 2 s instead of leaking or hanging.
    #[tokio::test]
    async fn a_pty_shell_exits_on_close_even_when_parent_ignores_sighup() {
        const CHILD_ENV: &str = "MH_PTY_SIGHUP_IGNORED_SUBPROC";
        if std::env::var_os(CHILD_ENV).is_none() {
            let exe = std::env::current_exe().expect("test binary path");
            let mut cmd = tokio::process::Command::new(exe);
            cmd.arg("--exact")
                .arg("pty::unix::tests::a_pty_shell_exits_on_close_even_when_parent_ignores_sighup")
                .arg("--nocapture")
                .env(CHILD_ENV, "1");
            unsafe {
                cmd.pre_exec(|| {
                    for sig in [
                        libc::SIGHUP,
                        libc::SIGINT,
                        libc::SIGQUIT,
                        libc::SIGPIPE,
                        libc::SIGTERM,
                    ] {
                        if libc::signal(sig, libc::SIG_IGN) == libc::SIG_ERR {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    let mut mask: libc::sigset_t = std::mem::zeroed();
                    if libc::sigemptyset(&mut mask) != 0
                        || libc::sigaddset(&mut mask, libc::SIGHUP) != 0
                        || libc::sigaddset(&mut mask, libc::SIGTERM) != 0
                        || libc::sigprocmask(
                            libc::SIG_BLOCK,
                            std::ptr::addr_of!(mask),
                            std::ptr::null_mut(),
                        ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let out = tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output())
                .await
                .expect("subprocess test timed out")
                .expect("spawn subprocess test");
            assert!(
                out.status.success(),
                "subprocess failed ({}):\nstdout:\n{}\nstderr:\n{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        // Inside the child process where SIGHUP..SIGTERM are SIG_IGN and masked:
        let mut cur: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut cur) },
            0
        );
        assert_eq!(
            cur.sa_sigaction,
            libc::SIG_IGN,
            "precondition: parent must have SIGHUP = SIG_IGN"
        );

        let mut pty = PtyProcess::spawn(
            None,
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("a pty session");
        let handle = pty.handle();
        handle
            .write_all(b"echo pty-sighup-ready-4019\n")
            .await
            .expect("write probe command");
        drop(handle);

        let mut seen = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut buf = [0u8; 512];
            loop {
                let n = pty.read(&mut buf).await.expect("read pty");
                assert!(n > 0, "shell exited unexpectedly before readiness marker");
                seen.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&seen).contains("pty-sighup-ready-4019") {
                    break;
                }
            }
        })
        .await
        .expect("shell should print readiness marker");

        // Closing the session sends SIGHUP to the process group; the shell must
        // exit within 2 s rather than ignore SIGHUP.
        pty.kill_group();
        match tokio::time::timeout(std::time::Duration::from_secs(2), pty.wait()).await {
            Ok(_status) => {}
            Err(_) => {
                pty.hard_kill_on_drop();
                drop(pty);
                panic!("shell ignored SIGHUP and did not exit within 2 s on terminal close");
            }
        }
    }

    /// The PTY path refuses what every other execution path refuses, for the
    /// same reason and in the same words — one identity model, not two.
    /// `console_user` with nobody at the screen (FR-97 P5a) is the refusal
    /// every CI runner meets; a desktop running the tests as the person at it
    /// can honour it, so there this test proves nothing and says so.
    #[test]
    fn the_identity_rules_are_the_same_ones_exec_enforces() {
        let who = crate::exec::RunAs::ConsoleUser;
        let mut probe = tokio::process::Command::new("/bin/true");
        let Err(exec_says) = crate::exec::apply_run_as(&mut probe, &who) else {
            eprintln!("skipped: someone is at this machine's screen, so console_user can run");
            return;
        };
        let err = PtyProcess::spawn(None, "xterm", WinSize { cols: 80, rows: 24 }, &who)
            .expect_err("the pty must refuse what exec refuses");
        assert_eq!(err, exec_says, "the same refusal, in the same words");
        assert!(
            err.contains("console_user"),
            "the refusal must name the mode, got {err:?}"
        );
    }

    #[tokio::test]
    async fn unsupported_forwarded_locale_is_rejected_without_bash_setlocale_warning() {
        let extra_env = vec![
            ("LANG".to_string(), "xx_NONEXISTENT_999.UTF-8".to_string()),
            (
                "LC_CTYPE".to_string(),
                "xx_NONEXISTENT_999.UTF-8".to_string(),
            ),
            (
                "LC_COLLATE".to_string(),
                "xx_NONEXISTENT_999.UTF-8".to_string(),
            ),
            ("LC_NUMERIC".to_string(), "C".to_string()),
            ("COLORTERM".to_string(), "truecolor".to_string()),
        ];
        // Run an interactive-like bash login check that forces bash to call
        // `setlocale()` on LANG/LC_* and prints the resulting env.
        let mut pty = PtyProcess::spawn_with_env(
            Some(
                "bash -c 'printf \"LANG=%s\\nLC_CTYPE=%s\\nLC_NUMERIC=%s\\nCOLORTERM=%s\\n\" \"$LANG\" \"$LC_CTYPE\" \"$LC_NUMERIC\" \"$COLORTERM\"'",
            ),
            "xterm-256color",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
            &extra_env,
        )
        .expect("spawn pty with unsupported forwarded locale");

        let mut output = Vec::new();
        let mut buf = [0u8; 1024];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Ok(n) = pty.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                output.extend_from_slice(&buf[..n]);
            }
        })
        .await;
        let _ = pty.wait().await;

        let text = String::from_utf8_lossy(&output);
        assert!(
            !text.contains("setlocale"),
            "shell must not emit setlocale warnings for unsupported forwarded locales; got:\n{text}"
        );
        assert!(
            !text.contains("xx_NONEXISTENT_999.UTF-8"),
            "unsupported locale value must be dropped before exec; got:\n{text}"
        );
        assert!(
            text.contains("LC_NUMERIC=C"),
            "supported locale values must still be forwarded; got:\n{text}"
        );
        assert!(
            text.contains("COLORTERM=truecolor"),
            "non-locale allowlisted env vars must still be forwarded; got:\n{text}"
        );

        // Also exercise a real login shell (`command = None`, i.e. `-bash`),
        // which is what emits `-bash: warning: setlocale: ...` on startup.
        let mut login_pty = PtyProcess::spawn_with_env(
            None,
            "xterm-256color",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
            &extra_env,
        )
        .expect("spawn login pty with unsupported forwarded locale");
        let handle = login_pty.handle();
        handle
            .write_all(b"echo LOGIN_LOCALE_OK; exit\n")
            .await
            .expect("write login probe");
        drop(handle);

        let mut login_out = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Ok(n) = login_pty.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                login_out.extend_from_slice(&buf[..n]);
            }
        })
        .await;
        let _ = login_pty.wait().await;
        let login_text = String::from_utf8_lossy(&login_out);
        assert!(
            login_text.contains("LOGIN_LOCALE_OK"),
            "login shell should run cleanly; got:\n{login_text}"
        );
        assert!(
            !login_text.contains("setlocale"),
            "login shell must not emit setlocale warnings; got:\n{login_text}"
        );
    }

    #[tokio::test]
    async fn write_once_reports_exact_bytes_written_for_keystrokes() {
        let mut pty = PtyProcess::spawn(
            Some("stty -echo; IFS= read -r line; printf 'GOT:%s\\n' \"$line\""),
            "xterm",
            WinSize { cols: 80, rows: 24 },
            &crate::exec::RunAs::Daemon,
        )
        .expect("spawn pty");
        let handle = pty.handle();
        let payload = b"partial-fence-ok\n";
        let mut written = 0usize;
        while written < payload.len() {
            let n = handle
                .write_once(&payload[written..])
                .await
                .expect("write_once");
            assert!(n > 0 && written + n <= payload.len());
            written += n;
        }
        assert_eq!(written, payload.len());

        let mut output = Vec::new();
        let mut buf = [0u8; 512];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Ok(n) = pty.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                output.extend_from_slice(&buf[..n]);
            }
        })
        .await;
        assert_eq!(pty.wait().await, 0);
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("GOT:partial-fence-ok"), "got:\n{text}");
    }
}
