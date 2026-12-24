// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! High-throughput TCP socket tuning and bidirectional forwarding primitives.
//!
//! Unifies L4 proxy/forwarder performance across `tunnel-core`, `meshharbord`,
//! and `meshharbor-cli`:
//! * [`tune_tcp_stream`] — always enables `TCP_NODELAY`, requests Linux BBR
//!   congestion control per-socket on non-constrained hosts, and requests 4 MiB
//!   socket buffers on macOS/Windows bulk paths while preserving Linux kernel
//!   dynamic TCP buffer autotuning.
//! * [`copy_bidirectional_adaptive`] / [`copy_bidirectional_bulk`] — sized
//!   userspace bidirectional relays (64 KiB / 256 KiB; 16 KiB on constrained
//!   hosts) replacing Tokio's 8 KiB default for mixed streams.
//! * [`copy_bidirectional_tcp_zero_copy`] — non-blocking Linux kernel zero-copy
//!   `splice(2)` between two [`TcpStream`]s with exact pipe accounting, clean
//!   TCP half-close (`SHUT_WR`), and zero-loss fallback to adaptive copy when
//!   `splice(2)` is unsupported or denied (`EINVAL`/`ENOSYS`/`EOPNOTSUPP`/
//!   `EPERM`/`EACCES`).

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Buffer size per direction for mixed / multiplexed streams on normal hosts.
pub const ADAPTIVE_COPY_BUF: usize = 64 * 1024;
/// Buffer size per direction for dedicated bulk bridges on normal hosts.
pub const BULK_COPY_BUF: usize = 256 * 1024;
/// Buffer size per direction on constrained-memory / router-class hosts.
pub const CONSTRAINED_COPY_BUF: usize = 16 * 1024;

/// Default TCP keepalive idle time applied by [`tune_tcp_stream`].
pub const TCP_KEEPALIVE_TIME: std::time::Duration = std::time::Duration::from_secs(30);
/// Default TCP keepalive probe interval applied by [`tune_tcp_stream`].
pub const TCP_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// Default TCP keepalive probe retry count on Unix targets.
#[cfg(not(windows))]
pub const TCP_KEEPALIVE_RETRIES: u32 = 3;
/// Linux `TCP_USER_TIMEOUT` (ms) so silently blackholed half-open TCP flows
/// abort cleanly in 60 s instead of stalling for ~15 min.
#[cfg(target_os = "linux")]
pub const LINUX_TCP_USER_TIMEOUT_MS: u32 = 60_000;

/// Whether this process runs on a constrained-memory / router-class host
/// (OpenWrt musl, <= 512 MiB RAM, or `OVERLAY_NETSTACK_LOW_MEM=1`).
#[inline]
pub fn is_constrained() -> bool {
    crate::env::is_constrained_memory_host()
}

/// Adaptive per-direction copy buffer size (64 KiB normal, 16 KiB constrained).
#[inline]
pub fn adaptive_copy_buf_size() -> usize {
    if is_constrained() {
        CONSTRAINED_COPY_BUF
    } else {
        ADAPTIVE_COPY_BUF
    }
}

/// Bulk per-direction copy buffer size (256 KiB normal, 16 KiB constrained).
#[inline]
pub fn bulk_copy_buf_size() -> usize {
    if is_constrained() {
        CONSTRAINED_COPY_BUF
    } else {
        BULK_COPY_BUF
    }
}

/// Whether the current CPU exposes hardware-accelerated AES-GCM instructions
/// (`AES-NI + PCLMULQDQ` on x86/x86_64, `AES + PMULL` on aarch64).
///
/// Used by SSH server/client cipher negotiation to prefer `aes256-gcm` /
/// `aes128-gcm` when hardware acceleration is available and `chacha20-poly1305`
/// otherwise.
#[inline]
pub fn has_hw_aes_gcm() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Best-effort resize of a Linux pipe fd to 256 KiB on non-constrained hosts
/// via `fcntl(F_SETPIPE_SZ)`.
///
/// Ignores `EPERM`/`ENOMEM`/`EINVAL` cleanly (for example, unprivileged
/// containers with a lower `fs.pipe-max-size` sysctl).
#[cfg(target_os = "linux")]
pub fn tune_pipe_fd(fd: std::os::fd::RawFd) {
    if is_constrained() {
        return;
    }
    const STEPS: &[libc::c_int] = &[256 * 1024, 128 * 1024];
    for &sz in STEPS {
        // SAFETY: `F_SETPIPE_SZ` takes a single `c_int` byte count; the kernel
        // validates the fd and bounds and returns -1 on refusal.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, sz) };
        if rc >= 0 {
            break;
        }
    }
}

/// Tune a [`TcpStream`] for low-latency / high-throughput forwarding.
///
/// * Always sets `TCP_NODELAY = true` (best-effort).
/// * Always enables OS TCP keepalive (`30 s` idle / `10 s` interval / `3`
///   retries on Unix) so half-open silent-drop flows do not linger forever.
/// * On Linux, sets `TCP_USER_TIMEOUT = 60 s` and (on non-constrained hosts)
///   best-effort requests per-socket BBR congestion control
///   (`TCP_CONGESTION = "bbr"`), cleanly ignoring `ENOENT`/`EPERM` if
///   `tcp_bbr` is unavailable.
/// * On non-constrained macOS/Windows hosts, bounds socket buffers to sane
///   weak-network limits (`1 MiB` bulk / `256 KiB` interactive send buffer) to
///   avoid multi-megabyte bufferbloat while keeping Linux kernel dynamic TCP
///   autotuning untouched.
pub fn tune_tcp_stream(stream: &TcpStream, bulk: bool) {
    let _ = stream.set_nodelay(true);

    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    #[cfg(not(windows))]
    let ka = ka.with_retries(TCP_KEEPALIVE_RETRIES);
    let _ = sock.set_tcp_keepalive(&ka);

    let constrained = is_constrained();

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let _ = bulk;
        let user_timeout: libc::c_uint = LINUX_TCP_USER_TIMEOUT_MS;
        // SAFETY: `stream` owns a live TCP socket fd and `user_timeout` is a
        // valid `c_uint` millisecond value for `TCP_USER_TIMEOUT`.
        let _ = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&raw const user_timeout).cast::<libc::c_void>(),
                std::mem::size_of_val(&user_timeout) as libc::socklen_t,
            )
        };
        if !constrained {
            const BBR: &[u8] = b"bbr\0";
            // SAFETY: `stream` owns a live TCP socket fd and `BBR` is a valid
            // NUL-terminated congestion-control name. Errors (ENOENT/EPERM)
            // are intentionally ignored.
            let _ = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    BBR.as_ptr().cast::<libc::c_void>(),
                    BBR.len() as libc::socklen_t,
                )
            };
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        if !constrained {
            if bulk {
                const BULK_STEPS: &[usize] = &[1024 * 1024, 512 * 1024, 256 * 1024];
                for &sz in BULK_STEPS {
                    if sock.set_recv_buffer_size(sz).is_ok() {
                        break;
                    }
                }
                for &sz in BULK_STEPS {
                    if sock.set_send_buffer_size(sz).is_ok() {
                        break;
                    }
                }
            } else {
                const INTERACTIVE_SNDBUF: usize = 256 * 1024;
                let _ = sock.set_send_buffer_size(INTERACTIVE_SNDBUF);
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (bulk, constrained);
    }
}

/// Bidirectional copy with adaptive per-direction buffer sizes:
/// 64 KiB on normal hosts, 16 KiB on constrained hosts.
pub async fn copy_bidirectional_adaptive<A, B>(
    a: &mut A,
    b: &mut B,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let sz = adaptive_copy_buf_size();
    tokio::io::copy_bidirectional_with_sizes(a, b, sz, sz).await
}

/// Bidirectional copy with bulk per-direction buffer sizes:
/// 256 KiB on normal hosts, 16 KiB on constrained hosts.
pub async fn copy_bidirectional_bulk<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let sz = bulk_copy_buf_size();
    tokio::io::copy_bidirectional_with_sizes(a, b, sz, sz).await
}

/// Bidirectional TCP-to-TCP relay using Linux zero-copy `splice(2)` on
/// non-constrained Linux hosts, falling back cleanly to
/// [`copy_bidirectional_adaptive`] elsewhere or when `splice(2)` is
/// unsupported.
pub async fn copy_bidirectional_tcp_zero_copy(
    a: &mut TcpStream,
    b: &mut TcpStream,
) -> std::io::Result<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        if !is_constrained() {
            return linux_splice::copy_bidirectional_splice(a, b).await;
        }
    }
    copy_bidirectional_adaptive(a, b).await
}

#[cfg(target_os = "linux")]
mod linux_splice {
    use std::future::poll_fn;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
    use tokio::net::TcpStream;

    /// Max bytes requested per `splice(2)` syscall (matches tuned 256 KiB pipe).
    const SPLICE_CHUNK: usize = 256 * 1024;
    /// Non-blocking zero-copy page movement without TCP_CORK-like `SPLICE_F_MORE`
    /// so interactive small writes flush immediately.
    const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    /// Cooperative per-poll iteration budget so one saturated direction never
    /// starves the opposite direction or sibling tasks.
    const MAX_LOOPS_PER_POLL: usize = 32;

    struct PipePair {
        rd: OwnedFd,
        wr: OwnedFd,
    }

    impl PipePair {
        fn new() -> io::Result<Self> {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` points to a valid 2-element `c_int` array.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `pipe2` succeeded and returned two newly opened descriptors.
            let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            super::tune_pipe_fd(wr.as_raw_fd());
            Ok(Self { rd, wr })
        }
    }

    pub(super) trait SpliceOps {
        fn splice_in(&mut self, src_fd: RawFd, pipe_wr: RawFd, len: usize) -> io::Result<usize>;
        fn splice_out(&mut self, pipe_rd: RawFd, dst_fd: RawFd, len: usize) -> io::Result<usize>;
    }

    struct RealSplice;

    impl SpliceOps for RealSplice {
        #[inline]
        fn splice_in(&mut self, src_fd: RawFd, pipe_wr: RawFd, len: usize) -> io::Result<usize> {
            raw_splice(src_fd, pipe_wr, len)
        }

        #[inline]
        fn splice_out(&mut self, pipe_rd: RawFd, dst_fd: RawFd, len: usize) -> io::Result<usize> {
            raw_splice(pipe_rd, dst_fd, len)
        }
    }

    fn raw_splice(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        loop {
            // SAFETY: descriptors are live (`TcpStream` / `OwnedFd`), offsets are
            // NULL (required for pipes and sockets), and `SPLICE_F_NONBLOCK`
            // guarantees non-blocking semantics.
            let n = unsafe {
                libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    SPLICE_FLAGS,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    #[inline]
    fn is_splice_unsupported(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::PermissionDenied
            || matches!(
                err.raw_os_error(),
                Some(
                    libc::EINVAL
                        | libc::ENOSYS
                        | libc::EOPNOTSUPP
                        | libc::EPERM
                        | libc::EACCES
                )
            )
    }

    fn shutdown_write(dst: &TcpStream) -> io::Result<()> {
        // SAFETY: `dst` is a live TCP socket fd; `SHUT_WR` sends FIN without
        // closing the descriptor or disturbing the read half.
        let rc = unsafe { libc::shutdown(dst.as_raw_fd(), libc::SHUT_WR) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTCONN) {
            return Ok(());
        }
        Err(err)
    }

    enum DirStep {
        Pending,
        Done(u64),
        Unsupported,
        Err(io::Error),
    }

    struct DirState {
        pipe: PipePair,
        in_pipe: usize,
        eof: bool,
        done: bool,
        transferred: u64,
    }

    impl DirState {
        fn new(pipe: PipePair) -> Self {
            Self {
                pipe,
                in_pipe: 0,
                eof: false,
                done: false,
                transferred: 0,
            }
        }

        /// Advance one direction (`src -> pipe -> dst`).
        ///
        /// Key epoll-safety invariant:
        /// * `splice(src -> pipe)` is ONLY called when `self.in_pipe == 0`
        ///   (pipe is completely empty — 0 bytes and 0 occupied page slots), so
        ///   any `WouldBlock` is guaranteed to come from `src`, never from a
        ///   full pipe.
        /// * `splice(pipe -> dst)` is ONLY called when `self.in_pipe > 0`, so
        ///   any `WouldBlock` is guaranteed to come from `dst`, never from an
        ///   empty pipe.
        ///
        /// Because `TcpStream::try_io` clears Tokio's edge-triggered readiness
        /// bit on `WouldBlock`, maintaining this strict empty/non-empty split
        /// prevents lost epoll wakeups and busy-spin loops by construction.
        fn poll_step<O: SpliceOps>(
            &mut self,
            cx: &mut Context<'_>,
            src: &TcpStream,
            dst: &TcpStream,
            ops: &mut O,
        ) -> DirStep {
            if self.done {
                return DirStep::Done(self.transferred);
            }

            for _ in 0..MAX_LOOPS_PER_POLL {
                if self.in_pipe == 0 {
                    if self.eof {
                        if let Err(e) = shutdown_write(dst) {
                            return DirStep::Err(e);
                        }
                        self.done = true;
                        return DirStep::Done(self.transferred);
                    }

                    match src.poll_read_ready(cx) {
                        Poll::Pending => return DirStep::Pending,
                        Poll::Ready(Err(e)) => return DirStep::Err(e),
                        Poll::Ready(Ok(())) => {}
                    }

                    let src_fd = src.as_raw_fd();
                    let wr_fd = self.pipe.wr.as_raw_fd();
                    match src.try_io(Interest::READABLE, || ops.splice_in(src_fd, wr_fd, SPLICE_CHUNK)) {
                        Ok(0) => {
                            self.eof = true;
                            continue;
                        }
                        Ok(n) => {
                            self.in_pipe += n;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            // Readiness bit cleared; loop so `poll_read_ready(cx)`
                            // registers the waker.
                            continue;
                        }
                        Err(e) if is_splice_unsupported(&e) => {
                            return DirStep::Unsupported;
                        }
                        Err(e) => return DirStep::Err(e),
                    }
                } else {
                    match dst.poll_write_ready(cx) {
                        Poll::Pending => return DirStep::Pending,
                        Poll::Ready(Err(e)) => return DirStep::Err(e),
                        Poll::Ready(Ok(())) => {}
                    }

                    let rd_fd = self.pipe.rd.as_raw_fd();
                    let dst_fd = dst.as_raw_fd();
                    let pending = self.in_pipe;
                    match dst.try_io(Interest::WRITABLE, || ops.splice_out(rd_fd, dst_fd, pending)) {
                        Ok(0) => {
                            return DirStep::Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "splice to destination TCP socket wrote 0 bytes",
                            ));
                        }
                        Ok(n) => {
                            self.in_pipe -= n;
                            self.transferred += n as u64;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            // Readiness bit cleared; loop so `poll_write_ready(cx)`
                            // registers the waker.
                            continue;
                        }
                        Err(e) if is_splice_unsupported(&e) => {
                            return DirStep::Unsupported;
                        }
                        Err(e) => return DirStep::Err(e),
                    }
                }
            }

            cx.waker().wake_by_ref();
            DirStep::Pending
        }
    }

    enum SpliceOutcome {
        Done(u64, u64),
        Unsupported,
        Err(io::Error),
    }

    fn drain_pipe_exact(fd: RawFd, expected: usize) -> io::Result<Vec<u8>> {
        if expected == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; expected];
        let mut off = 0;
        while off < expected {
            // SAFETY: `fd` is a valid non-blocking pipe read fd and `&mut buf[off..]`
            // is a valid mutable byte buffer of length `expected - off`.
            let n = unsafe {
                libc::read(
                    fd,
                    buf[off..].as_mut_ptr().cast::<libc::c_void>(),
                    expected - off,
                )
            };
            if n > 0 {
                off += n as usize;
            } else if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "pipe closed before draining buffered splice bytes",
                ));
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
        Ok(buf)
    }

    /// Adapter that replays bytes drained from a splice pipe ahead of the
    /// underlying [`TcpStream`] so fallback to buffered copy never loses or
    /// deadlocks in-flight bytes and never double-shuts down a finished half.
    struct PreloadedTcp<'a> {
        inner: &'a mut TcpStream,
        prefix: Vec<u8>,
        pos: usize,
        read_eof: bool,
        skip_shutdown: bool,
    }

    impl AsyncRead for PreloadedTcp<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.pos < this.prefix.len() {
                let avail = this.prefix.len() - this.pos;
                let take = avail.min(buf.remaining());
                buf.put_slice(&this.prefix[this.pos..this.pos + take]);
                this.pos += take;
                if this.pos == this.prefix.len() {
                    this.prefix = Vec::new();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut *this.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for PreloadedTcp<'_> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.skip_shutdown {
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut *this.inner).poll_shutdown(cx)
        }
    }

    pub(super) async fn copy_bidirectional_splice(
        a: &mut TcpStream,
        b: &mut TcpStream,
    ) -> io::Result<(u64, u64)> {
        copy_bidirectional_splice_with_ops(a, b, RealSplice).await
    }

    pub(super) async fn copy_bidirectional_splice_with_ops<O: SpliceOps>(
        a: &mut TcpStream,
        b: &mut TcpStream,
        mut ops: O,
    ) -> io::Result<(u64, u64)> {
        let (Ok(pipe_ab), Ok(pipe_ba)) = (PipePair::new(), PipePair::new()) else {
            return super::copy_bidirectional_adaptive(a, b).await;
        };

        let mut a_to_b = DirState::new(pipe_ab);
        let mut b_to_a = DirState::new(pipe_ba);

        let outcome = poll_fn(|cx| {
            let ab = a_to_b.poll_step(cx, a, b, &mut ops);
            if let DirStep::Err(e) = ab {
                return Poll::Ready(SpliceOutcome::Err(e));
            }
            if matches!(ab, DirStep::Unsupported) {
                return Poll::Ready(SpliceOutcome::Unsupported);
            }

            let ba = b_to_a.poll_step(cx, b, a, &mut ops);
            if let DirStep::Err(e) = ba {
                return Poll::Ready(SpliceOutcome::Err(e));
            }
            if matches!(ba, DirStep::Unsupported) {
                return Poll::Ready(SpliceOutcome::Unsupported);
            }

            match (ab, ba) {
                (DirStep::Done(n_ab), DirStep::Done(n_ba)) => {
                    Poll::Ready(SpliceOutcome::Done(n_ab, n_ba))
                }
                _ => Poll::Pending,
            }
        })
        .await;

        match outcome {
            SpliceOutcome::Done(n_ab, n_ba) => Ok((n_ab, n_ba)),
            SpliceOutcome::Err(e) => Err(e),
            SpliceOutcome::Unsupported => {
                // Drain any bytes sitting in either pipe before dropping the
                // pipes so zero bytes are lost on fallback.
                let pending_ab = drain_pipe_exact(a_to_b.pipe.rd.as_raw_fd(), a_to_b.in_pipe)?;
                let pending_ba = drain_pipe_exact(b_to_a.pipe.rd.as_raw_fd(), b_to_a.in_pipe)?;
                let prior_ab = a_to_b.transferred;
                let prior_ba = b_to_a.transferred;
                let ab_read_eof = a_to_b.eof || a_to_b.done;
                let ba_read_eof = b_to_a.eof || b_to_a.done;
                let a_skip_shutdown = b_to_a.done;
                let b_skip_shutdown = a_to_b.done;
                drop(a_to_b);
                drop(b_to_a);

                let mut pa = PreloadedTcp {
                    inner: a,
                    prefix: pending_ab,
                    pos: 0,
                    read_eof: ab_read_eof,
                    skip_shutdown: a_skip_shutdown,
                };
                let mut pb = PreloadedTcp {
                    inner: b,
                    prefix: pending_ba,
                    pos: 0,
                    read_eof: ba_read_eof,
                    skip_shutdown: b_skip_shutdown,
                };
                let (rem_ab, rem_ba) = super::copy_bidirectional_adaptive(&mut pa, &mut pb).await?;
                Ok((prior_ab + rem_ab, prior_ba + rem_ba))
            }
        }
    }

    #[cfg(test)]
    pub(super) fn raw_splice_for_test(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        raw_splice(fd_in, fd_out, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (c.unwrap(), s.unwrap().0)
    }

    /// Deterministic PRNG payload (xorshift64*) so tests verify exact bytes
    /// without slow cryptographic generation.
    fn pseudo_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut x = seed | 1;
        for chunk in out.chunks_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        out
    }

    fn sha256_hex(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[tokio::test]
    async fn tune_tcp_stream_enables_nodelay_for_both_modes() {
        let (a, b) = loopback_pair().await;
        tune_tcp_stream(&a, false);
        tune_tcp_stream(&b, true);
        assert!(a.nodelay().unwrap(), "TCP_NODELAY must be enabled (bulk=false)");
        assert!(b.nodelay().unwrap(), "TCP_NODELAY must be enabled (bulk=true)");
        assert!(
            socket2::SockRef::from(&a).keepalive().unwrap(),
            "SO_KEEPALIVE must be enabled"
        );
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let mut val: libc::c_uint = 0;
            let mut len = std::mem::size_of_val(&val) as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    a.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    (&raw mut val).cast::<libc::c_void>(),
                    &raw mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt(TCP_USER_TIMEOUT) failed");
            assert_eq!(val, LINUX_TCP_USER_TIMEOUT_MS);
        }
    }

    #[test]
    fn copy_buf_sizes_respect_bounds_and_hw_aes_probe_is_stable() {
        assert_eq!(ADAPTIVE_COPY_BUF, 64 * 1024);
        assert_eq!(BULK_COPY_BUF, 256 * 1024);
        assert_eq!(CONSTRAINED_COPY_BUF, 16 * 1024);
        assert!(adaptive_copy_buf_size() >= CONSTRAINED_COPY_BUF);
        assert!(bulk_copy_buf_size() >= adaptive_copy_buf_size());
        assert_eq!(has_hw_aes_gcm(), has_hw_aes_gcm());
    }

    #[tokio::test]
    async fn adaptive_and_bulk_copy_preserve_bidirectional_payloads() {
        let payload_a = pseudo_bytes(0x1111, 512 * 1024 + 137);
        let payload_b = pseudo_bytes(0x2222, 384 * 1024 + 91);

        let (cli_a, mut mid_a) = loopback_pair().await;
        let (mut mid_b, cli_b) = loopback_pair().await;

        let proxy = tokio::spawn(async move {
            copy_bidirectional_adaptive(&mut mid_a, &mut mid_b).await
        });

        let send_a = payload_a.clone();
        let send_b = payload_b.clone();
        let t_a = tokio::spawn(async move {
            let (mut r, mut w) = cli_a.into_split();
            let wt = tokio::spawn(async move {
                w.write_all(&send_a).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            wt.await.unwrap();
            got
        });
        let t_b = tokio::spawn(async move {
            let (mut r, mut w) = cli_b.into_split();
            let wt = tokio::spawn(async move {
                w.write_all(&send_b).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            wt.await.unwrap();
            got
        });

        let (got_on_a, got_on_b, (n_ab, n_ba)) = tokio::time::timeout(
            Duration::from_secs(10),
            async { (t_a.await.unwrap(), t_b.await.unwrap(), proxy.await.unwrap().unwrap()) },
        )
        .await
        .unwrap();

        assert_eq!(n_ab, payload_a.len() as u64);
        assert_eq!(n_ba, payload_b.len() as u64);
        assert_eq!(sha256_hex(&got_on_b), sha256_hex(&payload_a));
        assert_eq!(sha256_hex(&got_on_a), sha256_hex(&payload_b));

        // Exercise `copy_bidirectional_bulk` as well.
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut c1, mut m1) = loopback_pair().await;
            let (mut m2, mut c2) = loopback_pair().await;
            let p2 = tokio::spawn(async move { copy_bidirectional_bulk(&mut m1, &mut m2).await });
            c1.write_all(b"bulk-ping").await.unwrap();
            c1.shutdown().await.unwrap();
            let mut r = Vec::new();
            c2.read_to_end(&mut r).await.unwrap();
            assert_eq!(r, b"bulk-ping");
            c2.write_all(b"bulk-pong").await.unwrap();
            c2.shutdown().await.unwrap();
            let mut r2 = Vec::new();
            c1.read_to_end(&mut r2).await.unwrap();
            assert_eq!(r2, b"bulk-pong");
            assert_eq!(p2.await.unwrap().unwrap(), (9, 9));
        })
        .await
        .expect("bulk half-close exchange must finish promptly");
    }

    #[tokio::test]
    async fn tcp_zero_copy_multi_mib_bidirectional_sha256_exact() {
        const SIZE_A: usize = 6 * 1024 * 1024 + 4_093;
        const SIZE_B: usize = 5 * 1024 * 1024 + 1_997;

        let payload_a = pseudo_bytes(0xAAAA_BBBB, SIZE_A);
        let payload_b = pseudo_bytes(0xCCCC_DDDD, SIZE_B);
        let expect_a_sha = sha256_hex(&payload_a);
        let expect_b_sha = sha256_hex(&payload_b);

        let (cli_a, mut mid_a) = loopback_pair().await;
        let (mut mid_b, cli_b) = loopback_pair().await;
        tune_tcp_stream(&mid_a, true);
        tune_tcp_stream(&mid_b, true);

        let proxy = tokio::spawn(async move {
            copy_bidirectional_tcp_zero_copy(&mut mid_a, &mut mid_b).await
        });

        let task_a = tokio::spawn(async move {
            let (mut r, mut w) = cli_a.into_split();
            let wt = tokio::spawn(async move {
                w.write_all(&payload_a).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(SIZE_B);
            r.read_to_end(&mut got).await.unwrap();
            wt.await.unwrap();
            got
        });

        let task_b = tokio::spawn(async move {
            let (mut r, mut w) = cli_b.into_split();
            let wt = tokio::spawn(async move {
                w.write_all(&payload_b).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::with_capacity(SIZE_A);
            r.read_to_end(&mut got).await.unwrap();
            wt.await.unwrap();
            got
        });

        let (got_on_a, got_on_b, counts) = tokio::time::timeout(
            Duration::from_secs(20),
            async {
                (
                    task_a.await.unwrap(),
                    task_b.await.unwrap(),
                    proxy.await.unwrap().unwrap(),
                )
            },
        )
        .await
        .expect("multi-MiB zero-copy splice must finish promptly");

        assert_eq!(counts, (SIZE_A as u64, SIZE_B as u64));
        assert_eq!(got_on_b.len(), SIZE_A);
        assert_eq!(got_on_a.len(), SIZE_B);
        assert_eq!(sha256_hex(&got_on_b), expect_a_sha);
        assert_eq!(sha256_hex(&got_on_a), expect_b_sha);
    }

    #[tokio::test]
    async fn tcp_zero_copy_preserves_half_close_in_both_directions() {
        // Direction 1: A writes + half-closes FIRST, then B reads EOF and sends
        // its full reply before closing.
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut cli_a, mut mid_a) = loopback_pair().await;
            let (mut mid_b, mut cli_b) = loopback_pair().await;

            let proxy = tokio::spawn(async move {
                copy_bidirectional_tcp_zero_copy(&mut mid_a, &mut mid_b).await
            });

            cli_a.write_all(b"request-before-fin").await.unwrap();
            cli_a.shutdown().await.unwrap();

            let mut req = Vec::new();
            cli_b.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"request-before-fin");

            cli_b.write_all(b"reply-after-a-fin").await.unwrap();
            cli_b.shutdown().await.unwrap();

            let mut rep = Vec::new();
            cli_a.read_to_end(&mut rep).await.unwrap();
            assert_eq!(rep, b"reply-after-a-fin");

            let (n_ab, n_ba) = proxy.await.unwrap().unwrap();
            assert_eq!(n_ab, b"request-before-fin".len() as u64);
            assert_eq!(n_ba, b"reply-after-a-fin".len() as u64);
        })
        .await
        .expect("direction 1 half-close exchange must finish promptly");

        // Direction 2: B writes + half-closes FIRST, then A reads EOF and replies.
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut cli_a, mut mid_a) = loopback_pair().await;
            let (mut mid_b, mut cli_b) = loopback_pair().await;

            let proxy = tokio::spawn(async move {
                copy_bidirectional_tcp_zero_copy(&mut mid_a, &mut mid_b).await
            });

            cli_b.write_all(b"server-banner-then-fin").await.unwrap();
            cli_b.shutdown().await.unwrap();

            let mut banner = Vec::new();
            cli_a.read_to_end(&mut banner).await.unwrap();
            assert_eq!(banner, b"server-banner-then-fin");

            cli_a.write_all(b"client-after-b-fin").await.unwrap();
            cli_a.shutdown().await.unwrap();

            let mut tail = Vec::new();
            cli_b.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"client-after-b-fin");

            let (n_ab, n_ba) = proxy.await.unwrap().unwrap();
            assert_eq!(n_ab, b"client-after-b-fin".len() as u64);
            assert_eq!(n_ba, b"server-banner-then-fin".len() as u64);
        })
        .await
        .expect("direction 2 half-close exchange must finish promptly");
    }

    #[tokio::test]
    async fn tcp_zero_copy_handles_rapid_small_writes_and_zero_byte_eof() {
        // Zero-byte immediate EOF on both ends.
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut cli_a, mut mid_a) = loopback_pair().await;
            let (mut mid_b, mut cli_b) = loopback_pair().await;
            let proxy = tokio::spawn(async move {
                copy_bidirectional_tcp_zero_copy(&mut mid_a, &mut mid_b).await
            });
            cli_a.shutdown().await.unwrap();
            let mut buf = Vec::new();
            cli_b.read_to_end(&mut buf).await.unwrap();
            assert!(buf.is_empty());
            cli_b.shutdown().await.unwrap();
            cli_a.read_to_end(&mut buf).await.unwrap();
            assert!(buf.is_empty());
            assert_eq!(proxy.await.unwrap().unwrap(), (0, 0));
        })
        .await
        .expect("zero-byte EOF half-close exchange must finish promptly");

        // Rapid 1-byte..13-byte writes (exercises pipe page-slot pressure and
        // interactive flushing with TCP_NODELAY).
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut cli_a, mut mid_a) = loopback_pair().await;
            let (mut mid_b, mut cli_b) = loopback_pair().await;
            tune_tcp_stream(&cli_a, false);
            tune_tcp_stream(&cli_b, false);
            tune_tcp_stream(&mid_a, false);
            tune_tcp_stream(&mid_b, false);

            let proxy = tokio::spawn(async move {
                copy_bidirectional_tcp_zero_copy(&mut mid_a, &mut mid_b).await
            });

            let expected: Vec<u8> = (0u32..512)
                .flat_map(|i| [(i & 0xff) as u8, ((i >> 3) & 0xff) as u8])
                .collect();
            let expect_clone = expected.clone();
            let writer = tokio::spawn(async move {
                for (idx, chunk) in expect_clone.chunks(3).enumerate() {
                    cli_a.write_all(chunk).await.unwrap();
                    if idx % 37 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                cli_a.shutdown().await.unwrap();
                let mut ack = Vec::new();
                cli_a.read_to_end(&mut ack).await.unwrap();
                ack
            });

            let mut got = Vec::new();
            cli_b.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected);
            cli_b.write_all(b"ok").await.unwrap();
            cli_b.shutdown().await.unwrap();

            let ack = writer.await.unwrap();
            assert_eq!(ack, b"ok");
            assert_eq!(proxy.await.unwrap().unwrap(), (expected.len() as u64, 2));
        })
        .await
        .expect("rapid small writes exchange must finish promptly");
    }

    #[cfg(target_os = "linux")]
    async fn assert_splice_fallback_preserves_payloads<O>(ops: O, wait_both_readable: bool)
    where
        O: linux_splice::SpliceOps + Send + 'static,
    {
        let payload_a = pseudo_bytes(0x7777, 192 * 1024 + 55);
        let payload_b = pseudo_bytes(0x8888, 96 * 1024 + 33);
        let expect_a = sha256_hex(&payload_a);
        let expect_b = sha256_hex(&payload_b);

        let (cli_a, mut mid_a) = loopback_pair().await;
        let (mut mid_b, cli_b) = loopback_pair().await;

        let pa = payload_a.clone();
        let pb = payload_b.clone();
        let t_a = tokio::spawn(async move {
            let (mut r, mut w) = cli_a.into_split();
            let wt = tokio::spawn(async move {
                w.write_all(&pa).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            wt.await.unwrap();
            got
        });
        let t_b = tokio::spawn(async move {
            let (mut r, mut w) = cli_b.into_split();
            let wt = tokio::spawn(async move {
                w.write_all(&pb).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            wt.await.unwrap();
            got
        });

        let proxy = tokio::spawn(async move {
            if wait_both_readable {
                mid_a.readable().await.unwrap();
                mid_b.readable().await.unwrap();
            }
            linux_splice::copy_bidirectional_splice_with_ops(&mut mid_a, &mut mid_b, ops).await
        });

        let (got_a, got_b, counts) = tokio::time::timeout(Duration::from_secs(10), async {
            (
                t_a.await.unwrap(),
                t_b.await.unwrap(),
                proxy.await.unwrap().unwrap(),
            )
        })
        .await
        .expect("splice fallback must drain buffered pipe bytes cleanly");

        assert_eq!(counts, (payload_a.len() as u64, payload_b.len() as u64));
        assert_eq!(sha256_hex(&got_b), expect_a);
        assert_eq!(sha256_hex(&got_a), expect_b);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_splice_unsupported_fallback_drains_in_pipe_bytes_without_loss() {
        // Simulate a kernel/socket returning EINVAL on the first splice_out
        // AFTER bytes were already spliced into the kernel pipe!
        struct FailFirstOut;
        impl linux_splice::SpliceOps for FailFirstOut {
            fn splice_in(
                &mut self,
                src_fd: std::os::fd::RawFd,
                pipe_wr: std::os::fd::RawFd,
                len: usize,
            ) -> std::io::Result<usize> {
                linux_splice::raw_splice_for_test(src_fd, pipe_wr, len)
            }
            fn splice_out(
                &mut self,
                _pipe_rd: std::os::fd::RawFd,
                _dst_fd: std::os::fd::RawFd,
                _len: usize,
            ) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(libc::EINVAL))
            }
        }

        assert_splice_fallback_preserves_payloads(FailFirstOut, false).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_splice_eperm_on_splice_in_falls_back_preserving_in_pipe_bytes() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        // 1) Immediate container seccomp EPERM (and EACCES) on the very first splice_in.
        for errno in [libc::EPERM, libc::EACCES] {
            struct DenyAllSpliceIn {
                errno: i32,
                hit: Arc<AtomicBool>,
            }
            impl linux_splice::SpliceOps for DenyAllSpliceIn {
                fn splice_in(
                    &mut self,
                    _src_fd: std::os::fd::RawFd,
                    _pipe_wr: std::os::fd::RawFd,
                    _len: usize,
                ) -> std::io::Result<usize> {
                    self.hit.store(true, Ordering::SeqCst);
                    Err(std::io::Error::from_raw_os_error(self.errno))
                }
                fn splice_out(
                    &mut self,
                    pipe_rd: std::os::fd::RawFd,
                    dst_fd: std::os::fd::RawFd,
                    len: usize,
                ) -> std::io::Result<usize> {
                    linux_splice::raw_splice_for_test(pipe_rd, dst_fd, len)
                }
            }

            let hit = Arc::new(AtomicBool::new(false));
            assert_splice_fallback_preserves_payloads(
                DenyAllSpliceIn {
                    errno,
                    hit: hit.clone(),
                },
                false,
            )
            .await;
            assert!(hit.load(Ordering::SeqCst), "splice_in errno={errno} must fire");
        }

        // 2) EPERM on splice_in while the opposite direction's pipe already holds
        // buffered in-pipe bytes: first splice_in populates pipe_ab, then 31
        // single-byte splice_out steps exhaust MAX_LOOPS_PER_POLL leaving >4000
        // bytes inside pipe_ab before b->a calls splice_in and hits EPERM.
        struct EpermOnSecondSpliceInWithBufferedPipe {
            spliced_in: Arc<AtomicUsize>,
            spliced_out: Arc<AtomicUsize>,
            hit_eperm: Arc<AtomicBool>,
        }
        impl linux_splice::SpliceOps for EpermOnSecondSpliceInWithBufferedPipe {
            fn splice_in(
                &mut self,
                src_fd: std::os::fd::RawFd,
                pipe_wr: std::os::fd::RawFd,
                len: usize,
            ) -> std::io::Result<usize> {
                if self.spliced_in.load(Ordering::SeqCst) > self.spliced_out.load(Ordering::SeqCst)
                {
                    self.hit_eperm.store(true, Ordering::SeqCst);
                    Err(std::io::Error::from_raw_os_error(libc::EPERM))
                } else {
                    let n = linux_splice::raw_splice_for_test(src_fd, pipe_wr, len.min(4096))?;
                    self.spliced_in.fetch_add(n, Ordering::SeqCst);
                    Ok(n)
                }
            }
            fn splice_out(
                &mut self,
                pipe_rd: std::os::fd::RawFd,
                dst_fd: std::os::fd::RawFd,
                len: usize,
            ) -> std::io::Result<usize> {
                let n = linux_splice::raw_splice_for_test(pipe_rd, dst_fd, len.min(1))?;
                self.spliced_out.fetch_add(n, Ordering::SeqCst);
                Ok(n)
            }
        }

        let spliced_in = Arc::new(AtomicUsize::new(0));
        let spliced_out = Arc::new(AtomicUsize::new(0));
        let hit_eperm = Arc::new(AtomicBool::new(false));
        assert_splice_fallback_preserves_payloads(
            EpermOnSecondSpliceInWithBufferedPipe {
                spliced_in: spliced_in.clone(),
                spliced_out: spliced_out.clone(),
                hit_eperm: hit_eperm.clone(),
            },
            true,
        )
        .await;
        assert!(hit_eperm.load(Ordering::SeqCst), "splice_in EPERM must fire");
        assert!(
            spliced_in.load(Ordering::SeqCst) > spliced_out.load(Ordering::SeqCst),
            "in-pipe bytes must remain buffered when splice_in returns EPERM"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_splice_eperm_on_splice_out_drains_in_pipe_bytes_without_loss() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        for errno in [libc::EPERM, libc::EACCES] {
            struct DenySpliceOut {
                errno: i32,
                buffered_in_pipe: Arc<AtomicUsize>,
                hit: Arc<AtomicBool>,
            }
            impl linux_splice::SpliceOps for DenySpliceOut {
                fn splice_in(
                    &mut self,
                    src_fd: std::os::fd::RawFd,
                    pipe_wr: std::os::fd::RawFd,
                    len: usize,
                ) -> std::io::Result<usize> {
                    let n = linux_splice::raw_splice_for_test(src_fd, pipe_wr, len)?;
                    self.buffered_in_pipe.fetch_add(n, Ordering::SeqCst);
                    Ok(n)
                }
                fn splice_out(
                    &mut self,
                    _pipe_rd: std::os::fd::RawFd,
                    _dst_fd: std::os::fd::RawFd,
                    _len: usize,
                ) -> std::io::Result<usize> {
                    self.hit.store(true, Ordering::SeqCst);
                    Err(std::io::Error::from_raw_os_error(self.errno))
                }
            }

            let buffered_in_pipe = Arc::new(AtomicUsize::new(0));
            let hit = Arc::new(AtomicBool::new(false));
            assert_splice_fallback_preserves_payloads(
                DenySpliceOut {
                    errno,
                    buffered_in_pipe: buffered_in_pipe.clone(),
                    hit: hit.clone(),
                },
                false,
            )
            .await;
            assert!(hit.load(Ordering::SeqCst), "splice_out errno={errno} must fire");
            assert!(
                buffered_in_pipe.load(Ordering::SeqCst) > 0,
                "bytes must be buffered in pipe before splice_out fails with errno={errno}"
            );
        }
    }
}
