// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-110 — the carrier sockets ask for buffers the size of a burst.
//!
//! A carrier socket used to keep the OS default: 208 KB to receive on Linux.
//! A burst at line rate fills that in under 2 ms. The kernel then drops the
//! carrier's datagrams before the daemon reads them, and TCP inside the tunnel
//! reads each drop as congestion. Measured on an M2 Pro Linux host: 116–128
//! Mbit/s into it over the overlay, with +455 / +623 `RcvbufErrors` per 256
//! MiB at ~1% CPU. With a 4 MiB buffer and no other change, 520 Mbit/s and
//! none (#2350).
//!
//! What this module does, and does NOT do:
//!
//! - **Ask, never fail.** A socket whose OS refuses every size keeps working
//!   on the default, and says so.
//! - **Force on Linux.** `SO_RCVBUF` is capped by `net.core.rmem_max`, which is
//!   212992 on most distributions, so the plain option would change nothing
//!   where it matters most. The daemon runs as root, which may use the FORCE
//!   options past the cap. Without `CAP_NET_ADMIN` they are refused, and the
//!   capped plain option is the fallback.
//! - **Step down elsewhere.** macOS refuses a size above `kern.ipc.maxsockbuf`
//!   outright (`ENOBUFS`) instead of capping it. Windows takes the size.
//! - **Touch carrier sockets only.** It is called from the one seam that binds
//!   them ([`super::direct::bind_direct_socket`]). Never the MagicDNS resolver,
//!   or any other socket.

use socket2::SockRef;
use tokio::net::UdpSocket;

/// What a carrier socket asks for, receive and send: wireguard-go's and
/// Tailscale's size. 4 MiB already removed every drop in #2350's experiment.
pub(crate) const CARRIER_SOCKBUF: usize = 7 << 20;

/// What an org-relay / backbone socket asks for on normal hosts (8 MiB RX/TX).
pub(crate) const RELAY_SOCKBUF: usize = 8 << 20;

/// What an org-relay / backbone socket asks for on constrained-memory hosts
/// (routers / <= 512 MiB RAM).
pub(crate) const RELAY_SOCKBUF_CONSTRAINED: usize = 256 << 10;

/// Below this the receive grant counts as degraded and is said at WARN: #2350
/// measured drops at 208 KB and none at 4 MiB.
const DEGRADED_BELOW: usize = 1 << 20;

/// FR-110 kill switch `MESHHARBORD_OVERLAY_SOCKBUF=0`: the OS default, as before
/// FR-110.
pub(crate) fn enabled() -> bool {
    crate::env::flag("OVERLAY_SOCKBUF", true)
}

/// How one direction's request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// Linux `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE`, past `net.core.*mem_max`.
    /// Only Linux has FORCE options, so only Linux builds this.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Forced,
    /// The plain option: what the OS's cap allows (Linux caps silently).
    Plain,
    /// Every size was refused; the OS default stands.
    Default,
}

/// One carrier socket's buffers, as the OS reports them after the request.
/// Linux reports twice what was asked, for its own bookkeeping.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tuned {
    pub recv: usize,
    pub send: usize,
    pub recv_how: Grant,
    pub send_how: Grant,
}

/// Effective kernel socket-buffer grants read back via
/// `getsockopt(SO_RCVBUF / SO_SNDBUF)` after tuning a relay socket.
///
/// Note that Linux doubles the requested byte count in `getsockopt` for kernel
/// `sk_buff` bookkeeping; logging both `requested` and `effective_*` surfaces
/// silent `net.core.{r,w}mem_max` clamping immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockBufReport {
    pub requested: usize,
    pub effective_recv: usize,
    pub effective_send: usize,
    pub recv_how: Grant,
    pub send_how: Grant,
    pub rxq_ovfl_enabled: bool,
    pub kill_switch_disabled: bool,
}

/// The sizes the plain option tries, largest first (`8→7→4→2→1 MiB` for 8 MiB
/// requests). macOS refuses a size above its cap instead of capping it, so the
/// request steps down.
fn steps(want: usize) -> impl Iterator<Item = usize> {
    std::iter::once(want).chain(
        [7usize << 20, 4 << 20, 2 << 20, 1 << 20]
            .into_iter()
            .filter(move |s| *s < want),
    )
}

/// Enable Linux `SO_RXQ_OVFL` so `recvmmsg` control messages surface kernel
/// RX queue drop counters. Best-effort: never fails bind or tuning.
#[cfg(target_os = "linux")]
pub(crate) fn enable_rxq_ovfl(sock: &UdpSocket) -> bool {
    use std::os::fd::AsRawFd;
    let enable: libc::c_int = 1;
    // SAFETY: `sock` is open for the duration of the call and `enable` is a
    // valid `c_int` matching `SOL_SOCKET` / `SO_RXQ_OVFL`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RXQ_OVFL,
            (&raw const enable).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    rc == 0
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn enable_rxq_ovfl(_sock: &UdpSocket) -> bool {
    false
}

#[derive(Clone, Copy)]
enum Dir {
    Recv,
    Send,
}

/// Linux's FORCE options: past `net.core.rmem_max` / `wmem_max`, for a
/// process holding `CAP_NET_ADMIN` (the daemon as root).
#[cfg(target_os = "linux")]
fn force(sock: &UdpSocket, dir: Dir, size: usize) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let opt = match dir {
        Dir::Recv => libc::SO_RCVBUFFORCE,
        Dir::Send => libc::SO_SNDBUFFORCE,
    };
    let value = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
    // SAFETY: the fd is open for the call (`sock` is borrowed), and the option
    // value is a `c_int` passed with its own size, as SOL_SOCKET expects.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn ask(sock: &UdpSocket, dir: Dir, want: usize) -> Grant {
    #[cfg(target_os = "linux")]
    if force(sock, dir, want).is_ok() {
        return Grant::Forced;
    }
    let s = SockRef::from(sock);
    for size in steps(want) {
        let ok = match dir {
            Dir::Recv => s.set_recv_buffer_size(size),
            Dir::Send => s.set_send_buffer_size(size),
        };
        if ok.is_ok() {
            return Grant::Plain;
        }
    }
    Grant::Default
}

/// Read back effective kernel receive/send socket buffer sizes via
/// `getsockopt(SO_RCVBUF / SO_SNDBUF)`.
pub(crate) fn read_effective_sizes(sock: &UdpSocket) -> (usize, usize) {
    let s = SockRef::from(sock);
    (
        s.recv_buffer_size().unwrap_or(0),
        s.send_buffer_size().unwrap_or(0),
    )
}

/// Ask for `want` in both directions and read back what the OS granted.
pub(crate) fn tune(sock: &UdpSocket, want: usize) -> Tuned {
    let recv_how = ask(sock, Dir::Recv, want);
    let send_how = ask(sock, Dir::Send, want);
    let (recv, send) = read_effective_sizes(sock);
    Tuned {
        recv,
        send,
        recv_how,
        send_how,
    }
}

/// Tune an org-relay / backbone / client relay UDP socket (`8 MiB` RX/TX on
/// normal hosts, `256 KiB` on constrained hosts), enable Linux `SO_RXQ_OVFL`
/// when supported, always read back effective kernel grants via
/// `getsockopt(SO_RCVBUF / SO_SNDBUF)`, and log both requested and effective
/// grants so silent clamping is visible.
pub(crate) fn tune_relay_socket(sock: &UdpSocket, constrained: bool) -> SockBufReport {
    let requested = if constrained {
        RELAY_SOCKBUF_CONSTRAINED
    } else {
        RELAY_SOCKBUF
    };
    let local = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
    if !enabled() {
        let (effective_recv, effective_send) = read_effective_sizes(sock);
        tracing::info!(
            %local,
            constrained,
            requested,
            effective_recv,
            effective_send,
            "overlay: relay socket buffers left at the OS default (MESHHARBORD_OVERLAY_SOCKBUF=0)"
        );
        return SockBufReport {
            requested,
            effective_recv,
            effective_send,
            recv_how: Grant::Default,
            send_how: Grant::Default,
            rxq_ovfl_enabled: false,
            kill_switch_disabled: true,
        };
    }

    let t = tune(sock, requested);
    let rxq_ovfl_enabled = enable_rxq_ovfl(sock);
    let report = SockBufReport {
        requested,
        effective_recv: t.recv,
        effective_send: t.send,
        recv_how: t.recv_how,
        send_how: t.send_how,
        rxq_ovfl_enabled,
        kill_switch_disabled: false,
    };

    if !constrained && report.effective_recv < DEGRADED_BELOW {
        tracing::warn!(
            %local,
            constrained,
            requested = report.requested,
            effective_recv = report.effective_recv,
            effective_send = report.effective_send,
            recv_how = ?report.recv_how,
            send_how = ?report.send_how,
            rxq_ovfl = report.rxq_ovfl_enabled,
            "overlay: relay socket receive buffer clamped small; relay throughput may collapse under bursts \
             (run as root/CAP_NET_ADMIN or raise net.core.rmem_max / net.core.wmem_max)"
        );
    } else {
        tracing::info!(
            %local,
            constrained,
            requested = report.requested,
            effective_recv = report.effective_recv,
            effective_send = report.effective_send,
            recv_how = ?report.recv_how,
            send_how = ?report.send_how,
            rxq_ovfl = report.rxq_ovfl_enabled,
            "overlay: relay socket buffers tuned"
        );
    }
    report
}

/// The seam's call: tune a freshly bound carrier socket unless the kill switch
/// says not to, and say once what it got.
pub(crate) fn tune_carrier(sock: &UdpSocket, what: &'static str) {
    let local = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
    if !enabled() {
        let (recv, send) = read_effective_sizes(sock);
        tracing::info!(
            what,
            %local,
            requested = CARRIER_SOCKBUF,
            recv,
            send,
            "overlay: carrier socket buffers left at the OS default (MESHHARBORD_OVERLAY_SOCKBUF=0, FR-110)"
        );
        return;
    }
    let t = tune(sock, CARRIER_SOCKBUF);
    let rxq_ovfl = enable_rxq_ovfl(sock);
    if t.recv < DEGRADED_BELOW {
        tracing::warn!(
            what, %local, requested = CARRIER_SOCKBUF, recv = t.recv, send = t.send,
            recv_how = ?t.recv_how, send_how = ?t.send_how, rxq_ovfl,
            "overlay: the OS kept this carrier socket's receive buffer small; TCP over the overlay \
             may drop under bursts (FR-110: run the daemon as root, or raise net.core.rmem_max)"
        );
    } else {
        tracing::info!(
            what, %local, requested = CARRIER_SOCKBUF, recv = t.recv, send = t.send,
            recv_how = ?t.recv_how, send_how = ?t.send_how, rxq_ovfl,
            "overlay: carrier socket buffers (FR-110; MESHHARBORD_OVERLAY_SOCKBUF=0 keeps the OS default)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn bound() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a loopback socket")
    }

    /// The plain option tries the request, then 7, 4, 2 and 1 MiB, largest first,
    /// and never anything above the request.
    #[test]
    fn the_request_steps_down_and_never_up() {
        assert_eq!(
            steps(8 << 20).collect::<Vec<_>>(),
            vec![8 << 20, 7 << 20, 4 << 20, 2 << 20, 1 << 20]
        );
        assert_eq!(
            steps(7 << 20).collect::<Vec<_>>(),
            vec![7 << 20, 4 << 20, 2 << 20, 1 << 20]
        );
        assert_eq!(steps(1 << 20).collect::<Vec<_>>(), vec![1 << 20]);
        assert_eq!(
            steps(3 << 20).collect::<Vec<_>>(),
            vec![3 << 20, 2 << 20, 1 << 20]
        );
        assert_eq!(
            steps(RELAY_SOCKBUF_CONSTRAINED).collect::<Vec<_>>(),
            vec![RELAY_SOCKBUF_CONSTRAINED]
        );
    }

    /// Whatever the OS allows this test (CI is no root on Linux, so FORCE is
    /// refused there and the capped plain option answers), the request is
    /// accepted, and the socket ends with at least the buffers it started with.
    #[tokio::test]
    async fn a_carrier_socket_asks_and_never_ends_smaller() {
        let sock = bound().await;
        let (recv0, send0) = {
            let s = SockRef::from(&sock);
            (s.recv_buffer_size().unwrap(), s.send_buffer_size().unwrap())
        };
        let t = tune(&sock, 1 << 20);
        assert_ne!(
            t.recv_how,
            Grant::Default,
            "the receive request was refused"
        );
        assert_ne!(t.send_how, Grant::Default, "the send request was refused");
        assert!(
            t.recv >= recv0,
            "receive buffer shrank: {recv0} -> {}",
            t.recv
        );
        assert!(t.send >= send0, "send buffer shrank: {send0} -> {}", t.send);
    }

    /// `tune_relay_socket` requests 8 MiB (normal) / 256 KiB (constrained),
    /// always reads back effective kernel `getsockopt` grants, and enables
    /// `SO_RXQ_OVFL` on Linux.
    #[tokio::test]
    async fn relay_socket_tuning_reads_back_effective_getsockopt_grants() {
        let normal_sock = bound().await;
        let report = tune_relay_socket(&normal_sock, false);
        let (actual_recv, actual_send) = read_effective_sizes(&normal_sock);
        assert_eq!(report.requested, RELAY_SOCKBUF);
        assert_eq!(report.effective_recv, actual_recv);
        assert_eq!(report.effective_send, actual_send);
        assert!(report.effective_recv > 0);
        assert!(report.effective_send > 0);
        if !report.kill_switch_disabled {
            assert_ne!(report.recv_how, Grant::Default);
            assert_ne!(report.send_how, Grant::Default);
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                assert!(report.rxq_ovfl_enabled, "SO_RXQ_OVFL must be enabled on Linux");
                let mut val: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        normal_sock.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RXQ_OVFL,
                        (&raw mut val).cast(),
                        &mut len,
                    )
                };
                assert_eq!(rc, 0);
                assert_eq!(val, 1);
            }
        }

        let constrained_sock = bound().await;
        let c_report = tune_relay_socket(&constrained_sock, true);
        let (c_recv, c_send) = read_effective_sizes(&constrained_sock);
        assert_eq!(c_report.requested, RELAY_SOCKBUF_CONSTRAINED);
        assert_eq!(c_report.effective_recv, c_recv);
        assert_eq!(c_report.effective_send, c_send);
        assert!(c_report.effective_recv > 0);
        assert!(c_report.effective_send > 0);
    }

    /// As root on Linux, the FORCE options get the whole request past
    /// `net.core.rmem_max` / `wmem_max`, whatever the distribution set them to.
    /// Linux reports twice what was asked. It needs root, which CI does not
    /// have, so it is ignored there; run it as root on a Linux host:
    /// `sudo <test binary> --ignored as_root_linux_forces_past_the_cap`.
    /// A run without root fails rather than passing on nothing.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs root on Linux"]
    async fn as_root_linux_forces_past_the_cap() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
        let sock = bound().await;
        let t = tune(&sock, CARRIER_SOCKBUF);
        assert_eq!((t.recv_how, t.send_how), (Grant::Forced, Grant::Forced));
        assert!(t.recv >= 2 * CARRIER_SOCKBUF, "receive buffer {}", t.recv);
        assert!(t.send >= 2 * CARRIER_SOCKBUF, "send buffer {}", t.send);
    }

    /// A tuned socket still carries datagrams both ways.
    #[tokio::test]
    async fn a_tuned_socket_still_carries_datagrams() {
        let a = bound().await;
        let b = bound().await;
        tune(&a, CARRIER_SOCKBUF);
        tune(&b, CARRIER_SOCKBUF);
        a.send_to(b"ping", b.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = b.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        b.send_to(b"pong", from).await.unwrap();
        let (n, _) = a.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
    }
}
