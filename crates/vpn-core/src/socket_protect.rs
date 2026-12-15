//! Fail-closed OS socket binding & protected TCP/UDP dialers.
//!
//! Every outbound TCP/UDP dial and bootstrap DNS socket MUST call
//! [`protect_socket`] (backed by [`SocketBinder`]) BEFORE `connect()` / `bind()`
//! and fail closed if binding returns `false`, preventing VPN routing loops on
//! Android (`VpnService.protect`), iOS/macOS (`IP_BOUND_IF`), Linux/OpenWrt
//! (`SO_MARK`/`SO_BINDTODEVICE`), and Windows (`IP_UNICAST_IF`/`IPV6_UNICAST_IF`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};

use crate::types::{SharedSocketBinder, SharedSocketProtector, binder_from_protector};

/// Default TCP connect timeout for protected dials.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Fail-closed platform-neutral wrapper around [`SocketBinder`].
#[cfg(unix)]
pub fn protect_socket(sock: &Socket, binder: &SharedSocketBinder, _is_ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    if !binder.bind_unix_fd(fd) {
        bail!("socket protection failed (fail-closed) for unix fd={fd}");
    }
    Ok(())
}

/// Fail-closed Windows native `SOCKET` binder (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`).
#[cfg(windows)]
pub fn protect_socket(sock: &Socket, binder: &SharedSocketBinder, is_ipv6: bool) -> Result<()> {
    use std::os::windows::io::AsRawSocket;
    let raw_socket = sock.as_raw_socket();
    if !binder.bind_windows_socket(raw_socket, is_ipv6) {
        bail!(
            "socket protection failed (fail-closed) for windows socket={raw_socket} ipv6={is_ipv6}"
        );
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn protect_socket(_sock: &Socket, _binder: &SharedSocketBinder, _is_ipv6: bool) -> Result<()> {
    Ok(())
}

/// Fail-closed wrapper for an existing Unix raw file descriptor.
pub fn protect_raw_fd(fd: i32, binder: &SharedSocketBinder) -> Result<()> {
    if !binder.bind_unix_fd(fd) {
        bail!("socket protection failed (fail-closed) for fd={fd}");
    }
    Ok(())
}

/// Dial a TCP connection to `addr`, protecting/binding the socket BEFORE `connect()`.
/// Fails closed if `binder` returns `false`.
pub async fn connect_tcp_protected(
    addr: SocketAddr,
    binder: &SharedSocketBinder,
    timeout: Duration,
) -> Result<TcpStream> {
    let domain = Domain::for_address(addr);
    let is_ipv6 = matches!(addr, SocketAddr::V6(_));
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .context("create TCP socket")?;
    sock.set_nonblocking(true)
        .context("set TCP socket nonblocking")?;
    let _ = sock.set_nodelay(true);

    // CRITICAL: bind/protect BEFORE connect() so SYN never loops back into TUN.
    protect_socket(&sock, binder, is_ipv6)?;

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if is_connect_in_progress(&e) => {}
        Err(e) => return Err(e).with_context(|| format!("protected TCP connect({addr})")),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream).context("adopt protected TcpStream into tokio")?;

    tokio::time::timeout(timeout, stream.writable())
        .await
        .map_err(|_| anyhow!("protected TCP connect({addr}) timed out after {timeout:?}"))?
        .with_context(|| format!("wait writable for TCP connect({addr})"))?;

    if let Some(err) = stream
        .take_error()
        .context("check SO_ERROR on protected TcpStream")?
    {
        return Err(err).with_context(|| format!("protected TCP connect({addr}) failed"));
    }

    Ok(stream)
}

/// Create and bind a `tokio::net::UdpSocket`, protecting/binding BEFORE `bind()`.
pub fn bind_udp_protected(local: SocketAddr, binder: &SharedSocketBinder) -> Result<UdpSocket> {
    let std_sock = bind_std_udp_protected(local, binder)?;
    UdpSocket::from_std(std_sock).context("adopt protected UdpSocket into tokio")
}

/// Create and bind a non-blocking `std::net::UdpSocket`, protecting/binding BEFORE `bind()`.
pub fn bind_std_udp_protected(
    local: SocketAddr,
    binder: &SharedSocketBinder,
) -> Result<std::net::UdpSocket> {
    let domain = Domain::for_address(local);
    let is_ipv6 = matches!(local, SocketAddr::V6(_));
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("create UDP socket")?;
    sock.set_nonblocking(true)
        .context("set UDP socket nonblocking")?;

    // CRITICAL: protect BEFORE bind/send so UDP datagrams bypass TUN.
    protect_socket(&sock, binder, is_ipv6)?;

    sock.bind(&local.into())
        .with_context(|| format!("bind protected UDP socket on {local}"))?;

    Ok(sock.into())
}

/// Legacy convenience helper accepting [`SharedSocketProtector`] directly.
pub async fn connect_tcp_with_protector(
    addr: SocketAddr,
    protector: &SharedSocketProtector,
    timeout: Duration,
) -> Result<TcpStream> {
    let binder = binder_from_protector(std::sync::Arc::clone(protector));
    connect_tcp_protected(addr, &binder, timeout).await
}

/// Legacy convenience helper accepting [`SharedSocketProtector`] directly.
pub fn bind_udp_with_protector(
    local: SocketAddr,
    protector: &SharedSocketProtector,
) -> Result<UdpSocket> {
    let binder = binder_from_protector(std::sync::Arc::clone(protector));
    bind_udp_protected(local, &binder)
}

/// Pick an appropriate unspecified bind address matching the target address family.
pub fn unspecified_for(target: SocketAddr) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

/// Resolve `host` to IP addresses using protected UDP DNS queries to `dns_servers`
/// first (avoiding OS resolver -> TUN bootstrap loops), falling back to OS lookup
/// only if `dns_servers` is empty.
pub async fn resolve_host_protected(
    host: &str,
    port: u16,
    dns_servers: &[String],
    binder: &SharedSocketBinder,
    prefer_v4: bool,
) -> Result<Vec<SocketAddr>> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if !dns_servers.is_empty() {
        let mut addrs = Vec::new();
        for server in dns_servers {
            let Some(dns_addr) = parse_dns_server_addr(server) else {
                continue;
            };
            if let Ok(ips) =
                crate::dns::query_upstream_protected(trimmed, dns_addr, binder, !prefer_v4).await
            {
                for ip in ips {
                    let sa = SocketAddr::new(ip, port);
                    if !addrs.contains(&sa) {
                        addrs.push(sa);
                    }
                }
                if !addrs.is_empty() {
                    return Ok(addrs);
                }
            }
        }
    }

    // Fallback: OS resolver (useful for localhost / /etc/hosts / unit tests).
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((trimmed, port))
        .await
        .with_context(|| format!("resolve host '{trimmed}:{port}'"))?
        .collect();
    if resolved.is_empty() {
        bail!("DNS resolution returned no addresses for '{trimmed}'");
    }
    if prefer_v4 {
        let mut v4: Vec<SocketAddr> = resolved.iter().copied().filter(|a| a.is_ipv4()).collect();
        let v6: Vec<SocketAddr> = resolved.iter().copied().filter(|a| a.is_ipv6()).collect();
        v4.extend(v6);
        Ok(v4)
    } else {
        Ok(resolved)
    }
}

/// Dial a TCP host:port using protected resolution + protected TCP connect.
pub async fn connect_tcp_host_protected(
    host: &str,
    port: u16,
    dns_servers: &[String],
    binder: &SharedSocketBinder,
    timeout: Duration,
    prefer_v4: bool,
) -> Result<TcpStream> {
    let addrs = resolve_host_protected(host, port, dns_servers, binder, prefer_v4).await?;
    let mut last_err: Option<anyhow::Error> = None;
    for addr in addrs {
        match connect_tcp_protected(addr, binder, timeout).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no addresses available for {host}:{port}")))
}

/// Parse `"223.5.5.5"` or `"223.5.5.5:53"` or `"[2606:4700:4700::1111]:53"` into a `SocketAddr`.
pub fn parse_dns_server_addr(raw: &str) -> Option<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let s = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("tcp://"))
        .unwrap_or(s);
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

fn is_connect_in_progress(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    {
        if let Some(code) = err.raw_os_error() {
            return code == libc::EINPROGRESS
                || code == libc::EALREADY
                || code == libc::EWOULDBLOCK;
        }
    }
    #[cfg(windows)]
    {
        if let Some(code) = err.raw_os_error() {
            // WSAEWOULDBLOCK = 10035, WSAEINPROGRESS = 10036
            return code == 10035 || code == 10036;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{SocketBinder, SocketProtector, WindowsInterfaceBinder};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct RejectBinder {
        calls: AtomicUsize,
    }
    impl SocketBinder for RejectBinder {
        fn bind_unix_fd(&self, _fd: i32) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            false
        }
        fn bind_windows_socket(&self, _sock: u64, _is_ipv6: bool) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            false
        }
    }

    struct RecordingProtector {
        allow: AtomicBool,
        calls: AtomicUsize,
    }
    impl SocketProtector for RecordingProtector {
        fn protect_fd(&self, fd: i32) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert!(fd >= 0);
            self.allow.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn tcp_and_udp_fail_closed_when_binder_returns_false() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reject = Arc::new(RejectBinder {
            calls: AtomicUsize::new(0),
        });
        let binder: SharedSocketBinder = reject.clone();

        let err = connect_tcp_protected(addr, &binder, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("fail-closed"));
        assert_eq!(reject.calls.load(Ordering::SeqCst), 1);

        let err =
            bind_udp_protected(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), &binder)
                .unwrap_err();
        assert!(err.to_string().contains("fail-closed"));
        assert_eq!(reject.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tcp_connect_succeeds_via_protector_adapter() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let rec = Arc::new(RecordingProtector {
            allow: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        });
        let binder = binder_from_protector(rec.clone());

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let stream = connect_tcp_protected(addr, &binder, Duration::from_secs(2))
            .await
            .unwrap();
        drop(stream);
        accept_task.await.unwrap().unwrap();
        assert_eq!(rec.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn windows_interface_binder_validates_indices() {
        let b = WindowsInterfaceBinder::new(7, 0);
        assert!(b.bind_windows_socket(42, false));
        assert!(!b.bind_windows_socket(42, true));
    }

    #[test]
    fn parse_dns_addr_variants() {
        assert_eq!(
            parse_dns_server_addr("223.5.5.5"),
            Some("223.5.5.5:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_server_addr("udp://1.1.1.1:5353"),
            Some("1.1.1.1:5353".parse().unwrap())
        );
        assert_eq!(
            parse_dns_server_addr("[2606:4700:4700::1111]:53"),
            Some("[2606:4700:4700::1111]:53".parse().unwrap())
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn conditional_unix_mark_binder_allows_unprivileged_dial_when_mark_not_required() {
        use crate::types::{ConditionalUnixMarkBinder, probe_so_mark_supported};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // With require_mark = false (normal proxy/ingress daemon when router_mix is OFF),
        // TCP connect and UDP bind MUST succeed even without CAP_NET_RAW/CAP_NET_ADMIN!
        let mark_binder = ConditionalUnixMarkBinder::new(0x162, None, false);
        assert!(!mark_binder.require_mark());
        let binder: SharedSocketBinder = mark_binder.clone();

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let stream = connect_tcp_protected(addr, &binder, Duration::from_secs(2))
            .await
            .expect("unprivileged Linux TCP dial must succeed when router_mix SO_MARK is off");
        drop(stream);
        accept_task.await.unwrap().unwrap();

        let udp = bind_udp_protected(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), &binder)
            .expect("unprivileged Linux UDP bind must succeed when router_mix SO_MARK is off");
        drop(udp);

        // When router_mix is turned ON (`set_require_mark(true)`), SO_MARK enforcement becomes
        // strictly fail-closed if the process lacks permission to set SO_MARK.
        mark_binder.set_require_mark(true);
        assert!(mark_binder.require_mark());
        if !probe_so_mark_supported(0x162) {
            let err =
                bind_udp_protected(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), &binder)
                    .unwrap_err();
            assert!(err.to_string().contains("fail-closed"));
        }
        mark_binder.set_require_mark(false);
        assert!(!mark_binder.require_mark());
    }
}
