//! Shared platform-neutral types, transport capability descriptors, socket binders,
//! memory profiles, packet buffer pool, and overlay bridge traits for `meshharbor-vpn-core`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

/// Object-safe bidirectional async byte stream returned by outbound TCP & overlay dials.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {}
pub type OutboundStream = Box<dyn AsyncStream>;

/// Returns `true` if `ip` is a MeshHarbor overlay address (`100.64.0.0/10` CGNAT
/// or `fd72:6f6f:6d6c::/48` derived overlay IPv6 ULA).
pub fn is_mesh_overlay_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd72 && s[1] == 0x6f6f && s[2] == 0x6d6c
        }
    }
}

/// Async TCP dialer for reaching MeshHarbor overlay addresses (`100.64.0.0/10`)
/// when the daemon runs a userspace smoltcp netstack instead of a kernel OS TUN.
#[async_trait]
pub trait OverlayTcpDialer: Send + Sync + 'static {
    /// Whether this dialer should handle `addr` instead of the OS routing table.
    fn handles_addr(&self, addr: SocketAddr) -> bool {
        is_mesh_overlay_ip(addr.ip())
    }

    async fn dial_overlay_tcp(&self, addr: SocketAddr, timeout: Duration) -> Result<OutboundStream>;

    /// Open a lightweight overlay TCP stream for short-lived latency and
    /// reachability probes (e.g., 32 KiB RX + 32 KiB TX netstack sockets).
    async fn dial_overlay_tcp_probe(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<OutboundStream> {
        self.dial_overlay_tcp(addr, timeout).await
    }
}

/// Typed error indicating that the local HarborFabric (`fabricd`) carrier quota is
/// hard-exhausted (95% VPS circuit breaker tripped). Callers MUST fail closed and
/// NEVER bypass via a direct kernel socket dial.
#[derive(Debug, Clone, thiserror::Error)]
#[error("fabricd carrier quota hard-exhausted: {0}")]
pub struct FabricHardExhaustedError(pub String);

/// Optional local HarborFabric (`fabricd`) L4 TCP transit dialer attached to `IngressRouter`.
///
/// Implementations resolve a pre-registered `fabricd` loopback listener (`127.0.0.1:<port>`)
/// for `target_addr` so Linux `fabricd` forwards Entry -> Exit and multi-hop chain TCP streams
/// through kernel zero-copy `splice(2)` under the shared VPS carrier quota ledger.
///
/// Return contract:
/// - `Ok(Some(tcp))`: connected via `fabricd` (preserves concrete `TcpStream` for `splice(2)`).
/// - `Ok(None)`: no active `fabricd` route for `target_addr` (caller falls back cleanly).
/// - `Err(e)` wrapping [`FabricHardExhaustedError`]: 95% VPS carrier quota hard-exhausted
///   (caller MUST fail closed).
/// - Other `Err(e)`: transient `fabricd` transport/socket failure while NOT hard-exhausted
///   (caller logs and falls back cleanly to direct kernel TCP dial — zero SPOF).
#[async_trait]
pub trait FabricTransitDialer: Send + Sync + 'static {
    async fn dial_fabric_tcp(
        &self,
        target_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Option<tokio::net::TcpStream>>;

    /// Dial a compiled multi-hop chain next hop (`ChainTcp`/`ChainUdp`) while preserving
    /// the canonical overlay path (`100.65.x.y`) required by strict `expected_prev_overlay_ip`
    /// verification (`P1-R2-4`). Defaults to [`Self::dial_fabric_tcp`] for dialers that
    /// never substitute an alternate fast-lane source address.
    async fn dial_fabric_chain_tcp(
        &self,
        target_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Option<tokio::net::TcpStream>> {
        self.dial_fabric_tcp(target_addr, timeout).await
    }
}

/// Memory & concurrency budget profile across iOS, Android, OpenWrt Router, and Desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryProfile {
    /// iOS NetworkExtension (strict <50 MiB Jetsam ceiling).
    IosExtension,
    /// Android VpnService.
    #[default]
    Android,
    /// OpenWrt / embedded router (tight RAM, flash & FD budget: 256 TCP / 128 UDP per listener,
    /// shared 320-flow cross-listener budget for 1024-FD headroom, 16 KiB bufs, 8192 Fake-IPs).
    Router,
    /// Desktop / server daemon (generous flow concurrency and buffers).
    Desktop,
}

impl MemoryProfile {
    pub fn max_tcp_flows(self) -> usize {
        match self {
            Self::IosExtension => 128,
            Self::Android => 512,
            Self::Router => 256,
            Self::Desktop => 2048,
        }
    }

    pub fn max_udp_flows(self) -> usize {
        match self {
            Self::IosExtension => 64,
            Self::Android => 256,
            Self::Router => 128,
            Self::Desktop => 1024,
        }
    }

    /// Process-wide shared proxy-flow admission cap for constrained routers so combined
    /// MixedProxy + REDIRECT TCP + TPROXY UDP sockets (~2 FDs per flow) leave generous
    /// headroom under a 1,024-FD ceiling for DNS, control-plane, and recovery scripts (P0-4).
    pub fn shared_router_flow_limit(self) -> Option<usize> {
        match self {
            Self::Router => Some(Self::effective_router_flow_budget(320)),
            _ => None,
        }
    }

    #[cfg(unix)]
    fn effective_router_flow_budget(default_cap: usize) -> usize {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
        if rc == 0 && rl.rlim_cur != libc::RLIM_INFINITY && rl.rlim_cur > 0 {
            let soft = rl.rlim_cur as usize;
            // Reserve 256 FDs (or 25% on tiny limits) for DNS, overlay, listeners, and recovery.
            let reserve = (soft / 4).max(128).min(256);
            let avail_for_flows = soft.saturating_sub(reserve) / 2;
            return default_cap.min(avail_for_flows).max(32);
        }
        default_cap
    }

    #[cfg(not(unix))]
    fn effective_router_flow_budget(default_cap: usize) -> usize {
        default_cap
    }

    pub fn tcp_socket_buf_bytes(self) -> usize {
        match self {
            Self::IosExtension => 8 * 1024,
            Self::Android => 32 * 1024,
            Self::Router => 16 * 1024,
            Self::Desktop => 64 * 1024,
        }
    }

    pub fn fake_ip_capacity(self) -> usize {
        match self {
            Self::IosExtension => 2048,
            Self::Android => 4096,
            Self::Router => 8192,
            Self::Desktop => 16384,
        }
    }

    pub fn packet_queue_capacity(self) -> usize {
        match self {
            Self::IosExtension => 256,
            Self::Android => 1024,
            Self::Router => 512,
            Self::Desktop => 2048,
        }
    }

    pub fn packet_queue_max_bytes(self) -> usize {
        match self {
            Self::IosExtension => 512 * 1024,
            Self::Android => 2 * 1024 * 1024,
            Self::Router => 2 * 1024 * 1024,
            Self::Desktop => 8 * 1024 * 1024,
        }
    }

    pub fn buffer_pool_capacity(self) -> usize {
        match self {
            Self::IosExtension => 64,
            Self::Android => 256,
            Self::Router => 256,
            Self::Desktop => 512,
        }
    }

    /// Per-TCP-flow bounded channel slots (strictly small on iOS to stay <20 MiB).
    pub fn tcp_flow_channel_cap(self) -> usize {
        match self {
            Self::IosExtension => 4,
            Self::Android => 16,
            Self::Router => 8,
            Self::Desktop => 32,
        }
    }

    /// Global byte-permit budget across all in-flight queued TCP flow payloads.
    pub fn global_queue_byte_limit(self) -> usize {
        match self {
            Self::IosExtension => 4 * 1024 * 1024,
            Self::Android => 16 * 1024 * 1024,
            Self::Router => 8 * 1024 * 1024,
            Self::Desktop => 64 * 1024 * 1024,
        }
    }

    /// Bounded concurrent HTTP latency probes for `probe_group_latencies`.
    pub fn max_concurrent_probes(self) -> usize {
        match self {
            Self::IosExtension => 4,
            Self::Android => 8,
            Self::Router => 4,
            Self::Desktop => 16,
        }
    }
}

/// Explicit transport capability matrix exposed by every outbound and honored by
/// routing, UDP relay, Fake-IP forwarding, and smart path selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportCaps {
    pub tcp: bool,
    pub udp: bool,
    pub domain_dst: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub max_udp_payload: u16,
    pub half_close: bool,
    pub native_l3: bool,
}

impl Default for TransportCaps {
    fn default() -> Self {
        Self {
            tcp: true,
            udp: false,
            domain_dst: true,
            ipv4: true,
            ipv6: false,
            max_udp_payload: 0,
            half_close: true,
            native_l3: false,
        }
    }
}

impl TransportCaps {
    pub fn can_handle(&self, is_udp: bool, is_domain: bool, is_ipv6: bool) -> bool {
        if is_udp && !self.udp {
            return false;
        }
        if !is_udp && !self.tcp {
            return false;
        }
        if is_domain && !self.domain_dst {
            return false;
        }
        if is_ipv6 && !self.ipv6 {
            return false;
        }
        if !is_ipv6 && !is_domain && !self.ipv4 {
            return false;
        }
        true
    }
}

/// Destination address for an outbound TCP or UDP flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn host_port_string(&self) -> String {
        match self {
            Self::Socket(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Socket(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::Domain(host, port) => format!("{host}:{port}"),
        }
    }

    pub fn is_ipv6_literal(&self) -> bool {
        matches!(self, Self::Socket(SocketAddr::V6(_)))
    }

    pub fn is_domain(&self) -> bool {
        matches!(self, Self::Domain(_, _))
    }

    /// Encode in standard SOCKS5 address format (`ATYP + ADDR + PORT_BE`).
    pub fn encode_socks5(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Socket(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    bail!("invalid SOCKS5 domain length: {}", bytes.len());
                }
                out.push(0x03);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode a SOCKS5 address (`ATYP + ADDR + PORT_BE`) from a slice.
    /// Returns `(TargetAddr, bytes_consumed)`.
    pub fn decode_socks5(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            bail!("empty SOCKS5 address");
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    bail!("truncated IPv4 SOCKS5 address");
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            0x03 => {
                if buf.len() < 2 {
                    bail!("truncated domain SOCKS5 address");
                }
                let len = buf[1] as usize;
                if buf.len() < 2 + len + 2 {
                    bail!("truncated domain SOCKS5 body");
                }
                let host = std::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| anyhow!("invalid UTF-8 domain in SOCKS5 address"))?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
                Ok((Self::Domain(host, port), 2 + len + 2))
            }
            0x04 => {
                if buf.len() < 19 {
                    bail!("truncated IPv6 SOCKS5 address");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            other => bail!("unsupported SOCKS5 ATYP 0x{other:02x}"),
        }
    }

    /// Read a SOCKS5 address directly from an async reader.
    pub async fn read_socks5<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut atyp = [0u8; 1];
        reader.read_exact(&mut atyp).await?;
        match atyp[0] {
            0x01 => {
                let mut buf = [0u8; 6];
                reader.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
            }
            0x03 => {
                let mut len = [0u8; 1];
                reader.read_exact(&mut len).await?;
                let mut buf = vec![0u8; len[0] as usize + 2];
                reader.read_exact(&mut buf).await?;
                let host = String::from_utf8(buf[..len[0] as usize].to_vec())
                    .map_err(|_| anyhow!("invalid UTF-8 domain in SOCKS5 stream"))?;
                let port = u16::from_be_bytes([buf[len[0] as usize], buf[len[0] as usize + 1]]);
                Ok(Self::Domain(host, port))
            }
            0x04 => {
                let mut buf = [0u8; 18];
                reader.read_exact(&mut buf).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                Ok(Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)))
            }
            other => bail!("unsupported SOCKS5 ATYP 0x{other:02x}"),
        }
    }

    /// Parse `"host:port"` or `"[ipv6]:port"` into a [`TargetAddr`].
    pub fn parse_host_port(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(Self::Socket(sa));
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (host, port_str) = rest
                .split_once("]:")
                .ok_or_else(|| anyhow!("invalid IPv6 host:port '{s}'"))?;
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow!("invalid port in '{s}'"))?;
            if let Ok(v6) = host.parse::<Ipv6Addr>() {
                return Ok(Self::Socket(SocketAddr::new(IpAddr::V6(v6), port)));
            }
            return Ok(Self::Domain(host.to_string(), port));
        }
        let (host, port_str) = s
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("missing port in host:port '{s}'"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("invalid port in '{s}'"))?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            Ok(Self::Socket(SocketAddr::new(ip, port)))
        } else {
            if host.is_empty() {
                bail!("empty host in '{s}'");
            }
            Ok(Self::Domain(host.to_string(), port))
        }
    }
}

/// Platform-neutral, fail-closed OS socket binder / TUN bypass protector.
///
/// Replaces Unix-only `protect_fd(-1)` hacks with native handles across platforms:
/// - Android: `VpnService.protect(fd)` via `bind_unix_fd`
/// - iOS / macOS: `IP_BOUND_IF` / `IPV6_BOUND_IF` via `bind_unix_fd`
/// - Linux / OpenWrt: `SO_MARK` / `SO_BINDTODEVICE` via `bind_unix_fd`
/// - Windows: native `SOCKET` (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`) via `bind_windows_socket`
///
/// Implementations MUST return `false` on any failure; callers MUST abort the dial
/// rather than risk a VPN routing loop.
pub trait SocketBinder: Send + Sync + 'static {
    /// Protect/bind a Unix raw file descriptor before `connect()`/`bind()`.
    fn bind_unix_fd(&self, _fd: i32) -> bool {
        true
    }

    /// Protect/bind a Windows native `SOCKET` handle before `connect()`/`bind()`.
    /// `is_ipv6` selects `IPV6_UNICAST_IF` vs `IP_UNICAST_IF`.
    fn bind_windows_socket(&self, _raw_socket: u64, _is_ipv6: bool) -> bool {
        true
    }
}

pub type SharedSocketBinder = Arc<dyn SocketBinder>;

/// No-op socket binder for unit tests or environments without TUN bypass needs.
pub struct NoopSocketBinder;
impl SocketBinder for NoopSocketBinder {}

/// Legacy/Mobile Unix fd socket protector trait (`Android VpnService.protect` / iOS `IP_BOUND_IF`).
/// Preserved for 100% compatibility with `mobile-core` FFI & JNI callbacks.
pub trait SocketProtector: Send + Sync + 'static {
    fn protect_fd(&self, fd: i32) -> bool;
}

/// No-op protector for unit tests / desktop dry runs.
pub struct NoopProtector;
impl SocketProtector for NoopProtector {
    fn protect_fd(&self, _fd: i32) -> bool {
        true
    }
}

pub type SharedSocketProtector = Arc<dyn SocketProtector>;

/// Adapter exposing any [`SharedSocketProtector`] as a platform-neutral [`SocketBinder`].
pub struct ProtectorAsBinder {
    inner: SharedSocketProtector,
}

impl ProtectorAsBinder {
    pub fn new(inner: SharedSocketProtector) -> Arc<Self> {
        Arc::new(Self { inner })
    }
}

impl SocketBinder for ProtectorAsBinder {
    fn bind_unix_fd(&self, fd: i32) -> bool {
        self.inner.protect_fd(fd)
    }

    fn bind_windows_socket(&self, _raw_socket: u64, _is_ipv6: bool) -> bool {
        true
    }
}

/// Convert a [`SharedSocketProtector`] into a [`SharedSocketBinder`].
pub fn binder_from_protector(protector: SharedSocketProtector) -> SharedSocketBinder {
    ProtectorAsBinder::new(protector)
}

/// Linux / macOS / OpenWrt egress socket binder supporting `SO_MARK` and/or
/// physical interface binding (`SO_BINDTODEVICE` on Linux, `IP_BOUND_IF` on Apple).
#[derive(Debug, Clone, Default)]
pub struct UnixMarkBinder {
    pub fwmark: Option<u32>,
    pub interface_name: Option<String>,
}

impl UnixMarkBinder {
    pub fn new(fwmark: Option<u32>, interface_name: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            fwmark,
            interface_name,
        })
    }
}

impl SocketBinder for UnixMarkBinder {
    fn bind_unix_fd(&self, fd: i32) -> bool {
        #[cfg(target_os = "linux")]
        {
            if fd < 0 {
                return false;
            }
            if let Some(mark) = self.fwmark {
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_MARK,
                        (&mark as *const u32).cast::<libc::c_void>(),
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return false;
                }
            }
            if let Some(ref iface) = self.interface_name {
                let bytes = iface.as_bytes();
                if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
                    return false;
                }
                let mut ifname = [0u8; libc::IFNAMSIZ];
                ifname[..bytes.len()].copy_from_slice(bytes);
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        ifname.as_ptr().cast::<libc::c_void>(),
                        (bytes.len() + 1) as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return false;
                }
            }
            true
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            if fd < 0 {
                return false;
            }
            if let Some(ref iface) = self.interface_name {
                let Ok(cname) = std::ffi::CString::new(iface.as_str()) else {
                    return false;
                };
                let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
                if idx == 0 {
                    return false;
                }
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_BOUND_IF,
                        (&idx as *const u32).cast::<libc::c_void>(),
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return false;
                }
            }
            true
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            let _ = fd;
            true
        }
    }
}

/// Probe once whether the current process holds privilege to apply `SO_MARK`
/// (`CAP_NET_ADMIN` or `CAP_NET_RAW` on Linux 5.17+). Always `false` on non-Linux.
pub fn probe_so_mark_supported(mark: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) else {
            return false;
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        rc == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mark;
        false
    }
}

/// Toggleable Linux egress socket binder:
/// - When `require_mark` is `false` (default — e.g. `proxy` mode, Entry/Exit ingress
///   servers, and unprivileged daemons without transparent `REDIRECT`/`TPROXY`),
///   skips `SO_MARK` so unprivileged Linux daemons never fail closed with `EPERM`.
/// - When `require_mark` is `true` (transparent `router_mix` gateway active),
///   strictly enforces `SO_MARK` via [`UnixMarkBinder`] and fails closed on any
///   error to guarantee zero routing loops.
pub struct ConditionalUnixMarkBinder {
    fwmark: u32,
    interface_name: Option<String>,
    require_mark: AtomicBool,
}

impl ConditionalUnixMarkBinder {
    pub fn new(fwmark: u32, interface_name: Option<String>, require_mark: bool) -> Arc<Self> {
        Arc::new(Self {
            fwmark,
            interface_name,
            require_mark: AtomicBool::new(require_mark),
        })
    }

    pub fn set_require_mark(&self, enabled: bool) {
        self.require_mark.store(enabled, Ordering::Release);
    }

    pub fn require_mark(&self) -> bool {
        self.require_mark.load(Ordering::Acquire)
    }
}

impl SocketBinder for ConditionalUnixMarkBinder {
    fn bind_unix_fd(&self, fd: i32) -> bool {
        let fwmark = self
            .require_mark
            .load(Ordering::Acquire)
            .then_some(self.fwmark);
        if fwmark.is_none() && self.interface_name.is_none() {
            return true;
        }
        UnixMarkBinder {
            fwmark,
            interface_name: self.interface_name.clone(),
        }
        .bind_unix_fd(fd)
    }
}

/// Windows native socket binder using `IP_UNICAST_IF` (network byte order) and
/// `IPV6_UNICAST_IF` (host byte order) to pin outbound sockets to the physical NIC.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsInterfaceBinder {
    pub ipv4_if_index: u32,
    pub ipv6_if_index: u32,
}

impl WindowsInterfaceBinder {
    pub fn new(ipv4_if_index: u32, ipv6_if_index: u32) -> Arc<Self> {
        Arc::new(Self {
            ipv4_if_index,
            ipv6_if_index,
        })
    }
}

impl SocketBinder for WindowsInterfaceBinder {
    fn bind_windows_socket(&self, raw_socket: u64, is_ipv6: bool) -> bool {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Networking::WinSock::{
                IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
            };
            let sock = raw_socket as SOCKET;
            if is_ipv6 {
                if self.ipv6_if_index == 0 {
                    return false;
                }
                let idx = self.ipv6_if_index;
                let rc = unsafe {
                    setsockopt(
                        sock,
                        IPPROTO_IPV6,
                        IPV6_UNICAST_IF,
                        (&idx as *const u32).cast::<u8>(),
                        std::mem::size_of::<u32>() as i32,
                    )
                };
                rc == 0
            } else {
                if self.ipv4_if_index == 0 {
                    return false;
                }
                // MSDN: IP_UNICAST_IF expects the interface index in network byte order (big-endian).
                let idx_be = self.ipv4_if_index.to_be();
                let rc = unsafe {
                    setsockopt(
                        sock,
                        IPPROTO_IP,
                        IP_UNICAST_IF,
                        (&idx_be as *const u32).cast::<u8>(),
                        std::mem::size_of::<u32>() as i32,
                    )
                };
                rc == 0
            }
        }
        #[cfg(not(windows))]
        {
            let _ = raw_socket;
            if is_ipv6 {
                self.ipv6_if_index != 0
            } else {
                self.ipv4_if_index != 0
            }
        }
    }
}

/// Client credentials attached to outgoing `MHVF1` flow dials over the MeshHarbor overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshFlowClientAuth {
    pub user_token: [u8; 32],
    pub cred_rev: u64,
}

/// Abstract MeshHarbor Overlay packet bridge used by `vpn-core` to forward L3 packets
/// into the WireGuard/DERP overlay, resolve Split-DNS, and query approved Exit Nodes.
pub trait OverlayBridge: Send + Sync + 'static {
    /// Forward an L3 IPv4/IPv6 packet into the MeshHarbor WireGuard overlay.
    fn send_overlay_packet(&self, packet: &[u8], exit_node_selector: Option<&str>) -> bool;

    /// Resolve a MeshHarbor Split-DNS query (`<peer>.<magic_domain>`, `<svc>.svc`, bare label).
    fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr>;

    /// Check whether `ip` belongs to the active MeshHarbor overlay CIDR(s), `mh expose` VIP table,
    /// or advertised MeshHarbor subnet routes.
    fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool;

    /// List currently approved online Exit Nodes (`0.0.0.0/0` in `NetmapPeer.routes`).
    fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate>;

    /// Fast O(1) lookup for a single approved Exit Node by `node_id` or `name` (P0-7).
    /// Implementations backed by a hash map should override this to avoid allocating
    /// and sorting all exit nodes on the per-packet hot path.
    fn lookup_approved_exit(&self, node_id: &str) -> Option<ExitNodeCandidate> {
        self.list_approved_exit_nodes()
            .into_iter()
            .find(|c| c.node_id == node_id || c.name == node_id)
    }

    /// Optional `MHVF1` flow endpoint (`overlay_ip:flow_port`) for flow-native Exit dialing
    /// (Fake-IP domain preservation + TCP/UDP over overlay). Defaults to `<overlay_ip>:18443`
    /// when not overridden.
    fn exit_flow_endpoint(&self, node_id: &str) -> Option<SocketAddr> {
        let cand = self
            .lookup_approved_exit(node_id)
            .filter(|c| c.online)?;
        let ip: IpAddr = cand.overlay_ip.parse().ok()?;
        Some(SocketAddr::new(ip, crate::flow_proto::DEFAULT_MHVF_PORT))
    }

    /// Optional client auth material (`user_token` + `cred_rev`) for dialing `MHVF1` Exit/Entry flows.
    fn mesh_flow_auth(&self) -> Option<MeshFlowClientAuth> {
        None
    }

    /// Whether this host can reach MeshHarbor overlay `100.64.0.0/10` TCP endpoints
    /// directly (either via a kernel OS TUN route or an active userspace netstack dialer).
    /// Defaults to `true` for OS-TUN / mobile / test bridges.
    fn overlay_tcp_reachable(&self) -> bool {
        true
    }

    /// Optional async TCP dialer for reaching overlay `100.64.0.0/10` endpoints when
    /// running on a userspace netstack without a kernel TUN interface.
    fn overlay_tcp_dialer(&self) -> Option<Arc<dyn OverlayTcpDialer>> {
        None
    }
}

pub type SharedOverlayBridge = Arc<dyn OverlayBridge>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitNodeCandidate {
    pub node_id: String,
    pub name: String,
    pub overlay_ip: String,
    pub online: bool,
    pub rtt_ms: Option<u32>,
}

/// Per-entry live concurrency and health telemetry exposed by `SmartPathSelector`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryLoadSummary {
    pub entry_id: String,
    pub entry_name: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub active_interactive: u32,
    pub active_bulk: u32,
    pub active_udp: u32,
    pub total_flows: u64,
    pub healthy: bool,
}

/// Clean UI summary of the currently selected Smart Multi-Hop Path for an Exit Node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelectedPathSummary {
    pub exit_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_name: Option<String>,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// `"direct"` | `"relay"` | `"pin_chain"` | `"chain"` | `"direct_only"`
    pub mode: String,
    /// Ordered transit node display names for explicit multi-hop chains
    /// (e.g. `["po0-gz", "po0-hk", "hyonix-hk", "hyonix-tokyo"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hop_names: Vec<String>,
    /// Admin label of the active explicit transit chain (e.g. `"广州 PO0 专线"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_class: Option<String>,
    #[serde(default)]
    pub active_flows: u32,
}

/// Live VPN/Overlay traffic & status snapshot serialized to Mobile / Desktop / Router UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStatusSnapshot {
    pub connected: bool,
    pub phase: String,
    pub self_overlay_ip: Option<String>,
    pub route_mode: String,
    pub active_exit_or_proxy: Option<String>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub active_tcp_flows: usize,
    pub active_udp_flows: usize,
    pub mesh_peers_online: usize,
    pub derp_connected: bool,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_path: Option<SelectedPathSummary>,
}

/// Route mode matching Clash / Shadowrocket semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    /// Smart split: MeshHarbor private + LAN + CN direct, proxy/exit for matched/overseas.
    #[default]
    Rule,
    /// All non-LAN, non-MeshHarbor internet traffic routed via active outbound/exit node.
    Global,
    /// MeshHarbor private network + Split-DNS only; all internet traffic direct.
    Direct,
}

/// IPv6 handling policy (prevents IPv6 leaks when active outbound/exit is IPv4-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Policy {
    /// Block/reject non-MeshHarbor IPv6 traffic unless outbound explicitly supports IPv6.
    #[default]
    BlockOnV4Only,
    /// Allow IPv6 direct bypass.
    AllowDirect,
    /// Route IPv6 through outbound (when supported).
    Proxy,
}

/// Runtime VPN configuration passed from Mobile, Desktop, Daemon, or OpenWrt Router.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStartConfig {
    pub route_mode: RouteMode,
    pub ipv6_policy: Ipv6Policy,
    pub active_group: String,
    pub active_outbound: Option<String>,
    pub enable_fake_ip: bool,
    pub enable_adblock: bool,
    pub domestic_dns: Vec<String>,
    pub remote_dns: Vec<String>,
    /// Pre-parsed or raw subscription / Clash YAML / Shadowrocket URI bundle JSON,
    /// OR a compiled zero-subscription native template profile JSON.
    pub compiled_profile_json: Option<String>,
    pub custom_rules: Vec<String>,
}

impl Default for VpnStartConfig {
    fn default() -> Self {
        Self {
            route_mode: RouteMode::Rule,
            ipv6_policy: Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".to_string(),
            active_outbound: None,
            enable_fake_ip: true,
            enable_adblock: false,
            domestic_dns: vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()],
            remote_dns: vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()],
            compiled_profile_json: None,
            custom_rules: Vec::new(),
        }
    }
}

/// Reusable bounded packet buffer pool (`Vec<u8>` ring reuse) eliminating per-packet
/// heap allocation churn on the hot TUN / smoltcp / relay packet path.
pub struct BufferPool {
    max_pooled: usize,
    default_buf_cap: usize,
    max_retained_cap: usize,
    pool: Mutex<Vec<Vec<u8>>>,
}

impl BufferPool {
    pub fn new(max_pooled: usize, default_buf_cap: usize) -> Arc<Self> {
        let max_pooled = max_pooled.max(8);
        let default_buf_cap = default_buf_cap.max(256);
        Arc::new(Self {
            max_pooled,
            default_buf_cap,
            max_retained_cap: default_buf_cap.saturating_mul(4).max(8192),
            pool: Mutex::new(Vec::with_capacity(max_pooled.min(64))),
        })
    }

    /// Acquire a cleared buffer with at least `min_cap` capacity.
    pub fn acquire(&self, min_cap: usize) -> Vec<u8> {
        let mut g = self.pool.lock();
        if let Some(mut buf) = g.pop() {
            buf.clear();
            if buf.capacity() < min_cap {
                buf.reserve(min_cap - buf.capacity());
            }
            return buf;
        }
        Vec::with_capacity(min_cap.max(self.default_buf_cap))
    }

    /// Acquire a zero-initialized buffer of exact length `len`.
    pub fn acquire_zeroed(&self, len: usize) -> Vec<u8> {
        let mut buf = self.acquire(len);
        buf.resize(len, 0);
        buf
    }

    /// Copy `data` into a pooled buffer.
    pub fn acquire_from_slice(&self, data: &[u8]) -> Vec<u8> {
        let mut buf = self.acquire(data.len());
        buf.extend_from_slice(data);
        buf
    }

    /// Return a buffer to the pool if space permits and its allocation isn't oversized.
    pub fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > self.max_retained_cap {
            return;
        }
        buf.clear();
        let mut g = self.pool.lock();
        if g.len() < self.max_pooled {
            g.push(buf);
        }
    }

    pub fn pooled_len(&self) -> usize {
        self.pool.lock().len()
    }
}

// ─────────────────────── Lightweight Cancellation & Supervised UDP Flow Table ───────────────────────

/// Zero-dependency cooperative cancellation token backed by `tokio::sync::watch`.
#[derive(Clone)]
pub(crate) struct CancelToken {
    tx: tokio::sync::watch::Sender<bool>,
}

impl CancelToken {
    pub(crate) fn new() -> Self {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        Self { tx }
    }

    pub(crate) fn cancel(&self) {
        // Use `send_replace` rather than `send` so cancelling BEFORE a worker calls
        // `cancelled()` (0 active receivers) still persists `true` unconditionally!
        self.tx.send_replace(true);
    }

    #[cfg(test)]
    pub(crate) fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub(crate) async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                break;
            }
        }
    }
}

/// Amortized bidirectional idle-timeout helper that pairs with a single stack-pinned
/// `tokio::time::Sleep`, coalescing timer-wheel resets to `>= 1s` granularity (or
/// `timeout / 4` for short test timeouts) so packet loops NEVER allocate a `Sleep` per packet.
pub(crate) struct AmortizedIdleState {
    timeout: Duration,
    granularity: Duration,
    last_active: std::time::Instant,
    armed_deadline: std::time::Instant,
}

impl AmortizedIdleState {
    pub(crate) fn new(timeout: Duration) -> (Self, tokio::time::Instant) {
        let now = std::time::Instant::now();
        let deadline = now + timeout;
        let granularity = Duration::from_secs(1).min(timeout / 4);
        (
            Self {
                timeout,
                granularity,
                last_active: now,
                armed_deadline: deadline,
            },
            tokio::time::Instant::from_std(deadline),
        )
    }

    #[inline]
    pub(crate) fn record_activity(&mut self, sleep: std::pin::Pin<&mut tokio::time::Sleep>) {
        let now = std::time::Instant::now();
        self.last_active = now;
        let desired = now + self.timeout;
        if desired.saturating_duration_since(self.armed_deadline) >= self.granularity {
            sleep.reset(tokio::time::Instant::from_std(desired));
            self.armed_deadline = desired;
        }
    }

    /// Returns `true` when the flow has truly been idle for `timeout`; otherwise re-arms
    /// `sleep` for the exact remaining tail and returns `false`.
    #[inline]
    pub(crate) fn check_expired(&mut self, sleep: std::pin::Pin<&mut tokio::time::Sleep>) -> bool {
        let now = std::time::Instant::now();
        let remaining = (self.last_active + self.timeout).saturating_duration_since(now);
        if remaining.is_zero() {
            return true;
        }
        let next_deadline = now + remaining;
        sleep.reset(tokio::time::Instant::from_std(next_deadline));
        self.armed_deadline = next_deadline;
        false
    }
}

#[cfg_attr(not(feature = "ingress-servers"), allow(dead_code))]
pub(crate) struct SupervisedUdpEntry<Msg> {
    pub(crate) generation: u64,
    pub(crate) tx: tokio::sync::mpsc::Sender<Msg>,
    pub(crate) cancel: CancelToken,
}

/// Drop guard held by a supervised UDP worker task. On any exit path (normal idle expiry,
/// error, cancellation, or panic), returns `(key, generation, permit)` to the single-owner
/// supervisor so the semaphore permit is released ONLY after generation-checked map cleanup.
#[cfg_attr(not(feature = "ingress-servers"), allow(dead_code))]
pub(crate) struct SupervisedUdpGuard<K: Eq + std::hash::Hash + Send + 'static> {
    key: Option<K>,
    generation: u64,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    done_tx: tokio::sync::mpsc::UnboundedSender<(K, u64, tokio::sync::OwnedSemaphorePermit)>,
}

impl<K: Eq + std::hash::Hash + Send + 'static> Drop for SupervisedUdpGuard<K> {
    fn drop(&mut self) {
        if let (Some(key), Some(permit)) = (self.key.take(), self.permit.take()) {
            let _ = self.done_tx.send((key, self.generation, permit));
        }
    }
}

/// Single-owner, generation-fenced, semaphore-bounded UDP flow supervisor table.
///
/// Invariants:
/// - Acquires a flow permit BEFORE allocating/spawning any worker.
/// - Every worker carries a `SupervisedUdpGuard` holding its `OwnedSemaphorePermit`;
///   on exit it returns `(key, generation, permit)` over the completion channel.
/// - Supervisor deletes `flows[key]` ONLY when `entry.generation == exited.generation`,
///   preventing stale completions from deleting a replacement flow for the same key.
/// - Because permits stay attached to in-flight completion messages until drained,
///   both `flows.len()` and queued completion messages are strictly bounded by `flow_sem`.
#[cfg_attr(not(feature = "ingress-servers"), allow(dead_code))]
pub(crate) struct SupervisedUdpFlowTable<K: Eq + std::hash::Hash + Clone + Send + 'static, Msg> {
    flows: std::collections::HashMap<K, SupervisedUdpEntry<Msg>>,
    next_gen: u64,
    flow_sem: Arc<tokio::sync::Semaphore>,
    done_tx: tokio::sync::mpsc::UnboundedSender<(K, u64, tokio::sync::OwnedSemaphorePermit)>,
    done_rx: tokio::sync::mpsc::UnboundedReceiver<(K, u64, tokio::sync::OwnedSemaphorePermit)>,
}

#[cfg_attr(not(feature = "ingress-servers"), allow(dead_code))]
impl<K: Eq + std::hash::Hash + Clone + Send + 'static, Msg> SupervisedUdpFlowTable<K, Msg> {
    pub(crate) fn new(flow_sem: Arc<tokio::sync::Semaphore>) -> Self {
        let (done_tx, done_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            flows: std::collections::HashMap::new(),
            next_gen: 0,
            flow_sem,
            done_tx,
            done_rx,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.flows.len()
    }

    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub(crate) fn drain_completed(&mut self) {
        while let Ok((key, exited_gen, _permit)) = self.done_rx.try_recv() {
            if self
                .flows
                .get(&key)
                .is_some_and(|e| e.generation == exited_gen)
            {
                self.flows.remove(&key);
            }
            // `_permit` drops here, returning capacity to `flow_sem`.
        }
    }

    /// Cancel-safe wait for at least one worker completion, then drain all queued completions.
    pub(crate) async fn recv_completed(&mut self) {
        if let Some((key, exited_gen, _permit)) = self.done_rx.recv().await {
            if self
                .flows
                .get(&key)
                .is_some_and(|e| e.generation == exited_gen)
            {
                self.flows.remove(&key);
            }
            self.drain_completed();
        }
    }

    /// Look up a live flow sender for `key`. If an entry exists but its receiver is already
    /// closed, removes and cancels it so the caller can spawn a replacement cleanly.
    pub(crate) fn get_live(&mut self, key: &K) -> Option<&tokio::sync::mpsc::Sender<Msg>> {
        self.drain_completed();
        let live = self.flows.get(key).is_some_and(|e| !e.tx.is_closed());
        if live {
            self.flows.get(key).map(|e| &e.tx)
        } else {
            if let Some(dead) = self.flows.remove(key) {
                dead.cancel.cancel();
            }
            None
        }
    }

    /// Acquire a bounded flow permit BEFORE allocating channels or spawning a worker.
    pub(crate) fn try_acquire_permit(&mut self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.drain_completed();
        Arc::clone(&self.flow_sem).try_acquire_owned().ok()
    }

    /// Register a newly spawned flow with a strictly monotonic generation and return its
    /// per-flow `CancelToken` + `SupervisedUdpGuard`.
    pub(crate) fn register(
        &mut self,
        key: K,
        tx: tokio::sync::mpsc::Sender<Msg>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> (u64, CancelToken, SupervisedUdpGuard<K>) {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let generation = self.next_gen;
        let cancel = CancelToken::new();
        if let Some(prev) = self.flows.insert(
            key.clone(),
            SupervisedUdpEntry {
                generation,
                tx,
                cancel: cancel.clone(),
            },
        ) {
            prev.cancel.cancel();
        }
        let guard = SupervisedUdpGuard {
            key: Some(key),
            generation,
            permit: Some(permit),
            done_tx: self.done_tx.clone(),
        };
        (generation, cancel, guard)
    }

    pub(crate) fn cancel_all(&mut self) {
        for (_, entry) in self.flows.drain() {
            entry.cancel.cancel();
        }
        self.drain_completed();
    }
}

impl<K: Eq + std::hash::Hash + Clone + Send + 'static, Msg> Drop
    for SupervisedUdpFlowTable<K, Msg>
{
    fn drop(&mut self) {
        self.cancel_all();
    }
}

#[cfg(test)]
mod supervised_udp_tests {
    use super::*;

    #[tokio::test]
    async fn tproxy_udp_10k_tuples_bounded_and_generation_fenced_cleanup() {
        let max_flows = 64usize;
        let sem = Arc::new(tokio::sync::Semaphore::new(max_flows));
        let mut table: SupervisedUdpFlowTable<(u32, u16), Vec<u8>> =
            SupervisedUdpFlowTable::new(Arc::clone(&sem));

        // 1. Blast 10,000 distinct UDP 4-tuples with immediate worker exits:
        //    table length MUST stay <= max_flows (zero OOM leak!) and drain back to 0!
        let mut live_guards = Vec::new();
        for i in 0u32..10_000 {
            let key = (i, (i % 65535) as u16);
            if let Some(permit) = table.try_acquire_permit() {
                let (tx, _rx) = tokio::sync::mpsc::channel(4);
                let (_gen, _cancel, guard) = table.register(key, tx, permit);
                assert!(
                    table.len() <= max_flows,
                    "flow table exceeded cap: {} > {}",
                    table.len(),
                    max_flows
                );
                live_guards.push(guard);
            }
            // Periodically retire half of active flows to exercise churn across all 10k tuples.
            if live_guards.len() >= max_flows {
                live_guards.drain(..max_flows / 2);
                table.drain_completed();
                assert!(table.len() <= max_flows);
            }
        }
        live_guards.clear();
        table.drain_completed();
        assert_eq!(table.len(), 0, "all 10k UDP flows must drain cleanly to 0");
        assert_eq!(
            sem.available_permits(),
            max_flows,
            "all semaphore permits must be returned after cleanup"
        );

        // 2. Generation race: gen=1 exits AFTER gen=2 replaces the exact same tuple.
        //    Completing gen=1 MUST NOT delete gen=2!
        let tuple = (0x0A00_0001u32, 5353u16);
        let p1 = table.try_acquire_permit().unwrap();
        let (tx1, _rx1) = tokio::sync::mpsc::channel(4);
        let (gen1, cancel1, guard1) = table.register(tuple, tx1, p1);

        let p2 = table.try_acquire_permit().unwrap();
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(4);
        let (gen2, cancel2, guard2) = table.register(tuple, tx2, p2);
        assert!(gen2 > gen1);
        assert!(cancel1.is_cancelled(), "superseded gen=1 must be cancelled");
        assert!(!cancel2.is_cancelled(), "replacement gen=2 must stay alive");

        // Drop stale gen=1 guard and drain completions -> gen=2 MUST survive!
        drop(guard1);
        table.drain_completed();
        assert_eq!(table.len(), 1, "stale gen=1 exit must NOT remove gen=2");
        let live_tx = table
            .get_live(&tuple)
            .expect("gen=2 flow must still be live");
        live_tx.try_send(b"hello-gen2".to_vec()).unwrap();
        assert_eq!(rx2.recv().await.unwrap(), b"hello-gen2");

        // Now drop gen=2 guard -> table cleans up to 0 and all permits return!
        drop(guard2);
        table.drain_completed();
        assert_eq!(table.len(), 0);
        assert_eq!(sem.available_permits(), max_flows);
    }
}
