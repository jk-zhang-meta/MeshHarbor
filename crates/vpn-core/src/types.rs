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
    /// OpenWrt / embedded router (tight RAM & flash, 512 TCP / 256 UDP / 16 KiB bufs / 8192 Fake-IPs).
    Router,
    /// Desktop / server daemon (generous flow concurrency and buffers).
    Desktop,
}

impl MemoryProfile {
    pub fn max_tcp_flows(self) -> usize {
        match self {
            Self::IosExtension => 128,
            Self::Android => 512,
            Self::Router => 512,
            Self::Desktop => 2048,
        }
    }

    pub fn max_udp_flows(self) -> usize {
        match self {
            Self::IosExtension => 64,
            Self::Android => 256,
            Self::Router => 256,
            Self::Desktop => 1024,
        }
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

/// Clean UI summary of the currently selected Smart Multi-Hop Path for an Exit Node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
