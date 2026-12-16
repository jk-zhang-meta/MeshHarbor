//! Local Mixed Proxy (HTTP CONNECT + HTTP Forward + SOCKS5 TCP/UDP),
//! Linux Transparent `REDIRECT`/`TPROXY` Acceptors, and Local UDP/TCP Fake-IP DNS Server.
//!
//! Designed for Desktop, Daemon, and OpenWrt Router `Mix` mode (`dnsmasq` coexistence
//! on `127.0.0.1:1053`, single-port mixed proxy on `127.0.0.1:7890` or `0.0.0.0:7890`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use parking_lot::RwLock;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

use crate::dns::{RoutingSnapshot, SplitDnsEngine};
use crate::fake_ip::{FakeIpPinGuard, FakeIpPool, is_fake_ip_v4};
use crate::outbounds::{OutboundStream, TargetAddr};
use crate::policy_group::{PolicyGroupManager, ResolvedDialPlan};
use crate::rules::RuleActionRef;
#[cfg(target_os = "linux")]
use crate::sniffer;
use crate::tun_loop::TunStats;
use crate::types::{AmortizedIdleState, CancelToken, SupervisedUdpFlowTable};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const PRE_AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const LOCAL_DNS_MAX_CONCURRENT_UDP: usize = 64;
const LOCAL_DNS_MAX_CONCURRENT_TCP: usize = 64;
const LOCAL_DNS_TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_ERR_BACKOFF_MIN: Duration = Duration::from_millis(25);
const ACCEPT_ERR_BACKOFF_MAX: Duration = Duration::from_millis(250);
#[cfg(target_os = "linux")]
const REDIRECT_SNIFF_TIMEOUT: Duration = Duration::from_millis(60);

/// Returns `true` for fatal socket errors indicating the listener FD itself is closed/invalid;
/// transient errors (`EMFILE`, `ENFILE`, `ECONNABORTED`, `EAGAIN`, `ENOBUFS`, etc.) are retried
/// with bounded backoff instead of permanently killing the accept loop (P0-4).
fn is_fatal_listener_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        if code == libc::EBADF || code == libc::EINVAL || code == libc::ENOTSOCK {
            return true;
        }
    }
    let _ = err;
    false
}

async fn sleep_accept_backoff(cancel: &CancelToken, backoff: &mut Duration) -> bool {
    let wait = *backoff;
    *backoff = (*backoff * 2).min(ACCEPT_ERR_BACKOFF_MAX);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(wait) => true,
    }
}

/// Configuration for [`MixedProxyServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProxyConfig {
    pub listen_addr: SocketAddr,
    pub allow_lan: bool,
    pub auth: Option<(String, String)>,
}

impl Default for LocalProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7890),
            allow_lan: false,
            auth: None,
        }
    }
}

impl LocalProxyConfig {
    pub fn effective_bind_addr(&self) -> SocketAddr {
        if self.allow_lan && self.listen_addr.ip().is_loopback() {
            match self.listen_addr {
                SocketAddr::V4(v4) => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v4.port())
                }
                SocketAddr::V6(v6) => {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6.port())
                }
            }
        } else {
            self.listen_addr
        }
    }
}

/// Shared routing dependencies injected into local/transparent proxy acceptors.
#[derive(Clone)]
pub struct LocalProxyDeps {
    pub fake_ip: Arc<FakeIpPool>,
    pub policy_groups: Arc<PolicyGroupManager>,
    pub runtime_cfg: Arc<RwLock<Arc<RoutingSnapshot>>>,
    pub stats: Arc<TunStats>,
}

/// Handle to a running local server (`MixedProxyServer`, `LinuxRedirectTcpServer`, `LinuxTproxyUdpServer`).
/// Cancels and aborts its listener automatically on `Drop` so partial startup never leaks bound sockets (P1-3).
pub struct LocalServerHandle {
    pub local_addr: SocketAddr,
    cancel: CancelToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LocalServerHandle {
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(|t| t.is_finished())
    }

    pub fn stop(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }

    /// Cancel, abort, and await listener task termination so the bound socket is guaranteed
    /// released before rebinding the same port (P0-1 + P1-3).
    pub async fn stop_and_wait(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
            let _ = t.await;
        }
    }
}

impl Drop for LocalServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Single-port Mixed HTTP CONNECT + HTTP Forward + SOCKS5 (CONNECT + UDP ASSOCIATE) server.
pub struct MixedProxyServer;

impl MixedProxyServer {
    pub async fn start(cfg: LocalProxyConfig, deps: LocalProxyDeps) -> Result<LocalServerHandle> {
        let bind_addr = cfg.effective_bind_addr();
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("bind mixed local proxy on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;
        let cancel = CancelToken::new();
        let auth = cfg.auth.map(Arc::new);
        let profile = deps.policy_groups.memory_profile();
        let conn_sem = Arc::new(Semaphore::new(profile.max_tcp_flows()));
        let udp_sem = Arc::new(Semaphore::new(profile.max_udp_flows()));
        let router_sem = deps.policy_groups.router_flow_semaphore();

        let cancel_loop = cancel.clone();
        let task = tokio::spawn(async move {
            let mut accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    res = Arc::clone(&conn_sem).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let router_permit = if let Some(ref rsem) = router_sem {
                    tokio::select! {
                        biased;
                        _ = cancel_loop.cancelled() => break,
                        res = Arc::clone(rsem).acquire_owned() => match res {
                            Ok(p) => Some(p),
                            Err(_) => break,
                        },
                    }
                } else {
                    None
                };
                let (stream, peer) = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    accepted = listener.accept() => match accepted {
                        Ok(pair) => {
                            accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
                            pair
                        }
                        Err(e) => {
                            drop(router_permit);
                            drop(permit);
                            if is_fatal_listener_error(&e) {
                                tracing::warn!(%e, "mixed proxy listener fatal error; exiting");
                                break;
                            }
                            tracing::warn!(%e, backoff_ms = accept_backoff.as_millis() as u64, "mixed proxy transient accept error; retrying");
                            if !sleep_accept_backoff(&cancel_loop, &mut accept_backoff).await {
                                break;
                            }
                            continue;
                        }
                    },
                };
                let _ = stream.set_nodelay(true);
                let deps_c = deps.clone();
                let auth_c = auth.clone();
                let udp_sem_c = Arc::clone(&udp_sem);
                let cancel_conn = cancel_loop.clone();
                let bind_ip = local_addr.ip();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _router_permit = router_permit;
                    tokio::select! {
                        biased;
                        _ = cancel_conn.cancelled() => {}
                        res = handle_mixed_connection(
                            stream,
                            peer,
                            bind_ip,
                            auth_c,
                            deps_c,
                            udp_sem_c,
                            cancel_conn.clone(),
                        ) => {
                            if let Err(e) = res {
                                tracing::debug!(%peer, %e, "mixed proxy connection ended");
                            }
                        }
                    }
                });
            }
        });

        Ok(LocalServerHandle {
            local_addr,
            cancel,
            task: Some(task),
        })
    }
}

async fn handle_mixed_connection(
    stream: TcpStream,
    peer: SocketAddr,
    bind_ip: IpAddr,
    auth: Option<Arc<(String, String)>>,
    deps: LocalProxyDeps,
    udp_sem: Arc<Semaphore>,
    cancel: CancelToken,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + PRE_AUTH_HANDSHAKE_TIMEOUT;
    let mut first = [0u8; 1];
    let n = tokio::time::timeout_at(deadline, stream.peek(&mut first))
        .await
        .map_err(|_| anyhow!("mixed proxy initial peek timeout"))??;
    if n == 0 {
        return Ok(());
    }

    if first[0] == 0x05 {
        handle_socks5_connection(stream, peer, bind_ip, auth, deps, udp_sem, cancel, deadline).await
    } else if first[0].is_ascii_alphabetic() {
        handle_http_proxy_connection(stream, auth, deps, deadline).await
    } else {
        bail!("unsupported local proxy protocol byte 0x{:02x}", first[0])
    }
}

/// RAII counter tracking live active TCP/UDP proxy flows in `TunStats` without racing `tun_loop`.
struct ProxyFlowGuard {
    stats: Arc<TunStats>,
    is_udp: bool,
}

impl ProxyFlowGuard {
    fn tcp(stats: &Arc<TunStats>) -> Self {
        stats.proxy_tcp_flows.fetch_add(1, Ordering::Relaxed);
        Self {
            stats: Arc::clone(stats),
            is_udp: false,
        }
    }

    fn udp(stats: &Arc<TunStats>) -> Self {
        stats.proxy_udp_flows.fetch_add(1, Ordering::Relaxed);
        Self {
            stats: Arc::clone(stats),
            is_udp: true,
        }
    }
}

impl Drop for ProxyFlowGuard {
    fn drop(&mut self) {
        if self.is_udp {
            self.stats.proxy_udp_flows.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.stats.proxy_tcp_flows.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Live byte-counting wrapper around an [`OutboundStream`] so `tx_bytes` / `rx_bytes`
/// update continuously during long-lived proxy streams (and not only on EOF), while
/// preserving ownership of any inner [`crate::FlowLoadLease`].
struct StatsCountingStream {
    inner: OutboundStream,
    stats: Arc<TunStats>,
}

impl StatsCountingStream {
    fn new(inner: OutboundStream, stats: &Arc<TunStats>) -> Self {
        Self {
            inner,
            stats: Arc::clone(stats),
        }
    }
}

impl AsyncRead for StatsCountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                self.stats
                    .rx_bytes
                    .fetch_add(delta as u64, Ordering::Relaxed);
            }
        }
        res
    }
}

impl AsyncWrite for StatsCountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.stats
                    .tx_bytes
                    .fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.stats
                    .tx_bytes
                    .fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Resolve a target via Fake-IP pin (if Fake-IP), RuleEngine, and PolicyGroupManager
/// into a failover-capable [`ResolvedDialPlan`].
fn resolve_proxy_target(
    deps: &LocalProxyDeps,
    raw_target: &TargetAddr,
    is_udp: bool,
) -> Result<(TargetAddr, ResolvedDialPlan, Option<FakeIpPinGuard>)> {
    let (target, domain_opt, real_ip, pin_guard) = match raw_target {
        TargetAddr::Socket(SocketAddr::V4(v4)) if is_fake_ip_v4(*v4.ip()) => {
            let (dom, guard) = deps
                .fake_ip
                .pin_guard(*v4.ip())
                .ok_or_else(|| anyhow!("stale Fake-IP {}", v4.ip()))?;
            (
                TargetAddr::Domain(dom.clone(), v4.port()),
                Some(dom),
                None,
                Some(guard),
            )
        }
        TargetAddr::Socket(sa) => (raw_target.clone(), None, Some(sa.ip()), None),
        TargetAddr::Domain(dom, _) => (raw_target.clone(), Some(dom.clone()), None, None),
    };

    let snap = Arc::clone(&*deps.runtime_cfg.read());
    let action = snap.rules.evaluate_ref(domain_opt.as_deref(), real_ip);
    let plan = match action {
        RuleActionRef::Reject => bail!("blocked by rule (REJECT)"),
        RuleActionRef::Direct => ResolvedDialPlan::Direct(deps.policy_groups.direct_outbound()),
        RuleActionRef::Target(name) => deps.policy_groups.resolve_dial_plan_for_target(
            name,
            domain_opt.as_deref(),
            target.port(),
            is_udp,
            target.is_ipv6_literal(),
        )?,
    };
    if matches!(plan, ResolvedDialPlan::Reject) {
        bail!("blocked by policy group (REJECT)");
    }

    Ok((target, plan, pin_guard))
}

// ─────────────────────── SOCKS5 (CONNECT + UDP ASSOCIATE) ───────────────────────

#[allow(clippy::too_many_arguments)]
async fn handle_socks5_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    bind_ip: IpAddr,
    auth: Option<Arc<(String, String)>>,
    deps: LocalProxyDeps,
    udp_sem: Arc<Semaphore>,
    cancel: CancelToken,
    handshake_deadline: tokio::time::Instant,
) -> Result<()> {
    // Bound the entire pre-auth + SOCKS5 request header phase by the 10s handshake deadline.
    let (cmd, raw_target) = tokio::time::timeout_at(handshake_deadline, async {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid SOCKS5 version {}", hdr[0]);
        }
        let nmethods = hdr[1] as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        if let Some(ref creds) = auth {
            if !methods.contains(&0x02) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                bail!("SOCKS5 client missing username/password method");
            }
            stream.write_all(&[0x05, 0x02]).await?;

            // RFC 1929 Username/Password subnegotiation
            let mut ver_ulen = [0u8; 2];
            stream.read_exact(&mut ver_ulen).await?;
            let mut user = vec![0u8; ver_ulen[1] as usize];
            stream.read_exact(&mut user).await?;
            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await?;
            let mut pass = vec![0u8; plen[0] as usize];
            stream.read_exact(&mut pass).await?;

            let u_ok = user.as_slice() == creds.0.as_bytes();
            let p_ok = pass.as_slice() == creds.1.as_bytes();
            if !(u_ok && p_ok) {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                bail!("SOCKS5 authentication failed");
            }
            stream.write_all(&[0x01, 0x00]).await?;
        } else {
            if !methods.contains(&0x00) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                bail!("SOCKS5 client missing no-auth method");
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }

        // Request: VER CMD RSV ATYP DST.ADDR DST.PORT
        let mut req_hdr = [0u8; 3];
        stream.read_exact(&mut req_hdr).await?;
        if req_hdr[0] != 0x05 {
            bail!("invalid SOCKS5 request version {}", req_hdr[0]);
        }
        let cmd = req_hdr[1];
        let raw_target = TargetAddr::read_socks5(&mut stream).await?;
        Ok::<(u8, TargetAddr), anyhow::Error>((cmd, raw_target))
    })
    .await
    .map_err(|_| anyhow!("SOCKS5 pre-auth/handshake timeout"))??;

    match cmd {
        // CONNECT
        0x01 => {
            let (target, plan, _pin) = match resolve_proxy_target(&deps, &raw_target, false) {
                Ok(v) => v,
                Err(e) => {
                    let _ = send_socks5_reply(&mut stream, 0x02, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await;
                    return Err(e);
                }
            };

            let remote = match deps.policy_groups.dial_tcp_plan(&plan, &target).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = send_socks5_reply(&mut stream, 0x05, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await;
                    deps.stats.set_error(Some(e.to_string()));
                    return Err(e);
                }
            };
            let _flow_guard = ProxyFlowGuard::tcp(&deps.stats);
            let mut remote = StatsCountingStream::new(remote, &deps.stats);

            send_socks5_reply(
                &mut stream,
                0x00,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await?;

            // Established TCP relays intentionally stay alive without a blanket idle timeout
            // (so quiet SSH/IM/DB sessions survive; server stop cancels cleanly via outer select!).
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut remote,
                64 * 1024,
                64 * 1024,
            )
            .await;
            Ok(())
        }
        // UDP ASSOCIATE
        0x03 => {
            let udp_bind = SocketAddr::new(bind_ip, 0);
            let relay_sock = Arc::new(UdpSocket::bind(udp_bind).await?);
            let relay_addr = relay_sock.local_addr()?;
            let advert_ip = if relay_addr.ip().is_unspecified() {
                match peer.ip() {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                }
            } else {
                relay_addr.ip()
            };
            send_socks5_reply(&mut stream, 0x00, SocketAddr::new(advert_ip, relay_addr.port()))
                .await?;

            run_socks5_udp_associate(stream, relay_sock, peer.ip(), deps, udp_sem, cancel).await
        }
        other => {
            let _ = send_socks5_reply(
                &mut stream,
                0x07,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            bail!("unsupported SOCKS5 command 0x{other:02x}")
        }
    }
}

async fn send_socks5_reply(stream: &mut TcpStream, rep: u8, bind_addr: SocketAddr) -> Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, rep, 0x00]);
    TargetAddr::Socket(bind_addr).encode_socks5(&mut reply)?;
    stream.write_all(&reply).await?;
    Ok(())
}

async fn run_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    relay_sock: Arc<UdpSocket>,
    expected_client_ip: IpAddr,
    deps: LocalProxyDeps,
    udp_sem: Arc<Semaphore>,
    cancel: CancelToken,
) -> Result<()> {
    let mut flows: SupervisedUdpFlowTable<String, (Vec<u8>, TargetAddr)> =
        SupervisedUdpFlowTable::new(udp_sem);
    let mut buf = vec![0u8; 65536];
    let mut ctrl_buf = [0u8; 32];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = flows.recv_completed() => {}
            // Control TCP connection close terminates the UDP ASSOCIATE session (RFC 1928)
            ctrl = ctrl_tcp.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            recv = relay_sock.recv_from(&mut buf) => {
                let (n, src) = recv?;
                if src.ip() != expected_client_ip && !expected_client_ip.is_loopback() {
                    continue;
                }
                if n < 4 {
                    continue;
                }
                // RSV(2) FRAG(1) ATYP ...
                if buf[2] != 0x00 {
                    continue; // fragmentation not supported
                }
                let Ok((raw_dst, hdr_len)) = TargetAddr::decode_socks5(&buf[3..n]) else {
                    continue;
                };
                let key = raw_dst.host_port_string();

                if let Some(tx) = flows.get_live(&key) {
                    let payload = buf[3 + hdr_len..n].to_vec();
                    let _ = tx.try_send((payload, raw_dst));
                    continue;
                }

                // Acquire flow permit BEFORE resolving, allocating buffers, or spawning.
                let Some(permit) = flows.try_acquire_permit() else {
                    tracing::debug!("dropping SOCKS5 UDP flow: at max_udp_flows cap");
                    continue;
                };
                let router_permit = if let Some(rsem) = deps.policy_groups.router_flow_semaphore() {
                    match rsem.try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => {
                            drop(permit);
                            tracing::debug!("dropping SOCKS5 UDP flow: at shared router FD cap");
                            continue;
                        }
                    }
                } else {
                    None
                };

                let Ok((target, plan, pin_guard)) = resolve_proxy_target(&deps, &raw_dst, true) else {
                    drop(router_permit);
                    drop(permit);
                    continue;
                };

                let payload = buf[3 + hdr_len..n].to_vec();
                let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(16);
                let _ = tx.try_send((payload, target.clone()));
                let (_gen, flow_cancel, flow_guard) = flows.register(key, tx, permit);
                let relay_clone = Arc::clone(&relay_sock);
                let policy_groups = Arc::clone(&deps.policy_groups);
                let stats = Arc::clone(&deps.stats);
                let cli_addr = src;
                let init_target = target.clone();
                tokio::spawn(async move {
                    let _guard = flow_guard;
                    let _router_permit = router_permit;
                    let _pin = pin_guard;
                    let _udp_count = ProxyFlowGuard::udp(&stats);
                    // P1-6 + P1-7: Race flow_cancel against the ENTIRE dial + relay lifecycle
                    // and bound both outbound dial and send_to so cancellation always releases
                    // permits, sockets, and Fake-IP pins promptly!
                    tokio::select! {
                        biased;
                        _ = flow_cancel.cancelled() => {}
                        _ = async {
                            let dial_deadline = std::time::Instant::now() + UDP_DIAL_TIMEOUT;
                            let Ok(Ok(out_sock)) = tokio::time::timeout(
                                UDP_DIAL_TIMEOUT,
                                policy_groups.dial_udp_plan_with_deadline(
                                    &plan,
                                    &init_target,
                                    dial_deadline,
                                ),
                            )
                            .await
                            else {
                                return;
                            };
                            let mut rbuf = vec![0u8; 4096];
                            let (mut idle_state, deadline) =
                                AmortizedIdleState::new(UDP_ASSOC_IDLE_TIMEOUT);
                            let idle_sleep = tokio::time::sleep_until(deadline);
                            tokio::pin!(idle_sleep);
                            loop {
                                tokio::select! {
                                    msg = rx.recv() => {
                                        let Some((data, _)) = msg else { break };
                                        idle_state.record_activity(idle_sleep.as_mut());
                                        match tokio::time::timeout(
                                            UDP_SEND_TIMEOUT,
                                            out_sock.send_to(&data, &init_target),
                                        )
                                        .await
                                        {
                                            Ok(Ok(sent)) => {
                                                stats
                                                    .tx_bytes
                                                    .fetch_add(sent as u64, Ordering::Relaxed);
                                            }
                                            _ => break,
                                        }
                                    }
                                    resp = out_sock.recv_from(&mut rbuf) => {
                                        match resp {
                                            Ok((rn, from_addr)) => {
                                                stats
                                                    .rx_bytes
                                                    .fetch_add(rn as u64, Ordering::Relaxed);
                                                idle_state.record_activity(idle_sleep.as_mut());
                                                let mut frame = Vec::with_capacity(3 + 32 + rn);
                                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                                if from_addr.encode_socks5(&mut frame).is_ok() {
                                                    frame.extend_from_slice(&rbuf[..rn]);
                                                    let _ = tokio::time::timeout(
                                                        UDP_SEND_TIMEOUT,
                                                        relay_clone.send_to(&frame, cli_addr),
                                                    )
                                                    .await;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                    _ = &mut idle_sleep => {
                                        if idle_state.check_expired(idle_sleep.as_mut()) {
                                            break;
                                        }
                                    }
                                }
                            }
                        } => {}
                    }
                });
            }
        }
    }

    flows.cancel_all();
    Ok(())
}

// ─────────────────────── HTTP CONNECT & HTTP Forward Proxy ───────────────────────

async fn handle_http_proxy_connection(
    mut stream: TcpStream,
    auth: Option<Arc<(String, String)>>,
    deps: LocalProxyDeps,
    handshake_deadline: tokio::time::Instant,
) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = tokio::time::timeout_at(handshake_deadline, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<Option<usize>, anyhow::Error>(None);
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos + 4));
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                let _ = stream
                    .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                    .await;
                bail!("HTTP proxy headers exceed 16 KiB");
            }
        }
    })
    .await
    .map_err(|_| anyhow!("HTTP proxy header handshake timeout"))??;
    let Some(header_end) = header_end else {
        return Ok(());
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| anyhow!("non-UTF8 HTTP proxy request"))?;
    let leftover = &buf[header_end..];

    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if let Some(ref creds) = auth {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", creds.0, creds.1))
        );
        let authorized = head_str.split("\r\n").skip(1).any(|line| {
            if let Some((k, v)) = line.split_once(':') {
                k.eq_ignore_ascii_case("proxy-authorization") && v.trim() == expected
            } else {
                false
            }
        });
        if !authorized {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"MeshHarbor\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            bail!("HTTP proxy authentication failed");
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let raw_target = TargetAddr::parse_host_port(uri)?;
        let (target, plan, _pin) = match resolve_proxy_target(&deps, &raw_target, false) {
            Ok(v) => v,
            Err(e) => {
                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                return Err(e);
            }
        };

        let remote = match deps.policy_groups.dial_tcp_plan(&plan, &target).await {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                deps.stats.set_error(Some(e.to_string()));
                return Err(e);
            }
        };
        let _flow_guard = ProxyFlowGuard::tcp(&deps.stats);
        let mut remote = StatsCountingStream::new(remote, &deps.stats);

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            remote.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional_with_sizes(
            &mut stream,
            &mut remote,
            64 * 1024,
            64 * 1024,
        )
        .await;
        Ok(())
    } else {
        // Plain HTTP forward proxy (e.g. `GET http://example.com/path HTTP/1.1`)
        let (raw_target, origin_path) = if let Ok(parsed) = url::Url::parse(uri) {
            let host = parsed
                .host_str()
                .ok_or_else(|| anyhow!("HTTP proxy URL missing host"))?
                .to_string();
            let port = parsed.port_or_known_default().unwrap_or(80);
            let target = if let Ok(ip) = host.parse::<IpAddr>() {
                TargetAddr::Socket(SocketAddr::new(ip, port))
            } else {
                TargetAddr::Domain(host, port)
            };
            let path = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            };
            (target, path)
        } else {
            let host_hdr = head_str
                .split("\r\n")
                .skip(1)
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("host") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .ok_or_else(|| anyhow!("HTTP proxy request missing Host header"))?;
            let target = if host_hdr.contains(':') {
                TargetAddr::parse_host_port(&host_hdr)?
            } else {
                TargetAddr::Domain(host_hdr, 80)
            };
            (target, uri.to_string())
        };

        let (target, plan, _pin) = match resolve_proxy_target(&deps, &raw_target, false) {
            Ok(v) => v,
            Err(e) => {
                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                return Err(e);
            }
        };

        let remote = match deps.policy_groups.dial_tcp_plan(&plan, &target).await {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                deps.stats.set_error(Some(e.to_string()));
                return Err(e);
            }
        };
        let _flow_guard = ProxyFlowGuard::tcp(&deps.stats);
        let mut remote = StatsCountingStream::new(remote, &deps.stats);

        // Reconstruct origin-form request stripping hop-by-hop proxy headers
        let mut rebuilt = format!("{method} {origin_path} {version}\r\n");
        for line in head_str.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((k, _)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("proxy-connection")
                    || k.eq_ignore_ascii_case("proxy-authorization")
                {
                    continue;
                }
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        rebuilt.push_str("\r\n");

        remote.write_all(rebuilt.as_bytes()).await?;
        if !leftover.is_empty() {
            remote.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional_with_sizes(
            &mut stream,
            &mut remote,
            64 * 1024,
            64 * 1024,
        )
        .await;
        Ok(())
    }
}

// ─────────────────────── Local UDP + RFC 1035 TCP Fake-IP DNS Server ───────────────────────

/// Handle to a running local UDP+TCP Fake-IP DNS server (e.g., `127.0.0.1:1053` for OpenWrt `dnsmasq`).
/// Cancels and aborts both listeners automatically on `Drop` (P1-3).
pub struct LocalDnsHandle {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    cancel: CancelToken,
    udp_task: Option<tokio::task::JoinHandle<()>>,
    tcp_task: Option<tokio::task::JoinHandle<()>>,
}

impl LocalDnsHandle {
    pub fn is_finished(&self) -> bool {
        self.udp_task.as_ref().is_none_or(|t| t.is_finished())
            || self.tcp_task.as_ref().is_none_or(|t| t.is_finished())
    }

    pub fn stop(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.udp_task.take() {
            t.abort();
        }
        if let Some(t) = self.tcp_task.take() {
            t.abort();
        }
    }

    pub async fn stop_and_wait(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.udp_task.take() {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = self.tcp_task.take() {
            t.abort();
            let _ = t.await;
        }
    }
}

impl Drop for LocalDnsHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(t) = self.udp_task.take() {
            t.abort();
        }
        if let Some(t) = self.tcp_task.take() {
            t.abort();
        }
    }
}

/// Local UDP + RFC 1035 TCP DNS listener delegating queries to [`SplitDnsEngine`].
pub struct LocalDnsServer;

impl LocalDnsServer {
    pub async fn start(bind_addr: SocketAddr, dns: Arc<SplitDnsEngine>) -> Result<LocalDnsHandle> {
        let udp_sock = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .with_context(|| format!("bind local DNS UDP on {bind_addr}"))?,
        );
        let udp_addr = udp_sock.local_addr()?;

        // Bind TCP on the exact same port (supports port 0 in tests!)
        let tcp_bind = SocketAddr::new(udp_addr.ip(), udp_addr.port());
        let tcp_listener = TcpListener::bind(tcp_bind)
            .await
            .with_context(|| format!("bind local DNS TCP on {tcp_bind}"))?;
        let tcp_addr = tcp_listener.local_addr()?;

        let cancel = CancelToken::new();
        let udp_sem = Arc::new(Semaphore::new(LOCAL_DNS_MAX_CONCURRENT_UDP));
        let tcp_sem = Arc::new(Semaphore::new(LOCAL_DNS_MAX_CONCURRENT_TCP));

        let dns_udp = Arc::clone(&dns);
        let cancel_udp = cancel.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut backoff = ACCEPT_ERR_BACKOFF_MIN;
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_udp.cancelled() => break,
                    res = udp_sock.recv_from(&mut buf) => {
                        let (n, peer) = match res {
                            Ok(pair) => {
                                backoff = ACCEPT_ERR_BACKOFF_MIN;
                                pair
                            }
                            Err(e) => {
                                if is_fatal_listener_error(&e) {
                                    break;
                                }
                                if !sleep_accept_backoff(&cancel_udp, &mut backoff).await {
                                    break;
                                }
                                continue;
                            }
                        };
                        let Ok(permit) = Arc::clone(&udp_sem).try_acquire_owned() else {
                            continue;
                        };
                        let query = buf[..n].to_vec();
                        let dns_c = Arc::clone(&dns_udp);
                        let sock_c = Arc::clone(&udp_sock);
                        let cancel_q = cancel_udp.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            tokio::select! {
                                biased;
                                _ = cancel_q.cancelled() => {}
                                resp = dns_c.handle_query(&query) => {
                                    let _ = sock_c.send_to(&resp, peer).await;
                                }
                            }
                        });
                    }
                }
            }
        });

        let cancel_tcp = cancel.clone();
        let tcp_task = tokio::spawn(async move {
            let mut accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = cancel_tcp.cancelled() => break,
                    res = Arc::clone(&tcp_sem).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let (mut stream, _peer) = tokio::select! {
                    biased;
                    _ = cancel_tcp.cancelled() => break,
                    res = tcp_listener.accept() => match res {
                        Ok(pair) => {
                            accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
                            pair
                        }
                        Err(e) => {
                            drop(permit);
                            if is_fatal_listener_error(&e) {
                                tracing::warn!(%e, "local DNS TCP listener fatal error; exiting");
                                break;
                            }
                            tracing::warn!(%e, backoff_ms = accept_backoff.as_millis() as u64, "local DNS TCP transient accept error; retrying");
                            if !sleep_accept_backoff(&cancel_tcp, &mut accept_backoff).await {
                                break;
                            }
                            continue;
                        }
                    },
                };
                let dns_c = Arc::clone(&dns);
                let cancel_conn = cancel_tcp.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        _ = cancel_conn.cancelled() => {}
                        _ = async {
                            let mut len_buf = [0u8; 2];
                            while tokio::time::timeout(
                                LOCAL_DNS_TCP_IO_TIMEOUT,
                                stream.read_exact(&mut len_buf),
                            )
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_some()
                            {
                                let qlen = u16::from_be_bytes(len_buf) as usize;
                                if qlen == 0 || qlen > 8192 {
                                    break;
                                }
                                let mut q = vec![0u8; qlen];
                                if tokio::time::timeout(
                                    LOCAL_DNS_TCP_IO_TIMEOUT,
                                    stream.read_exact(&mut q),
                                )
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                                .is_none()
                                {
                                    break;
                                }
                                let resp = dns_c.handle_query(&q).await;
                                if resp.len() > u16::MAX as usize {
                                    break;
                                }
                                let rlen = (resp.len() as u16).to_be_bytes();
                                if tokio::time::timeout(LOCAL_DNS_TCP_IO_TIMEOUT, async {
                                    stream.write_all(&rlen).await?;
                                    stream.write_all(&resp).await
                                })
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                                .is_none()
                                {
                                    break;
                                }
                            }
                        } => {}
                    }
                });
            }
        });

        Ok(LocalDnsHandle {
            udp_addr,
            tcp_addr,
            cancel,
            udp_task: Some(udp_task),
            tcp_task: Some(tcp_task),
        })
    }
}

// ─────────────────────── Linux Transparent REDIRECT (TCP) & TPROXY (UDP) ───────────────────────

#[cfg(target_os = "linux")]
pub mod linux_transparent {
    use super::*;
    use std::mem::{size_of, zeroed};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
    const IP_TRANSPARENT: libc::c_int = 19;
    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    const IP_ORIGDSTADDR: libc::c_int = 20;
    const IPV6_TRANSPARENT: libc::c_int = 75;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    const IPV6_ORIGDSTADDR: libc::c_int = 74;

    /// Recover the original pre-NAT destination from a Linux `iptables`/`nftables` `REDIRECT` socket.
    pub fn get_original_dst(stream: &TcpStream) -> Result<SocketAddr> {
        let fd = stream.as_raw_fd();
        let peer = stream.peer_addr()?;
        match peer {
            SocketAddr::V4(_) => unsafe {
                let mut addr: libc::sockaddr_in = zeroed();
                let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                let rc = libc::getsockopt(
                    fd,
                    libc::SOL_IP,
                    SO_ORIGINAL_DST,
                    (&mut addr as *mut libc::sockaddr_in).cast::<libc::c_void>(),
                    &mut len,
                );
                if rc != 0 {
                    bail!(
                        "getsockopt(SO_ORIGINAL_DST) failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
                let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                let port = u16::from_be(addr.sin_port);
                Ok(SocketAddr::new(IpAddr::V4(ip), port))
            },
            SocketAddr::V6(_) => unsafe {
                let mut addr: libc::sockaddr_in6 = zeroed();
                let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                let rc = libc::getsockopt(
                    fd,
                    libc::SOL_IPV6,
                    IP6T_SO_ORIGINAL_DST,
                    (&mut addr as *mut libc::sockaddr_in6).cast::<libc::c_void>(),
                    &mut len,
                );
                if rc != 0 {
                    bail!(
                        "getsockopt(IP6T_SO_ORIGINAL_DST) failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                let port = u16::from_be(addr.sin6_port);
                Ok(SocketAddr::new(IpAddr::V6(ip), port))
            },
        }
    }

    /// Linux transparent TCP acceptor for `iptables`/`nftables` `REDIRECT` rules.
    pub struct LinuxRedirectTcpServer;

    impl LinuxRedirectTcpServer {
        pub async fn start(
            bind_addr: SocketAddr,
            deps: LocalProxyDeps,
        ) -> Result<LocalServerHandle> {
            let listener = TcpListener::bind(bind_addr)
                .await
                .with_context(|| format!("bind Linux REDIRECT TCP on {bind_addr}"))?;
            let local_addr = listener.local_addr()?;
            let cancel = CancelToken::new();
            let conn_sem = Arc::new(Semaphore::new(
                deps.policy_groups.memory_profile().max_tcp_flows(),
            ));
            let router_sem = deps.policy_groups.router_flow_semaphore();

            let cancel_loop = cancel.clone();
            let task = tokio::spawn(async move {
                let mut accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
                loop {
                    let permit = tokio::select! {
                        biased;
                        _ = cancel_loop.cancelled() => break,
                        res = Arc::clone(&conn_sem).acquire_owned() => match res {
                            Ok(p) => p,
                            Err(_) => break,
                        },
                    };
                    let router_permit = if let Some(ref rsem) = router_sem {
                        tokio::select! {
                            biased;
                            _ = cancel_loop.cancelled() => break,
                            res = Arc::clone(rsem).acquire_owned() => match res {
                                Ok(p) => Some(p),
                                Err(_) => break,
                            },
                        }
                    } else {
                        None
                    };
                    let (stream, peer) = tokio::select! {
                        biased;
                        _ = cancel_loop.cancelled() => break,
                        accepted = listener.accept() => match accepted {
                            Ok(pair) => {
                                accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
                                pair
                            }
                            Err(e) => {
                                drop(router_permit);
                                drop(permit);
                                if is_fatal_listener_error(&e) {
                                    tracing::warn!(%e, "Linux REDIRECT TCP listener fatal error; exiting");
                                    break;
                                }
                                tracing::warn!(%e, backoff_ms = accept_backoff.as_millis() as u64, "Linux REDIRECT TCP transient accept error; retrying");
                                if !sleep_accept_backoff(&cancel_loop, &mut accept_backoff).await {
                                    break;
                                }
                                continue;
                            }
                        },
                    };
                    let _ = stream.set_nodelay(true);
                    let deps_c = deps.clone();
                    let cancel_conn = cancel_loop.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _router_permit = router_permit;
                        tokio::select! {
                            biased;
                            _ = cancel_conn.cancelled() => {}
                            res = handle_redirect_tcp(stream, deps_c) => {
                                if let Err(e) = res {
                                    tracing::debug!(%peer, %e, "Linux REDIRECT TCP flow ended");
                                }
                            }
                        }
                    });
                }
            });

            Ok(LocalServerHandle {
                local_addr,
                cancel,
                task: Some(task),
            })
        }
    }

    async fn handle_redirect_tcp(mut stream: TcpStream, deps: LocalProxyDeps) -> Result<()> {
        let orig_dst = get_original_dst(&stream)?;

        let (fake_domain, pin_guard) = match orig_dst.ip() {
            IpAddr::V4(v4) if is_fake_ip_v4(v4) => {
                let (d, g) = deps
                    .fake_ip
                    .pin_guard(v4)
                    .ok_or_else(|| anyhow!("stale Fake-IP {v4} in REDIRECT"))?;
                (Some(d), Some(g))
            }
            _ => (None, None),
        };

        let mut first_buf = Vec::new();
        let mut sniffed = fake_domain;
        if sniffed.is_none() {
            let mut tmp = vec![0u8; 2048];
            if let Ok(Ok(n)) =
                tokio::time::timeout(REDIRECT_SNIFF_TIMEOUT, stream.read(&mut tmp)).await
            {
                if n > 0 {
                    tmp.truncate(n);
                    if let Some(s) = sniffer::sniff_domain(&tmp) {
                        sniffed = Some(s.domain);
                    }
                    first_buf = tmp;
                }
            }
        }

        let target = match sniffed {
            Some(dom) => TargetAddr::Domain(dom, orig_dst.port()),
            None => TargetAddr::Socket(orig_dst),
        };

        let snap = Arc::clone(&*deps.runtime_cfg.read());
        let real_ip = if pin_guard.is_some() {
            None
        } else {
            Some(orig_dst.ip())
        };
        let dom_ref = match &target {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            TargetAddr::Socket(_) => None,
        };
        let action = snap.rules.evaluate_ref(dom_ref, real_ip);
        let plan = match action {
            RuleActionRef::Reject => return Ok(()),
            RuleActionRef::Direct => ResolvedDialPlan::Direct(deps.policy_groups.direct_outbound()),
            RuleActionRef::Target(name) => deps.policy_groups.resolve_dial_plan_for_target(
                name,
                dom_ref,
                orig_dst.port(),
                false,
                orig_dst.is_ipv6(),
            )?,
        };
        if matches!(plan, ResolvedDialPlan::Reject) {
            return Ok(());
        }

        let remote = deps.policy_groups.dial_tcp_plan(&plan, &target).await?;
        let _flow_guard = ProxyFlowGuard::tcp(&deps.stats);
        let mut remote = StatsCountingStream::new(remote, &deps.stats);
        if !first_buf.is_empty() {
            remote.write_all(&first_buf).await?;
        }
        let _pin = pin_guard;
        let _ = tokio::io::copy_bidirectional_with_sizes(
            &mut stream,
            &mut remote,
            64 * 1024,
            64 * 1024,
        )
        .await;
        Ok(())
    }

    /// Linux transparent UDP acceptor using `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR` (`TPROXY`).
    pub struct LinuxTproxyUdpServer;

    impl LinuxTproxyUdpServer {
        pub async fn start(
            bind_addr: SocketAddr,
            deps: LocalProxyDeps,
        ) -> Result<LocalServerHandle> {
            let domain = if bind_addr.is_ipv6() {
                socket2::Domain::IPV6
            } else {
                socket2::Domain::IPV4
            };
            let sock = socket2::Socket::new(
                domain,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            sock.set_reuse_address(true)?;
            sock.set_nonblocking(true)?;

            let fd = sock.as_raw_fd();
            let one: libc::c_int = 1;
            unsafe {
                if bind_addr.is_ipv6() {
                    if libc::setsockopt(
                        fd,
                        libc::SOL_IPV6,
                        IPV6_TRANSPARENT,
                        (&one as *const libc::c_int).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    ) != 0
                    {
                        bail!(
                            "setsockopt(IPV6_TRANSPARENT) failed (requires CAP_NET_ADMIN): {}",
                            std::io::Error::last_os_error()
                        );
                    }
                    if libc::setsockopt(
                        fd,
                        libc::SOL_IPV6,
                        IPV6_RECVORIGDSTADDR,
                        (&one as *const libc::c_int).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    ) != 0
                    {
                        bail!(
                            "setsockopt(IPV6_RECVORIGDSTADDR) failed: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                } else {
                    if libc::setsockopt(
                        fd,
                        libc::SOL_IP,
                        IP_TRANSPARENT,
                        (&one as *const libc::c_int).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    ) != 0
                    {
                        bail!(
                            "setsockopt(IP_TRANSPARENT) failed (requires CAP_NET_ADMIN): {}",
                            std::io::Error::last_os_error()
                        );
                    }
                    if libc::setsockopt(
                        fd,
                        libc::SOL_IP,
                        IP_RECVORIGDSTADDR,
                        (&one as *const libc::c_int).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    ) != 0
                    {
                        bail!(
                            "setsockopt(IP_RECVORIGDSTADDR) failed: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                }
            }

            sock.bind(&socket2::SockAddr::from(bind_addr))?;
            let std_sock: std::net::UdpSocket = sock.into();
            let local_addr = std_sock.local_addr()?;
            let async_fd = tokio::io::unix::AsyncFd::new(std_sock)?;
            let cancel = CancelToken::new();
            let max_udp = deps.policy_groups.memory_profile().max_udp_flows();
            let udp_sem = Arc::new(Semaphore::new(max_udp));

            let cancel_loop = cancel.clone();
            let task = tokio::spawn(async move {
                let mut flows: SupervisedUdpFlowTable<(SocketAddr, SocketAddr), Vec<u8>> =
                    SupervisedUdpFlowTable::new(udp_sem);
                let mut data_buf = vec![0u8; 65536];
                let mut cmsg_buf = vec![0u8; 256];

                loop {
                    tokio::select! {
                        _ = cancel_loop.cancelled() => break,
                        _ = flows.recv_completed() => {}
                        guard_res = async_fd.readable() => {
                            let Ok(mut guard) = guard_res else { break };
                            let recv_res = guard.try_io(|inner| {
                                recvmsg_with_orig_dst(inner.get_ref().as_raw_fd(), &mut data_buf, &mut cmsg_buf)
                            });
                            let Ok(Ok((n, src, orig_dst))) = recv_res else {
                                continue;
                            };
                            let key = (src, orig_dst);

                            if let Some(tx) = flows.get_live(&key) {
                                let payload = data_buf[..n].to_vec();
                                let _ = tx.try_send(payload);
                                continue;
                            }

                            // Acquire bounded UDP flow permit BEFORE resolving, allocating, or spawning!
                            let Some(permit) = flows.try_acquire_permit() else {
                                tracing::debug!(max_udp, "dropping Linux TPROXY UDP flow: at max_udp_flows cap");
                                continue;
                            };
                            let router_permit =
                                if let Some(rsem) = deps.policy_groups.router_flow_semaphore() {
                                    match rsem.try_acquire_owned() {
                                        Ok(p) => Some(p),
                                        Err(_) => {
                                            drop(permit);
                                            tracing::debug!(
                                                "dropping Linux TPROXY UDP flow: at shared router FD cap"
                                            );
                                            continue;
                                        }
                                    }
                                } else {
                                    None
                                };

                            let Ok((target, plan, pin_guard)) =
                                resolve_proxy_target(&deps, &TargetAddr::Socket(orig_dst), true)
                            else {
                                drop(router_permit);
                                drop(permit);
                                continue;
                            };

                            let payload = data_buf[..n].to_vec();
                            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
                            let _ = tx.try_send(payload);
                            let (_gen, flow_cancel, flow_guard) = flows.register(key, tx, permit);
                            let policy_groups = Arc::clone(&deps.policy_groups);
                            let stats = Arc::clone(&deps.stats);

                            tokio::spawn(async move {
                                let _guard = flow_guard;
                                let _router_permit = router_permit;
                                let _pin = pin_guard;
                                let _udp_count = ProxyFlowGuard::udp(&stats);
                                // P1-6 + P1-7: Race flow_cancel against the ENTIRE dial + relay lifecycle
                                // and bound dial + send_to so cancellation immediately frees FDs & permits!
                                tokio::select! {
                                    biased;
                                    _ = flow_cancel.cancelled() => {}
                                    _ = async {
                                        let dial_deadline =
                                            std::time::Instant::now() + UDP_DIAL_TIMEOUT;
                                        let Ok(Ok(out_sock)) = tokio::time::timeout(
                                            UDP_DIAL_TIMEOUT,
                                            policy_groups.dial_udp_plan_with_deadline(
                                                &plan,
                                                &target,
                                                dial_deadline,
                                            ),
                                        )
                                        .await
                                        else {
                                            return;
                                        };
                                        let Ok(reply_sock) = bind_transparent_reply_socket(orig_dst)
                                        else {
                                            return;
                                        };
                                        let mut rbuf = vec![0u8; 4096];
                                        let (mut idle_state, deadline) =
                                            AmortizedIdleState::new(UDP_ASSOC_IDLE_TIMEOUT);
                                        let idle_sleep = tokio::time::sleep_until(deadline);
                                        tokio::pin!(idle_sleep);
                                        loop {
                                            tokio::select! {
                                                msg = rx.recv() => {
                                                    let Some(p) = msg else { break };
                                                    idle_state.record_activity(idle_sleep.as_mut());
                                                    match tokio::time::timeout(
                                                        UDP_SEND_TIMEOUT,
                                                        out_sock.send_to(&p, &target),
                                                    )
                                                    .await
                                                    {
                                                        Ok(Ok(sent)) => {
                                                            stats.tx_bytes.fetch_add(
                                                                sent as u64,
                                                                Ordering::Relaxed,
                                                            );
                                                        }
                                                        _ => break,
                                                    }
                                                }
                                                resp = out_sock.recv_from(&mut rbuf) => {
                                                    match resp {
                                                        Ok((rn, _)) => {
                                                            stats.rx_bytes.fetch_add(
                                                                rn as u64,
                                                                Ordering::Relaxed,
                                                            );
                                                            idle_state.record_activity(idle_sleep.as_mut());
                                                            let _ = tokio::time::timeout(
                                                                UDP_SEND_TIMEOUT,
                                                                reply_sock.send_to(&rbuf[..rn], src),
                                                            )
                                                            .await;
                                                        }
                                                        Err(_) => break,
                                                    }
                                                }
                                                _ = &mut idle_sleep => {
                                                    if idle_state.check_expired(idle_sleep.as_mut()) {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    } => {}
                                }
                            });
                        }
                    }
                }
                flows.cancel_all();
            });

            Ok(LocalServerHandle {
                local_addr,
                cancel,
                task: Some(task),
            })
        }
    }

    fn bind_transparent_reply_socket(orig_dst: SocketAddr) -> Result<UdpSocket> {
        let domain = if orig_dst.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        let fd = sock.as_raw_fd();
        let one: libc::c_int = 1;
        unsafe {
            let (lvl, opt) = if orig_dst.is_ipv6() {
                (libc::SOL_IPV6, IPV6_TRANSPARENT)
            } else {
                (libc::SOL_IP, IP_TRANSPARENT)
            };
            if libc::setsockopt(
                fd,
                lvl,
                opt,
                (&one as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ) != 0
            {
                bail!(
                    "setsockopt(TRANSPARENT) for reply socket failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        sock.bind(&socket2::SockAddr::from(orig_dst))?;
        let std_sock: std::net::UdpSocket = sock.into();
        Ok(UdpSocket::from_std(std_sock)?)
    }

    fn recvmsg_with_orig_dst(
        fd: libc::c_int,
        data_buf: &mut [u8],
        cmsg_buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
        unsafe {
            let mut src_storage: libc::sockaddr_storage = zeroed();
            let mut iov = libc::iovec {
                iov_base: data_buf.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: data_buf.len(),
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast::<libc::c_void>();
            msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = cmsg_buf.len() as _;

            let n = libc::recvmsg(fd, &mut msg, 0);
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }

            let src = sockaddr_storage_to_std(&src_storage).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid TPROXY src addr")
            })?;

            let mut orig_dst: Option<SocketAddr> = None;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let hdr = &*cmsg;
                if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == IP_ORIGDSTADDR {
                    let sin_ptr = libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in>();
                    let sin = std::ptr::read_unaligned(sin_ptr);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                    break;
                } else if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == IPV6_ORIGDSTADDR {
                    let sin6_ptr = libc::CMSG_DATA(cmsg).cast::<libc::sockaddr_in6>();
                    let sin6 = std::ptr::read_unaligned(sin6_ptr);
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }

            let dst = orig_dst.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "missing IP_ORIGDSTADDR cmsg",
                )
            })?;
            Ok((n as usize, src, dst))
        }
    }

    fn sockaddr_storage_to_std(st: &libc::sockaddr_storage) -> Option<SocketAddr> {
        unsafe {
            match st.ss_family as libc::c_int {
                libc::AF_INET => {
                    let sin = &*(st as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    Some(SocketAddr::new(IpAddr::V4(ip), port))
                }
                libc::AF_INET6 => {
                    let sin6 = &*(st as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    Some(SocketAddr::new(IpAddr::V6(ip), port))
                }
                _ => None,
            }
        }
    }

    // Keep unused import warning clean when FromRawFd isn't needed directly
    #[allow(dead_code)]
    fn _use_from_raw_fd<T: FromRawFd>() {}
}

// ─────────────────────── Loopback Smart-Exit Bridge (Mihomo -> SmartPathSelector) ───────────────────────

/// Handle to a running loopback [`SmartExitBridgeServer`].
/// Automatically cancels and aborts its listener on `Drop`.
pub struct SmartExitBridgeHandle {
    pub local_addr: SocketAddr,
    cancel: CancelToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl SmartExitBridgeHandle {
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(|t| t.is_finished())
    }

    pub fn stop(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }

    pub async fn stop_and_wait(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
            let _ = t.await;
        }
    }
}

impl Drop for SmartExitBridgeHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Strictly-loopback RFC 1928 / RFC 1929 SOCKS5 bridge connecting Mihomo proxy
/// leaves directly into MeshHarbor's [`PolicyGroupManager`] & [`crate::smart_route::SmartPathSelector`].
///
/// Security invariants:
/// - Always binds strictly to `127.0.0.1:0` (ephemeral loopback port).
/// - Requires RFC 1929 Username/Password auth (method `0x02`) ONLY; refuses no-auth (`0x00`).
/// - Constant-time compares `password` against `ephemeral_secret` via `subtle::ConstantTimeEq`.
/// - Uses `username` as the authorized `exit_node_id`, forwarding every TCP `CONNECT` and
///   UDP `ASSOCIATE` flow through `dial_tcp_smart_exit_by_id` / `dial_udp_smart_exit_by_id`
///   so traffic-class-aware same-zone multi-entry load balancing, Admin `PinChain`,
///   `StatsCountingStream`, and `ProxyFlowGuard` run on EVERY Mihomo flow.
pub struct SmartExitBridgeServer;

impl SmartExitBridgeServer {
    pub async fn start(
        ephemeral_secret: String,
        policy_groups: Arc<PolicyGroupManager>,
        stats: Arc<TunStats>,
    ) -> Result<SmartExitBridgeHandle> {
        if ephemeral_secret.is_empty() || ephemeral_secret.len() > 255 {
            bail!("smart exit bridge secret must be 1..=255 bytes");
        }
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .context("bind loopback SmartExitBridgeServer on 127.0.0.1:0")?;
        let local_addr = listener.local_addr()?;
        let cancel = CancelToken::new();
        let secret = Arc::new(ephemeral_secret.into_bytes());
        let profile = policy_groups.memory_profile();
        let conn_sem = Arc::new(Semaphore::new(profile.max_tcp_flows()));
        let udp_sem = Arc::new(Semaphore::new(profile.max_udp_flows()));
        let router_sem = policy_groups.router_flow_semaphore();

        let cancel_loop = cancel.clone();
        let task = tokio::spawn(async move {
            let mut accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    res = Arc::clone(&conn_sem).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let router_permit = if let Some(ref rsem) = router_sem {
                    tokio::select! {
                        biased;
                        _ = cancel_loop.cancelled() => break,
                        res = Arc::clone(rsem).acquire_owned() => match res {
                            Ok(p) => Some(p),
                            Err(_) => break,
                        },
                    }
                } else {
                    None
                };
                let (stream, peer) = tokio::select! {
                    biased;
                    _ = cancel_loop.cancelled() => break,
                    accepted = listener.accept() => match accepted {
                        Ok(pair) => {
                            accept_backoff = ACCEPT_ERR_BACKOFF_MIN;
                            pair
                        }
                        Err(e) => {
                            drop(router_permit);
                            drop(permit);
                            if is_fatal_listener_error(&e) {
                                tracing::warn!(%e, "smart exit bridge listener fatal error; exiting");
                                break;
                            }
                            if !sleep_accept_backoff(&cancel_loop, &mut accept_backoff).await {
                                break;
                            }
                            continue;
                        }
                    },
                };
                if !peer.ip().is_loopback() {
                    drop(router_permit);
                    drop(permit);
                    continue;
                }
                let _ = stream.set_nodelay(true);
                let secret_c = Arc::clone(&secret);
                let pg_c = Arc::clone(&policy_groups);
                let stats_c = Arc::clone(&stats);
                let udp_sem_c = Arc::clone(&udp_sem);
                let cancel_conn = cancel_loop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _router_permit = router_permit;
                    tokio::select! {
                        biased;
                        _ = cancel_conn.cancelled() => {}
                        res = handle_smart_bridge_connection(
                            stream,
                            secret_c,
                            pg_c,
                            stats_c,
                            udp_sem_c,
                            cancel_conn.clone(),
                        ) => {
                            if let Err(e) = res {
                                tracing::debug!(%peer, %e, "smart exit bridge connection ended");
                            }
                        }
                    }
                });
            }
        });

        Ok(SmartExitBridgeHandle {
            local_addr,
            cancel,
            task: Some(task),
        })
    }
}

async fn handle_smart_bridge_connection(
    mut stream: TcpStream,
    expected_secret: Arc<Vec<u8>>,
    policy_groups: Arc<PolicyGroupManager>,
    stats: Arc<TunStats>,
    udp_sem: Arc<Semaphore>,
    cancel: CancelToken,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + PRE_AUTH_HANDSHAKE_TIMEOUT;
    let (exit_node_id, cmd, target) = tokio::time::timeout_at(deadline, async {
        // 1. Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid SOCKS5 version {}", hdr[0]);
        }
        let nmethods = hdr[1] as usize;
        if nmethods == 0 {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            bail!("SOCKS5 greeting offered zero auth methods");
        }
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        // Strictly require RFC 1929 Username/Password auth (`0x02`) ONLY — reject `0x00`!
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            bail!("smart exit bridge requires SOCKS5 username/password auth (method 0x02)");
        }
        stream.write_all(&[0x05, 0x02]).await?;

        // 2. RFC 1929 subnegotiation: VER(1=0x01) ULEN(1) UNAME PLEN(1) PASSWD
        let mut ver_ulen = [0u8; 2];
        stream.read_exact(&mut ver_ulen).await?;
        if ver_ulen[0] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            bail!("unsupported RFC 1929 auth version {}", ver_ulen[0]);
        }
        let mut user = vec![0u8; ver_ulen[1] as usize];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await?;

        let secret_ok = bool::from(pass.as_slice().ct_eq(expected_secret.as_slice()));
        let exit_id = std::str::from_utf8(&user)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(exit_id) = exit_id else {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            bail!("smart exit bridge missing valid exit_node_id username");
        };
        if !secret_ok {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            bail!("smart exit bridge authentication failed");
        }
        let exit_node_id = exit_id.to_string();
        stream.write_all(&[0x01, 0x00]).await?;

        // 3. Request: VER CMD RSV ATYP DST.ADDR DST.PORT
        let mut req_hdr = [0u8; 3];
        stream.read_exact(&mut req_hdr).await?;
        if req_hdr[0] != 0x05 {
            bail!("invalid SOCKS5 request version {}", req_hdr[0]);
        }
        let cmd = req_hdr[1];
        let target = TargetAddr::read_socks5(&mut stream).await?;
        Ok::<(String, u8, TargetAddr), anyhow::Error>((exit_node_id, cmd, target))
    })
    .await
    .map_err(|_| anyhow!("smart exit bridge SOCKS5 handshake timeout"))??;

    match cmd {
        // TCP CONNECT
        0x01 => {
            let remote = match policy_groups
                .dial_tcp_smart_exit_by_id(&exit_node_id, &target)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    let _ = send_socks5_reply(
                        &mut stream,
                        0x05,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    )
                    .await;
                    stats.set_error(Some(e.to_string()));
                    return Err(e);
                }
            };
            let _flow_guard = ProxyFlowGuard::tcp(&stats);
            let mut remote = StatsCountingStream::new(remote, &stats);
            send_socks5_reply(
                &mut stream,
                0x00,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await?;
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut remote,
                64 * 1024,
                64 * 1024,
            )
            .await;
            Ok(())
        }
        // UDP ASSOCIATE (FullCone domain / IPv4 / IPv6)
        0x03 => {
            let relay_sock = Arc::new(
                UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?,
            );
            let relay_addr = relay_sock.local_addr()?;
            send_socks5_reply(&mut stream, 0x00, relay_addr).await?;
            run_smart_bridge_udp_associate(
                stream,
                relay_sock,
                exit_node_id,
                policy_groups,
                stats,
                udp_sem,
                cancel,
            )
            .await
        }
        other => {
            let _ = send_socks5_reply(
                &mut stream,
                0x07,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            bail!("unsupported smart exit bridge SOCKS5 command 0x{other:02x}")
        }
    }
}

async fn run_smart_bridge_udp_associate(
    mut ctrl_tcp: TcpStream,
    relay_sock: Arc<UdpSocket>,
    exit_node_id: String,
    policy_groups: Arc<PolicyGroupManager>,
    stats: Arc<TunStats>,
    udp_sem: Arc<Semaphore>,
    cancel: CancelToken,
) -> Result<()> {
    let mut flows: SupervisedUdpFlowTable<String, (Vec<u8>, TargetAddr)> =
        SupervisedUdpFlowTable::new(udp_sem);
    let mut buf = vec![0u8; 65536];
    let mut ctrl_buf = [0u8; 32];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = flows.recv_completed() => {}
            ctrl = ctrl_tcp.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            recv = relay_sock.recv_from(&mut buf) => {
                let (n, src) = recv?;
                if !src.ip().is_loopback() || n < 4 || buf[2] != 0x00 {
                    continue;
                }
                let Ok((dst, hdr_len)) = TargetAddr::decode_socks5(&buf[3..n]) else {
                    continue;
                };
                let key = dst.host_port_string();

                if let Some(tx) = flows.get_live(&key) {
                    let payload = buf[3 + hdr_len..n].to_vec();
                    let _ = tx.try_send((payload, dst));
                    continue;
                }

                let Some(permit) = flows.try_acquire_permit() else {
                    tracing::debug!("dropping smart bridge UDP flow: at max_udp_flows cap");
                    continue;
                };
                let router_permit = if let Some(rsem) = policy_groups.router_flow_semaphore() {
                    match rsem.try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) => {
                            drop(permit);
                            tracing::debug!("dropping smart bridge UDP flow: at shared router FD cap");
                            continue;
                        }
                    }
                } else {
                    None
                };

                let payload = buf[3 + hdr_len..n].to_vec();
                let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(16);
                let _ = tx.try_send((payload, dst.clone()));
                let (_gen, flow_cancel, flow_guard) = flows.register(key, tx, permit);

                let relay_clone = Arc::clone(&relay_sock);
                let pg = Arc::clone(&policy_groups);
                let stats_c = Arc::clone(&stats);
                let exit_id = exit_node_id.clone();
                let init_target = dst;
                let cli_addr = src;
                tokio::spawn(async move {
                    let _guard = flow_guard;
                    let _router_permit = router_permit;
                    let _udp_count = ProxyFlowGuard::udp(&stats_c);
                    tokio::select! {
                        biased;
                        _ = flow_cancel.cancelled() => {}
                        _ = async {
                            let dial_deadline = std::time::Instant::now() + UDP_DIAL_TIMEOUT;
                            let Ok(Ok(out_sock)) = tokio::time::timeout(
                                UDP_DIAL_TIMEOUT,
                                pg.dial_udp_smart_exit_by_id_with_deadline(
                                    &exit_id,
                                    &init_target,
                                    dial_deadline,
                                ),
                            )
                            .await
                            else {
                                return;
                            };
                            let mut rbuf = vec![0u8; 4096];
                            let (mut idle_state, deadline) =
                                AmortizedIdleState::new(UDP_ASSOC_IDLE_TIMEOUT);
                            let idle_sleep = tokio::time::sleep_until(deadline);
                            tokio::pin!(idle_sleep);
                            loop {
                                tokio::select! {
                                    msg = rx.recv() => {
                                        let Some((data, target)) = msg else { break };
                                        idle_state.record_activity(idle_sleep.as_mut());
                                        match tokio::time::timeout(
                                            UDP_SEND_TIMEOUT,
                                            out_sock.send_to(&data, &target),
                                        )
                                        .await
                                        {
                                            Ok(Ok(sent)) => {
                                                stats_c
                                                    .tx_bytes
                                                    .fetch_add(sent as u64, Ordering::Relaxed);
                                            }
                                            _ => break,
                                        }
                                    }
                                    resp = out_sock.recv_from(&mut rbuf) => {
                                        match resp {
                                            Ok((rn, from_addr)) => {
                                                stats_c
                                                    .rx_bytes
                                                    .fetch_add(rn as u64, Ordering::Relaxed);
                                                idle_state.record_activity(idle_sleep.as_mut());
                                                let mut frame = Vec::with_capacity(3 + 32 + rn);
                                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                                if from_addr.encode_socks5(&mut frame).is_ok() {
                                                    frame.extend_from_slice(&rbuf[..rn]);
                                                    let _ = tokio::time::timeout(
                                                        UDP_SEND_TIMEOUT,
                                                        relay_clone.send_to(&frame, cli_addr),
                                                    )
                                                    .await;
                                                }
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                    _ = &mut idle_sleep => {
                                        if idle_state.check_expired(idle_sleep.as_mut()) {
                                            break;
                                        }
                                    }
                                }
                            }
                        } => {}
                    }
                });
            }
        }
    }

    flows.cancel_all();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{QTYPE_A, SplitDnsConfig, build_dns_query, parse_dns_response_ips};
    use crate::rules::RuleEngine;
    use crate::subscription::MESHHARBOR_EXIT_GROUP;
    use crate::types::{
        ExitNodeCandidate, Ipv6Policy, MemoryProfile, MeshFlowClientAuth, NoopSocketBinder,
        OverlayBridge, RouteMode,
    };
    use parking_lot::Mutex;

    struct LocalTestOverlay {
        exits: Mutex<Vec<ExitNodeCandidate>>,
        flow_ep: Mutex<Option<SocketAddr>>,
        auth: Mutex<Option<MeshFlowClientAuth>>,
    }

    impl OverlayBridge for LocalTestOverlay {
        fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
            true
        }
        fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr> {
            if fqdn == "router.mesh.local" {
                Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5)))
            } else {
                None
            }
        }
        fn is_overlay_or_service_ip(&self, _ip: IpAddr) -> bool {
            false
        }
        fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
            self.exits.lock().clone()
        }
        fn exit_flow_endpoint(&self, _node_id: &str) -> Option<SocketAddr> {
            *self.flow_ep.lock()
        }
        fn mesh_flow_auth(&self) -> Option<MeshFlowClientAuth> {
            self.auth.lock().clone()
        }
    }

    #[cfg(feature = "ingress-servers")]
    #[tokio::test]
    async fn mixed_http_connect_and_socks5_tcp_udp_route_through_mhvf1_exit() {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant};
        use crate::ingress::flow_server::MeshFlowServer;
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use std::collections::HashSet;

        // Local TCP & UDP echo targets
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], from).await;
            }
        });

        // Start MHVF1 Exit server
        let token = [0x88u8; 32];
        let auth_table = NodeAuthTable::new();
        let mut allowed = HashSet::new();
        allowed.insert("exit-local".to_string());
        auth_table.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u1".into(),
                credential_rev: 1,
                allowed_exit_ids: allowed,
                allow_direct_exit: true,
                expires_at_ms: i64::MAX,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-local".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("echo.fake.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mhvf_server =
            MeshFlowServer::start("127.0.0.1:0".parse().unwrap(), auth_table, router)
                .await
                .unwrap();

        let overlay = Arc::new(LocalTestOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-local".into(),
                name: "Local Exit".into(),
                overlay_ip: "127.0.0.1".into(),
                online: true,
                rtt_ms: Some(3),
            }]),
            flow_ep: Mutex::new(Some(mhvf_server.local_addr())),
            auth: Mutex::new(Some(MeshFlowClientAuth {
                user_token: token,
                cred_rev: 1,
            })),
        });

        let fake_ip = FakeIpPool::new(64);
        let policy_groups = PolicyGroupManager::new(
            overlay.clone(),
            Arc::new(NoopSocketBinder),
            MemoryProfile::Router,
            vec![],
            vec![],
        );
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            MESHHARBOR_EXIT_GROUP.into(),
            false,
            &[format!("DOMAIN,echo.fake.test,{MESHHARBOR_EXIT_GROUP}")],
            &[],
        ));
        let runtime_cfg = Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
            Ipv6Policy::BlockOnV4Only,
            false,
            MESHHARBOR_EXIT_GROUP,
            None,
            rules,
            false,
        ))));
        let deps = LocalProxyDeps {
            fake_ip,
            policy_groups,
            runtime_cfg,
            stats: Arc::new(TunStats::default()),
        };

        let mixed = MixedProxyServer::start(
            LocalProxyConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                allow_lan: false,
                auth: None,
            },
            deps,
        )
        .await
        .unwrap();

        // 1. HTTP CONNECT -> RuleEngine -> MHVF1 Exit -> TCP echo (domain resolved AT Exit!)
        let mut h = TcpStream::connect(mixed.local_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT echo.fake.test:{tcp_port} HTTP/1.1\r\nHost: echo.fake.test:{tcp_port}\r\n\r\n"
        );
        h.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = h.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        h.write_all(b"HTTP-CONNECT-OK").await.unwrap();
        let mut echo = [0u8; 15];
        h.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"HTTP-CONNECT-OK");

        // 2. SOCKS5 CONNECT -> RuleEngine -> MHVF1 Exit -> TCP echo
        let mut s = TcpStream::connect(mixed.local_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00];
        TargetAddr::Domain("echo.fake.test".into(), tcp_port)
            .encode_socks5(&mut req)
            .unwrap();
        s.write_all(&req).await.unwrap();
        let mut srep = [0u8; 10];
        s.read_exact(&mut srep).await.unwrap();
        assert_eq!(srep[1], 0x00);
        s.write_all(b"SOCKS5-TCP-OK").await.unwrap();
        let mut secho = [0u8; 13];
        s.read_exact(&mut secho).await.unwrap();
        assert_eq!(&secho, b"SOCKS5-TCP-OK");

        // 3. SOCKS5 UDP ASSOCIATE -> RuleEngine -> MHVF1 Exit -> UDP echo
        let mut uctrl = TcpStream::connect(mixed.local_addr).await.unwrap();
        uctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        uctrl.read_exact(&mut m).await.unwrap();
        uctrl
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut urep = [0u8; 10];
        uctrl.read_exact(&mut urep).await.unwrap();
        assert_eq!(urep[1], 0x00);
        let relay_port = u16::from_be_bytes([urep[8], urep[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0x00, 0x00, 0x00];
        TargetAddr::Domain("echo.fake.test".into(), udp_port)
            .encode_socks5(&mut pkt)
            .unwrap();
        pkt.extend_from_slice(b"SOCKS5-UDP-OK");
        cli_udp.send_to(&pkt, relay_addr).await.unwrap();

        let mut ubuf = [0u8; 512];
        let (un, _) = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        let (_, hdr_len) = TargetAddr::decode_socks5(&ubuf[3..un]).unwrap();
        assert_eq!(&ubuf[3 + hdr_len..un], b"SOCKS5-UDP-OK");

        mixed.stop();
        mhvf_server.stop().await;
    }

    #[tokio::test]
    async fn local_dns_server_serves_udp_and_tcp_fake_ip_and_mesh_dns() {
        let overlay = Arc::new(LocalTestOverlay {
            exits: Mutex::new(vec![]),
            flow_ep: Mutex::new(None),
            auth: Mutex::new(None),
        });
        let fake_ip = FakeIpPool::new(64);
        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            "Proxy".into(),
            false,
            &[],
            &[],
        ));
        let dns = SplitDnsEngine::new(
            overlay,
            Arc::new(NoopSocketBinder),
            fake_ip,
            SplitDnsConfig {
                enable_fake_ip: true,
                ipv6_policy: Ipv6Policy::BlockOnV4Only,
                outbound_supports_ipv6: false,
                domestic_dns: vec![],
                remote_dns: vec![],
                rules,
                direct_target_names: vec![],
                reject_target_names: vec![],
            },
        );

        let handle = LocalDnsServer::start("127.0.0.1:0".parse().unwrap(), dns)
            .await
            .unwrap();

        // UDP query for overseas domain -> Fake-IP
        let q_udp = build_dns_query(0x4242, "api.openai.com", QTYPE_A).unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.send_to(&q_udp, handle.udp_addr).await.unwrap();
        let mut rbuf = [0u8; 512];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let ips = parse_dns_response_ips(&rbuf[..rn]).unwrap();
        assert_eq!(ips.len(), 1);
        assert!(matches!(ips[0], IpAddr::V4(v4) if is_fake_ip_v4(v4)));

        // TCP query for MeshHarbor Split-DNS -> 100.64.0.5
        let q_tcp = build_dns_query(0x5151, "router.mesh.local", QTYPE_A).unwrap();
        let mut ts = TcpStream::connect(handle.tcp_addr).await.unwrap();
        ts.write_all(&(q_tcp.len() as u16).to_be_bytes())
            .await
            .unwrap();
        ts.write_all(&q_tcp).await.unwrap();
        let mut rlen = [0u8; 2];
        ts.read_exact(&mut rlen).await.unwrap();
        let mut tresp = vec![0u8; u16::from_be_bytes(rlen) as usize];
        ts.read_exact(&mut tresp).await.unwrap();
        let tips = parse_dns_response_ips(&tresp).unwrap();
        assert_eq!(tips, vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5))]);

        handle.stop();
    }

    #[cfg(all(
        feature = "client-outbounds",
        feature = "smart-route",
        feature = "ingress-servers"
    ))]
    #[tokio::test]
    async fn mixed_proxy_runtime_failover_skips_dead_primary_on_first_request() {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, derive_ss2022_user_psk, now_unix_ms};
        use crate::ingress::ss2022::{Shadowsocks2022Server, Shadowsocks2022ServerConfig};
        use crate::ingress::{IngressNodeRole, IngressRouter};
        use crate::outbounds::shadowsocks::SsCipherKind;
        use crate::smart_route::{
            AdminTransitPolicy, TransitPolicyMode, VpnExitNodeInfo, VpnProtocolEndpoint,
            VpnTopologySnapshot,
        };
        use base64::Engine as _;
        use std::collections::HashSet;

        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);

        let token = [0x91u8; 32];
        let server_ipsk = vec![0xE4u8; 32];
        let ipsk_b64 = base64::engine::general_purpose::STANDARD.encode(&server_ipsk);
        let auth = NodeAuthTable::new();
        let mut allowed = HashSet::new();
        allowed.insert("exit-lp".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u-lp".into(),
                credential_rev: 1,
                allowed_exit_ids: allowed,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: Some(derive_ss2022_user_psk(&token)),
                hy2_auth_token: None,
            },
        );
        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-lp".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("lp-failover.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let ss_srv = Shadowsocks2022Server::start(
            Shadowsocks2022ServerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                cipher: SsCipherKind::Blake3Aes256Gcm2022,
                server_ipsk,
                default_exit_id: None,
                enable_udp: true,
            },
            Arc::clone(&auth),
            router,
        )
        .await
        .unwrap();

        struct NoTunOverlay(Mutex<Vec<ExitNodeCandidate>>);
        impl OverlayBridge for NoTunOverlay {
            fn send_overlay_packet(&self, _pkt: &[u8], _exit: Option<&str>) -> bool {
                false
            }
            fn resolve_mesh_dns(&self, _fqdn: &str) -> Option<IpAddr> {
                None
            }
            fn is_overlay_or_service_ip(&self, _ip: IpAddr) -> bool {
                false
            }
            fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
                self.0.lock().clone()
            }
            fn overlay_tcp_reachable(&self) -> bool {
                false
            }
        }

        let overlay = Arc::new(NoTunOverlay(Mutex::new(vec![ExitNodeCandidate {
            node_id: "exit-lp".into(),
            name: "LP Exit".into(),
            overlay_ip: "100.65.0.8".into(),
            online: true,
            rtt_ms: None,
        }])));
        let policy_groups = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        policy_groups.update_topology(VpnTopologySnapshot {
            tenant_id: "t-lp".into(),
            visible_exits: vec![VpnExitNodeInfo {
                node_id: "exit-lp".into(),
                name: "LP Exit".into(),
                overlay_ip: "100.65.0.8".into(),
                flow_port: 18448,
                region_code: "HK".into(),
                region_label: None,
                online: true,
                rtt_ms: None,
                supports_ipv6: false,
                direct_endpoints: vec![
                    VpnProtocolEndpoint {
                        protocol: "vless-reality".into(),
                        host: "127.0.0.1".into(),
                        port: dead_port,
                        sni: Some("www.apple.com".into()),
                        public_key: Some(
                            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x33u8; 32]),
                        ),
                        short_id: Some("01020304".into()),
                        server_ipsk_b64: None,
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: true,
                    },
                    VpnProtocolEndpoint {
                        protocol: "ss2022".into(),
                        host: "127.0.0.1".into(),
                        port: ss_srv.local_addr().port(),
                        sni: None,
                        public_key: None,
                        short_id: None,
                        server_ipsk_b64: Some(ipsk_b64),
                        obfs: None,
                        obfs_password: None,
                        alpn: vec![],
                        skip_cert_verify: false,
                        supports_ipv6: false,
                        supports_udp: true,
                    },
                ],
                schedule_hint: Default::default(),
            }],
            granted_entries: vec![],
            allow_direct_exit: true,
            transit_policy: AdminTransitPolicy {
                mode: TransitPolicyMode::Auto,
                pinned_entries: vec![],
                protocol_order: vec!["vless-reality".into(), "ss2022".into()],
                forbid_direct_udp: false,
                ..AdminTransitPolicy::default()
            },
            exit_transit_policies: Default::default(),
            user_vpn_token: token,
            credential_rev: 1,
            control_plane_hosts: vec![],
            transport_bypass_ips: vec![],
            mesh_subnet_cidrs: vec![],
            client_region_code: None,
        });

        let rules = Arc::new(RuleEngine::build(
            RouteMode::Rule,
            MESHHARBOR_EXIT_GROUP.into(),
            false,
            &[format!("DOMAIN,lp-failover.test,{MESHHARBOR_EXIT_GROUP}")],
            &[],
        ));
        let deps = LocalProxyDeps {
            fake_ip: FakeIpPool::new(64),
            policy_groups,
            runtime_cfg: Arc::new(RwLock::new(Arc::new(RoutingSnapshot::for_tun(
                Ipv6Policy::BlockOnV4Only,
                false,
                MESHHARBOR_EXIT_GROUP,
                None,
                rules,
                false,
            )))),
            stats: Arc::new(TunStats::default()),
        };
        let mixed = MixedProxyServer::start(
            LocalProxyConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                allow_lan: false,
                auth: None,
            },
            deps,
        )
        .await
        .unwrap();

        // VERY FIRST HTTP CONNECT fails over from dead VLESS-REALITY to live SS2022 seamlessly!
        let mut h = TcpStream::connect(mixed.local_addr).await.unwrap();
        let req = format!(
            "CONNECT lp-failover.test:{tcp_port} HTTP/1.1\r\nHost: lp-failover.test:{tcp_port}\r\n\r\n"
        );
        h.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = h.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        h.write_all(b"LP-FAILOVER-OK").await.unwrap();
        let mut echo = [0u8; 14];
        h.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"LP-FAILOVER-OK");

        mixed.stop();
        ss_srv.stop().await;
    }

    #[cfg(feature = "ingress-servers")]
    #[tokio::test]
    async fn smart_exit_bridge_enforces_rfc1929_auth_and_forwards_tcp_and_udp() {
        use crate::flow_proto::{NodeAuthTable, UserVpnGrant, now_unix_ms};
        use crate::ingress::flow_server::MeshFlowServer;
        use crate::ingress::{IngressNodeRole, IngressRouter};

        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((n, src)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], src).await;
            }
        });

        let token = [0x61u8; 32];
        let auth = NodeAuthTable::new();
        let mut allowed = std::collections::HashSet::new();
        allowed.insert("exit-bridge-1".to_string());
        auth.upsert_with_raw_token(
            &token,
            UserVpnGrant {
                user_id: "u-bridge".into(),
                credential_rev: 1,
                allowed_exit_ids: allowed,
                allow_direct_exit: true,
                expires_at_ms: now_unix_ms() + 60_000,
                vless_uuid: None,
                ss2022_user_psk: None,
                hy2_auth_token: None,
            },
        );
        let router = IngressRouter::with_loopback_egress(
            IngressNodeRole::Exit {
                node_id: "exit-bridge-1".into(),
            },
            Arc::new(NoopSocketBinder),
            vec![],
            true,
        );
        router.set_dns_override("bridge-echo.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mhvf_server =
            MeshFlowServer::start("127.0.0.1:0".parse().unwrap(), auth, router)
                .await
                .unwrap();

        let overlay = Arc::new(LocalTestOverlay {
            exits: Mutex::new(vec![ExitNodeCandidate {
                node_id: "exit-bridge-1".into(),
                name: "Bridge Exit 1".into(),
                overlay_ip: "127.0.0.1".into(),
                online: true,
                rtt_ms: Some(4),
            }]),
            flow_ep: Mutex::new(Some(mhvf_server.local_addr())),
            auth: Mutex::new(Some(MeshFlowClientAuth {
                user_token: token,
                cred_rev: 1,
            })),
        });

        let policy_groups = PolicyGroupManager::new(
            overlay,
            Arc::new(NoopSocketBinder),
            MemoryProfile::Desktop,
            vec![],
            vec![],
        );
        let stats = Arc::new(TunStats::default());
        let secret = "bridge-ephemeral-secret-42";
        let bridge = SmartExitBridgeServer::start(
            secret.to_string(),
            policy_groups,
            Arc::clone(&stats),
        )
        .await
        .unwrap();
        assert_eq!(bridge.local_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        // 1. Unauthenticated SOCKS5 (method 0x00 only) MUST be rejected with [0x05, 0xFF].
        {
            let mut s = TcpStream::connect(bridge.local_addr).await.unwrap();
            s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0xFF]);
        }

        // 2. RFC 1929 with wrong password MUST be rejected with [0x01, 0x01].
        {
            let mut s = TcpStream::connect(bridge.local_addr).await.unwrap();
            s.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            let mut auth_req = vec![0x01, b"exit-bridge-1".len() as u8];
            auth_req.extend_from_slice(b"exit-bridge-1");
            auth_req.push(b"wrong-secret".len() as u8);
            auth_req.extend_from_slice(b"wrong-secret");
            s.write_all(&auth_req).await.unwrap();
            let mut arep = [0u8; 2];
            s.read_exact(&mut arep).await.unwrap();
            assert_eq!(arep, [0x01, 0x01]);
        }

        // 3. Valid RFC 1929 auth -> TCP CONNECT routed strictly to `username` ("exit-bridge-1").
        {
            let mut s = TcpStream::connect(bridge.local_addr).await.unwrap();
            s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            let mut auth_req = vec![0x01, b"exit-bridge-1".len() as u8];
            auth_req.extend_from_slice(b"exit-bridge-1");
            auth_req.push(secret.len() as u8);
            auth_req.extend_from_slice(secret.as_bytes());
            s.write_all(&auth_req).await.unwrap();
            let mut arep = [0u8; 2];
            s.read_exact(&mut arep).await.unwrap();
            assert_eq!(arep, [0x01, 0x00]);

            let mut req = vec![0x05, 0x01, 0x00];
            TargetAddr::Domain("bridge-echo.test".into(), tcp_port)
                .encode_socks5(&mut req)
                .unwrap();
            s.write_all(&req).await.unwrap();
            let mut rep = [0u8; 10];
            s.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);

            s.write_all(b"BRIDGE-TCP-OK").await.unwrap();
            let mut echo = [0u8; 13];
            s.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"BRIDGE-TCP-OK");
        }

        // 4. Valid RFC 1929 auth -> UDP ASSOCIATE routed strictly to `username` ("exit-bridge-1").
        {
            let mut uctrl = TcpStream::connect(bridge.local_addr).await.unwrap();
            uctrl.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            uctrl.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            let mut auth_req = vec![0x01, b"exit-bridge-1".len() as u8];
            auth_req.extend_from_slice(b"exit-bridge-1");
            auth_req.push(secret.len() as u8);
            auth_req.extend_from_slice(secret.as_bytes());
            uctrl.write_all(&auth_req).await.unwrap();
            let mut arep = [0u8; 2];
            uctrl.read_exact(&mut arep).await.unwrap();
            assert_eq!(arep, [0x01, 0x00]);

            uctrl
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut urep = [0u8; 10];
            uctrl.read_exact(&mut urep).await.unwrap();
            assert_eq!(urep[1], 0x00);
            let relay_port = u16::from_be_bytes([urep[8], urep[9]]);
            let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);

            let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut pkt = vec![0x00, 0x00, 0x00];
            TargetAddr::Domain("bridge-echo.test".into(), udp_port)
                .encode_socks5(&mut pkt)
                .unwrap();
            pkt.extend_from_slice(b"BRIDGE-UDP-OK");
            cli_udp.send_to(&pkt, relay_addr).await.unwrap();

            let mut ubuf = [0u8; 512];
            let (un, _) =
                tokio::time::timeout(Duration::from_secs(3), cli_udp.recv_from(&mut ubuf))
                    .await
                    .unwrap()
                    .unwrap();
            let (_, hdr_len) = TargetAddr::decode_socks5(&ubuf[3..un]).unwrap();
            assert_eq!(&ubuf[3 + hdr_len..un], b"BRIDGE-UDP-OK");
        }

        assert!(stats.tx_bytes.load(Ordering::Relaxed) >= 26);
        assert!(stats.rx_bytes.load(Ordering::Relaxed) >= 26);

        bridge.stop_and_wait().await;
        mhvf_server.stop().await;
    }
}
