//! MeshHarbor WireGuard (`boringtun`) + DERP over WSS overlay engine implementing `OverlayBridge`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Packet as WgPacket, Tunn, TunnResult};
use boringtun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use futures::{SinkExt, StreamExt};
use ipnet::IpNet;
use meshharbor_remote_control::models::{OverlayRule, ProtocolKind};
use meshharbor_remote_control::signaling::{NetmapPeer, NetmapService, OverlayNetworkInfo};
use parking_lot::{Mutex, RwLock};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};
use url::Url;

use crate::config::{decode_wg_key, derive_wg_public_key, ensure_crypto_provider, http_to_ws_base};
use crate::error::{MobileError, Result};
use crate::overlay_netstack::{OverlayNetstack, OverlayTcpStream};
use crate::types::{ExitNodeCandidate, MemoryProfile, OverlayBridge, SharedSocketProtector};

/// MeshHarbor derived IPv6 ULA prefix: `fd72:6f6f:6d6c::/96` (`fd` + ASCII `"rooml"`).
const OVERLAY_ULA_HEXTETS: [u16; 6] = [0xfd72, 0x6f6f, 0x6d6c, 0, 0, 0];

/// Scratch buffer size for boringtun encapsulation/decapsulation (`mtu + WG overhead` headroom).
const WG_BUF_LEN: usize = 2048;

/// WireGuard persistent keepalive in seconds (only active while peer is awake).
const WG_KEEPALIVE_SECS: u16 = 25;

/// Idle duration without real tunnel TX/RX before an active peer returns to dormancy.
const PEER_DORMANT_IDLE_MS: u64 = 180_000;

/// DERP keepalive ping cadence (matches `agents/meshharbord/src/derp.rs`).
const DERP_KEEPALIVE: Duration = Duration::from_secs(25);

/// DERP receive-liveness deadline (3 keepalive periods + margin).
const DERP_RX_DEADLINE: Duration = Duration::from_secs(80);

/// Maximum outbound queue depth for DERP frames (drop on full; WG retransmits).
const DERP_OUTBOUND_CAP: usize = 256;

/// Maximum age for queued DERP frames before shedding stale load.
/// Kept generous enough for mobile cellular bursts (SFTP/SSH over 5G) while still
/// preventing unbounded stale-packet replay across long disconnects.
const DERP_QUEUE_MAX_AGE: Duration = Duration::from_millis(1500);

/// Maximum DERP reconnect backoff ceiling.
const DERP_BACKOFF_MAX: Duration = Duration::from_secs(10);

/// Maximum UDP outbound queue depth for direct/srflx packets.
const UDP_OUTBOUND_CAP: usize = 256;

/// Inbound decrypted IP packet callback: `(packet_bytes, ip_version)` where `ip_version` is 4 or 6.
pub type InboundPacketCb = Arc<dyn Fn(&[u8], u8) + Send + Sync>;

/// Derive MeshHarbor's overlay IPv6 ULA from an overlay IPv4 (`fd72:6f6f:6d6c::<v4>`).
pub fn derive_overlay_v6(v4: Ipv4Addr) -> Ipv6Addr {
    let o = v4.octets();
    let [a, b, c, d, e, f] = OVERLAY_ULA_HEXTETS;
    Ipv6Addr::new(
        a,
        b,
        c,
        d,
        e,
        f,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    )
}

/// Extract embedded IPv4 from a MeshHarbor overlay IPv6 ULA (`fd72:6f6f:6d6c::/96`).
pub fn embedded_v4_of_overlay_v6(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    if seg[..6] != OVERLAY_ULA_HEXTETS {
        return None;
    }
    let hi = seg[6].to_be_bytes();
    let lo = seg[7].to_be_bytes();
    Some(Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]))
}

/// Build (and cache) a shared pure-Rust `rustls` client configuration using `webpki-roots`.
pub fn build_rustls_client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        ensure_crypto_provider();
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

/// Fail-closed platform socket protection wrapper (`Android VpnService.protect` / iOS `IP_BOUND_IF`).
pub fn protect_socket(sock: &Socket, protector: &SharedSocketProtector) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if !protector.protect_fd(sock.as_raw_fd()) {
            return Err(MobileError::SocketProtectRefused);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (sock, protector);
    }
    Ok(())
}

/// Bind a non-blocking UDP socket protected via `SocketProtector::protect_fd` (fail-closed).
pub fn bind_protected_udp(protector: &SharedSocketProtector) -> Result<Arc<UdpSocket>> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    protect_socket(&sock, protector)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let tokio_udp = UdpSocket::from_std(std_udp)?;
    Ok(Arc::new(tokio_udp))
}

/// Connect a non-blocking TCP stream protected via `SocketProtector::protect_fd` BEFORE SYN (fail-closed).
pub async fn connect_protected_tcp(
    addr: SocketAddr,
    protector: &SharedSocketProtector,
) -> Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    protect_socket(&sock, protector)?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if is_in_progress(&e) => {}
        Err(e) => return Err(MobileError::Io(e)),
    }

    let std_tcp: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_tcp)?;
    stream.writable().await?;
    if let Some(err) = stream.take_error()? {
        return Err(MobileError::Io(err));
    }
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn is_in_progress(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    {
        if e.raw_os_error() == Some(libc::EINPROGRESS) {
            return true;
        }
    }
    false
}

/// Connect a WebSocket (`ws://` or `wss://`) over a fail-closed protected TCP socket.
pub async fn connect_protected_ws(
    url_str: &str,
    protector: &SharedSocketProtector,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>> {
    let parsed = Url::parse(url_str)?;
    let scheme = parsed.scheme();
    let use_tls = match scheme {
        "wss" => true,
        "ws" => false,
        other => {
            return Err(MobileError::InvalidArgument(format!(
                "unsupported WebSocket scheme '{other}'"
            )));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| MobileError::InvalidArgument("WebSocket URL missing host".into()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| MobileError::InvalidArgument("WebSocket URL missing port".into()))?;

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| MobileError::Network(format!("DNS resolve failed for {host}:{port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(MobileError::Network(format!(
            "DNS resolved no addresses for {host}:{port}"
        )));
    }

    let mut last_err: Option<MobileError> = None;
    let mut connected_tcp: Option<TcpStream> = None;
    for addr in addrs {
        match tokio::time::timeout(
            Duration::from_secs(10),
            connect_protected_tcp(addr, protector),
        )
        .await
        {
            Ok(Ok(stream)) => {
                connected_tcp = Some(stream);
                break;
            }
            Ok(Err(MobileError::SocketProtectRefused)) => {
                // Fail closed immediately when socket protection is refused!
                return Err(MobileError::SocketProtectRefused);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(MobileError::Timeout(format!(
                    "TCP connect timeout to {addr}"
                )));
            }
        }
    }

    let tcp = connected_tcp.ok_or_else(|| {
        last_err
            .unwrap_or_else(|| MobileError::Network(format!("failed connecting to {host}:{port}")))
    })?;

    let connector = if use_tls {
        Connector::Rustls(build_rustls_client_config())
    } else {
        Connector::Plain
    };

    let (ws, _resp) = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_tungstenite::client_async_tls_with_config(url_str, tcp, None, Some(connector)),
    )
    .await
    .map_err(|_| MobileError::Timeout("WebSocket TLS/upgrade timed out".into()))?
    .map_err(|e| MobileError::Network(format!("WebSocket handshake failed: {e}")))?;

    Ok(ws)
}

/// Live telemetry snapshot of the overlay engine.
#[derive(Debug, Clone, Default)]
pub struct OverlayTelemetry {
    pub self_overlay_ip: Option<String>,
    pub mesh_peers_online: usize,
    pub derp_connected: bool,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_error: Option<String>,
}

/// Pre-compiled ingress ACL rule so inbound packet filtering never reparses CIDR strings.
#[derive(Debug, Clone)]
struct CompiledIngressRule {
    expires_at_ms: Option<u64>,
    cidr: Option<IpNet>,
    proto: ProtocolKind,
    low_port: u16,
    high_port: u16,
}

fn compile_ingress_rules(rules: &Option<Vec<OverlayRule>>) -> Option<Vec<CompiledIngressRule>> {
    rules.as_ref().map(|list| {
        list.iter()
            .map(|r| CompiledIngressRule {
                expires_at_ms: r.expires_at_ms,
                cidr: r.cidr.trim().parse::<IpNet>().ok(),
                proto: r.proto,
                low_port: r.port_range.low,
                high_port: r.port_range.high,
            })
            .collect()
    })
}

/// Parsed peer entry inside the mobile overlay engine.
struct PeerEntry {
    node_id: String,
    name: String,
    overlay_ip: Ipv4Addr,
    wg_public_key: [u8; 32],
    #[allow(dead_code)]
    wg_public_key_b64: String,
    /// 24-bit boringtun peer index (`receiver_idx >> 8`), stable across metadata refreshes.
    tunn_index: u32,
    /// Shared across netmap updates so unchanged peers never construct throwaway `Tunn::new()`.
    tunn: Arc<Mutex<Tunn>>,
    direct_endpoints: Vec<SocketAddr>,
    active_direct: Arc<Mutex<Option<SocketAddr>>>,
    routes: Vec<IpNet>,
    /// True ONLY when `"0.0.0.0/0"` is explicitly present in `NetmapPeer.routes`.
    is_approved_exit: bool,
    reachable: bool,
    supports_derp: bool,
    supports_derp_floor: bool,
    force_derp_until: Option<Instant>,
    force_derp_url: Option<String>,
    /// Strictly preserves `None` (no ACL compiled) vs `Some(vec![])` (deny all) vs `Some(rules)`.
    ingress_rules: Option<Vec<OverlayRule>>,
    compiled_ingress_rules: Option<Vec<CompiledIngressRule>>,
    rtt_ms: Option<u32>,
    /// Monotonic ms since `OverlayEngine::started_at` (+1; 0 = never) of last authenticated RX
    /// over any carrier (direct UDP or DERP).
    last_rx_ms: Arc<AtomicU64>,
    /// Monotonic ms since `OverlayEngine::started_at` (+1; 0 = never) of last authenticated RX
    /// received over a direct UDP socket (`!from_derp`). Strictly separate from `last_rx_ms`
    /// so DERP replies never falsely mark an unproven/unreachable UDP endpoint as alive!
    last_direct_rx_ms: Arc<AtomicU64>,
    last_direct_rx_gen: Arc<AtomicU64>,
    /// Monotonic ms since `OverlayEngine::started_at` (+1; 0 = never) of last real TX/RX/handshake.
    last_activity_ms: Arc<AtomicU64>,
    /// True while peer is awake and registered in `OverlayEngine::active_peer_pks`.
    timer_active: Arc<AtomicBool>,
}

/// Parsed exposed service entry (never populated for temporary invite devices).
#[derive(Debug, Clone)]
struct ServiceEntry {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    vip_v4: Ipv4Addr,
    gateway_pubkeys: Vec<[u8; 32]>,
    gateway_node_ids: Vec<String>,
}

struct OverlayRoutingState {
    is_temporary: bool,
    self_ip: Option<Ipv4Addr>,
    self_name: Option<String>,
    magic_domain: Option<String>,
    overlay_cidrs: Vec<IpNet>,
    central_relay_denied: bool,
    applied_auth_revision: u64,
    /// Primary peer table keyed strictly by WireGuard pubkey (never IP).
    peers_by_pk: HashMap<[u8; 32], Arc<PeerEntry>>,
    /// O(1) inbound UDP dispatch index keyed by boringtun 24-bit peer index (`receiver_idx >> 8`).
    peers_by_tunn_idx: HashMap<u32, Arc<PeerEntry>>,
    /// O(1) inbound UDP endpoint cache (`active_direct` + `direct_endpoints` + roamed sockets).
    pk_by_endpoint: HashMap<SocketAddr, [u8; 32]>,
    /// Lookup indices derived from `peers_by_pk`.
    pk_by_node_id: HashMap<String, [u8; 32]>,
    pk_by_node_id_lower: HashMap<String, [u8; 32]>,
    pk_by_ip: HashMap<Ipv4Addr, [u8; 32]>,
    pk_by_name_lower: HashMap<String, [u8; 32]>,
    peer_ip_by_name: HashMap<String, Ipv4Addr>,
    /// Approved non-default subnet routes `(cidr, peer_pk)` sorted longest-prefix-first.
    subnet_routes: Vec<(IpNet, [u8; 32])>,
    /// Exposed org services (always empty for temporary invite devices).
    service_revision: u64,
    services_by_vip: HashMap<Ipv4Addr, ServiceEntry>,
    service_vip_by_name: HashMap<String, Ipv4Addr>,
}

impl Default for OverlayRoutingState {
    fn default() -> Self {
        Self {
            is_temporary: false,
            self_ip: None,
            self_name: None,
            magic_domain: None,
            overlay_cidrs: Vec::new(),
            central_relay_denied: false,
            applied_auth_revision: 0,
            peers_by_pk: HashMap::new(),
            peers_by_tunn_idx: HashMap::new(),
            pk_by_endpoint: HashMap::new(),
            pk_by_node_id: HashMap::new(),
            pk_by_node_id_lower: HashMap::new(),
            pk_by_ip: HashMap::new(),
            pk_by_name_lower: HashMap::new(),
            peer_ip_by_name: HashMap::new(),
            subnet_routes: Vec::new(),
            service_revision: 0,
            services_by_vip: HashMap::new(),
            service_vip_by_name: HashMap::new(),
        }
    }
}

impl OverlayRoutingState {
    fn rebuild_indices(&mut self) {
        self.peers_by_tunn_idx.clear();
        self.pk_by_endpoint.clear();
        self.pk_by_node_id.clear();
        self.pk_by_node_id_lower.clear();
        self.pk_by_ip.clear();
        self.pk_by_name_lower.clear();
        self.peer_ip_by_name.clear();
        self.subnet_routes.clear();

        if let (Some(name), Some(ip)) = (&self.self_name, self.self_ip) {
            let label = name.trim().to_ascii_lowercase();
            if !label.is_empty() {
                self.peer_ip_by_name.insert(label, ip);
            }
        }

        for (pk, peer) in &self.peers_by_pk {
            self.peers_by_tunn_idx
                .insert(peer.tunn_index, Arc::clone(peer));
            self.pk_by_node_id.insert(peer.node_id.clone(), *pk);
            self.pk_by_node_id_lower
                .insert(peer.node_id.to_ascii_lowercase(), *pk);
            self.pk_by_ip.insert(peer.overlay_ip, *pk);
            for sa in &peer.direct_endpoints {
                self.pk_by_endpoint.insert(*sa, *pk);
            }
            if let Some(active_sa) = *peer.active_direct.lock() {
                self.pk_by_endpoint.insert(active_sa, *pk);
            }
            let label = peer.name.trim().to_ascii_lowercase();
            if !label.is_empty() {
                self.peer_ip_by_name.insert(label.clone(), peer.overlay_ip);
                self.pk_by_name_lower.insert(label, *pk);
            }
            for net in &peer.routes {
                // Exclude default routes (/0) from subnet route table — exit nodes are explicitly selected.
                if net.prefix_len() > 0 {
                    self.subnet_routes.push((*net, *pk));
                }
            }
        }

        // Longest prefix first for deterministic subnet routing.
        self.subnet_routes
            .sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()));
    }
}

struct DerpSessionCreds {
    server_url: String,
    agent_token: String,
    tenant_id: String,
}

struct DerpTicket {
    ticket: String,
    exp_unix: u64,
}

/// Complete userspace WireGuard + DERP overlay engine for mobile (`Android` / `iOS`).
pub struct OverlayEngine {
    started_at: Instant,
    protector: SharedSocketProtector,
    local_key: RwLock<([u8; 32], [u8; 32])>,
    routing: RwLock<OverlayRoutingState>,
    /// Pubkeys of awake peers that require WireGuard timer ticks (empty -> timer loop parks!).
    active_peer_pks: Mutex<HashSet<[u8; 32]>>,
    timer_wake: Arc<Notify>,
    next_tunn_index: AtomicU32,
    udp_socket: RwLock<Option<(u64, Arc<UdpSocket>)>>,
    /// Monotonic socket generation incremented atomically under `udp_socket.write()` on every
    /// `rebind_network()` so a receive loop can never pair a new generation with an older socket.
    udp_gen: AtomicU64,
    udp_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    udp_rx: Mutex<Option<mpsc::Receiver<(SocketAddr, Vec<u8>)>>>,
    derp_tx: mpsc::Sender<(Instant, Vec<u8>)>,
    derp_rx: Mutex<Option<mpsc::Receiver<(Instant, Vec<u8>)>>>,
    regional_derp_tx: RwLock<Option<(String, mpsc::Sender<(Instant, Vec<u8>)>)>>,
    derp_creds: RwLock<Option<DerpSessionCreds>>,
    derp_ticket: RwLock<Option<DerpTicket>>,
    inbound_cb: RwLock<Option<InboundPacketCb>>,
    derp_connected: AtomicBool,
    low_power: AtomicBool,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    last_error: RwLock<Option<String>>,
    rebind_notify: Arc<Notify>,
    netmap_notify: Arc<Notify>,
    netmap_updated_cb: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    netstack: OnceLock<Arc<OverlayNetstack>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl OverlayEngine {
    /// Construct a new overlay engine with an initial ephemeral WG keypair (replaced via
    /// `set_identity` once an account profile is active).
    pub fn new(protector: SharedSocketProtector) -> Arc<Self> {
        Self::new_with_profile(protector, MemoryProfile::Android)
    }

    /// Construct a new overlay engine sized for `memory_profile` (enforcing iOS Jetsam
    /// ceilings on the in-process `smoltcp` netstack).
    pub fn new_with_profile(
        protector: SharedSocketProtector,
        memory_profile: MemoryProfile,
    ) -> Arc<Self> {
        let priv_bytes: [u8; 32] = rand::random();
        let pub_bytes = derive_wg_public_key(&priv_bytes);
        let (udp_tx, udp_rx) = mpsc::channel(UDP_OUTBOUND_CAP);
        let (derp_tx, derp_rx) = mpsc::channel(DERP_OUTBOUND_CAP);

        let engine = Arc::new(Self {
            started_at: Instant::now(),
            protector,
            local_key: RwLock::new((priv_bytes, pub_bytes)),
            routing: RwLock::new(OverlayRoutingState::default()),
            active_peer_pks: Mutex::new(HashSet::new()),
            timer_wake: Arc::new(Notify::new()),
            next_tunn_index: AtomicU32::new(1),
            udp_socket: RwLock::new(None),
            udp_gen: AtomicU64::new(1),
            udp_tx,
            udp_rx: Mutex::new(Some(udp_rx)),
            derp_tx,
            derp_rx: Mutex::new(Some(derp_rx)),
            regional_derp_tx: RwLock::new(None),
            derp_creds: RwLock::new(None),
            derp_ticket: RwLock::new(None),
            inbound_cb: RwLock::new(None),
            derp_connected: AtomicBool::new(false),
            low_power: AtomicBool::new(false),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_error: RwLock::new(None),
            rebind_notify: Arc::new(Notify::new()),
            netmap_notify: Arc::new(Notify::new()),
            netmap_updated_cb: RwLock::new(None),
            netstack: OnceLock::new(),
            tasks: Mutex::new(Vec::new()),
        });

        // Wire in-process userspace TCP stack (`smoltcp`) using a `Weak` reference so
        // there is zero reference cycle and 0-Hz idle cost until SSH/SFTP dials a peer.
        let weak_engine = Arc::downgrade(&engine);
        let netstack = OverlayNetstack::new_with_profile(
            Arc::new(move |ip_pkt: &[u8]| {
                weak_engine
                    .upgrade()
                    .is_some_and(|eng| eng.send_overlay_packet(ip_pkt, None))
            }),
            memory_profile,
        );
        let _ = engine.netstack.set(netstack);
        engine
    }

    /// Register a callback invoked whenever the overlay netmap/exit-node list changes
    /// (keeps `PolicyGroupManager` synchronized without side effects on status polls).
    pub fn set_netmap_updated_callback(&self, cb: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.netmap_updated_cb.write() = cb;
    }

    fn notify_netmap_updated(&self) {
        let cb = self.netmap_updated_cb.read().clone();
        if let Some(f) = cb {
            f();
        }
    }

    pub(crate) fn netstack(&self) -> &Arc<OverlayNetstack> {
        self.netstack
            .get()
            .expect("OverlayEngine::netstack initialized in new()")
    }

    /// Return the local node's assigned overlay IPv4 address (once netmap is loaded).
    pub fn self_overlay_ip(&self) -> Option<Ipv4Addr> {
        self.routing.read().self_ip
    }

    /// Return true if central DERP relay is currently connected and registered.
    pub fn is_derp_connected(&self) -> bool {
        self.derp_connected.load(Ordering::Relaxed)
    }

    /// Return true when `ip` lies inside well-known MeshHarbor overlay IP ranges
    /// (`100.64.0.0/10`, `fd72:6f6f:6d6c::/96`, or `fd7a:115c:a1e0::/48`) — even
    /// BEFORE the first netmap has arrived (e.g. on-demand SSH with VPN OFF).
    pub fn is_likely_mesh_overlay_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                o[0] == 100 && (o[1] & 0xc0) == 64
            }
            IpAddr::V6(v6) => {
                if embedded_v4_of_overlay_v6(v6).is_some() {
                    return true;
                }
                let seg = v6.segments();
                seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
            }
        }
    }

    /// True once `self_ip` is assigned AND the netmap has a peer/service/subnet route to `dst_ip`.
    pub fn has_route_to(&self, dst_ip: IpAddr) -> bool {
        self.routing.read().self_ip.is_some() && self.route_outbound_peer(dst_ip, None).is_some()
    }

    /// Wait up to `timeout` for netmap delivery assigning `self_ip` and a route to `dst_ip`.
    pub async fn wait_until_ready_for(&self, dst_ip: IpAddr, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Register notification BEFORE checking state so no concurrent `apply_netmap` wakes are missed.
            let notified = self.netmap_notify.notified();
            if self.has_route_to(dst_ip) {
                return true;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return self.has_route_to(dst_ip);
            }
        }
    }

    /// Wait briefly for either central DERP or a direct UDP candidate to become ready
    /// before emitting the first userspace TCP SYN (avoids burning the initial SYN before
    /// on-demand DERP TLS handshake completes).
    pub async fn wait_transport_ready(&self, dst_ip: IpAddr, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.netmap_notify.notified();
            let has_derp = self.is_derp_connected();
            let now_ms = self.now_ms();
            let cur_udp_gen = self.udp_gen.load(Ordering::Acquire);
            let has_direct_udp = self.udp_socket.read().is_some()
                && self.route_outbound_peer(dst_ip, None).is_some_and(|p| {
                    let last_direct = p.last_direct_rx_ms.load(Ordering::Relaxed);
                    let direct_gen = p.last_direct_rx_gen.load(Ordering::Acquire);
                    direct_gen == cur_udp_gen
                        && last_direct != 0
                        && now_ms.saturating_sub(last_direct) < 45_000
                        && p.active_direct.lock().is_some()
                });
            if has_derp || has_direct_udp {
                return;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return;
            }
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// Dial a TCP stream directly through the in-process `smoltcp` userspace stack
    /// over BoringTun WireGuard + direct UDP / DERP relay (works with VPN OFF or ON).
    pub async fn connect_tcp(&self, dst: SocketAddr, timeout: Duration) -> Result<OverlayTcpStream> {
        self.netstack()
            .connect(dst, timeout)
            .await
            .map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut => MobileError::Timeout(e.to_string()),
                _ => MobileError::Io(e),
            })
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        (self.started_at.elapsed().as_millis() as u64).saturating_add(1)
    }

    fn alloc_tunn_index(&self) -> u32 {
        loop {
            let idx = self.next_tunn_index.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
            if idx != 0 {
                return idx;
            }
        }
    }

    /// Wake a dormant peer's WireGuard timer and refresh its data-activity timestamp.
    fn mark_peer_active(&self, peer: &PeerEntry) {
        let now = self.now_ms();
        peer.last_activity_ms.store(now, Ordering::SeqCst);
        if !peer.timer_active.load(Ordering::SeqCst) {
            let mut active = self.active_peer_pks.lock();
            peer.timer_active.store(true, Ordering::SeqCst);
            active.insert(peer.wg_public_key);
            drop(active);
            self.timer_wake.notify_one();
        }
    }

    /// Set the active account's WireGuard private key and temporary-invite status.
    /// Resets existing peers if the local key changes.
    pub fn set_identity(&self, wg_private_key: [u8; 32], is_temporary: bool) {
        let pub_bytes = derive_wg_public_key(&wg_private_key);
        let key_changed = {
            let mut key_guard = self.local_key.write();
            let changed = key_guard.0 != wg_private_key;
            *key_guard = (wg_private_key, pub_bytes);
            changed
        };
        let mut routing = self.routing.write();
        routing.is_temporary = is_temporary;
        if is_temporary {
            // Invariant: temporary invite devices NEVER have service maps.
            routing.services_by_vip.clear();
            routing.service_vip_by_name.clear();
            routing.service_revision = 0;
        }
        if key_changed {
            routing.peers_by_pk.clear();
            routing.rebuild_indices();
            self.active_peer_pks.lock().clear();
        }
    }

    /// Return the local node's Curve25519 public key (32 raw bytes).
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.local_key.read().1
    }

    /// Return the local node's Curve25519 public key encoded in standard base64.
    pub fn public_key_b64(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(self.public_key_bytes())
    }

    /// Register callback invoked whenever WireGuard decrypts an inbound IP packet for TUN.
    pub fn set_inbound_packet_cb(&self, cb: Option<InboundPacketCb>) {
        *self.inbound_cb.write() = cb;
    }

    /// Configure credentials for the central `/derp` WebSocket and spawn UDP/DERP/timer workers.
    pub fn start_transport(
        self: &Arc<Self>,
        server_url: String,
        agent_token: String,
        tenant_id: String,
    ) {
        *self.derp_creds.write() = Some(DerpSessionCreds {
            server_url,
            agent_token,
            tenant_id,
        });

        let mut tasks = self.tasks.lock();
        if !tasks.is_empty() {
            // Re-attempt UDP bind if previous socket was cleared/unavailable.
            if self.udp_socket.read().is_none()
                && let Ok(sock) = bind_protected_udp(&self.protector)
            {
                let mut guard = self.udp_socket.write();
                let sock_gen = self.udp_gen.load(Ordering::Acquire);
                *guard = Some((sock_gen, sock));
            }
            // Already running: just wake rebind so updated credentials take effect immediately.
            self.rebind_notify.notify_waiters();
            return;
        }

        // Bind initial protected UDP socket (best-effort; DERP floor still connects if UDP blocked).
        match bind_protected_udp(&self.protector) {
            Ok(sock) => {
                let mut guard = self.udp_socket.write();
                let sock_gen = self.udp_gen.load(Ordering::Acquire);
                *guard = Some((sock_gen, sock));
            }
            Err(e) => {
                warn!(%e, "overlay: initial protected UDP bind failed; relying on DERP floor");
                *self.last_error.write() = Some(e.to_string());
            }
        }

        // Spawn UDP send/recv pump.
        if let Some(udp_rx) = self.udp_rx.lock().take() {
            let engine = Arc::clone(self);
            tasks.push(tokio::spawn(async move {
                engine.run_udp_loop(udp_rx).await;
            }));
        }

        // Spawn central DERP WSS loop.
        if let Some(derp_rx) = self.derp_rx.lock().take() {
            let engine = Arc::clone(self);
            tasks.push(tokio::spawn(async move {
                engine.run_central_derp_loop(derp_rx).await;
            }));
        }

        // Spawn WireGuard timer tick task (handshake retries & keepalives).
        {
            let engine = Arc::clone(self);
            tasks.push(tokio::spawn(async move {
                engine.run_timer_loop().await;
            }));
        }
    }

    /// Clear peer & service state on disconnect/sign-out while keeping background task channels usable.
    pub fn reset_netmap(&self) {
        let mut routing = self.routing.write();
        routing.self_ip = None;
        routing.self_name = None;
        routing.magic_domain = None;
        routing.overlay_cidrs.clear();
        routing.applied_auth_revision = 0;
        routing.peers_by_pk.clear();
        routing.services_by_vip.clear();
        routing.service_vip_by_name.clear();
        routing.service_revision = 0;
        routing.rebuild_indices();
        self.active_peer_pks.lock().clear();
        self.derp_connected.store(false, Ordering::Relaxed);
        drop(routing);
        self.netstack().reset();
        self.notify_netmap_updated();
    }

    /// Clear DERP credentials and disconnect active DERP loop (e.g. sign-out).
    pub fn clear_credentials(&self) {
        *self.derp_creds.write() = None;
        *self.derp_ticket.write() = None;
        *self.regional_derp_tx.write() = None;
        self.reset_netmap();
        self.rebind_notify.notify_waiters();
    }

    /// Trigger immediate socket rebind & DERP reconnect on network transition (Wi-Fi <-> 5G)
    /// and adjust background probe cadence for battery saver (`low_power`).
    pub async fn rebind_network(&self, low_power: bool) {
        self.low_power.store(low_power, Ordering::Relaxed);
        let next_sock = match bind_protected_udp(&self.protector) {
            Ok(sock) => {
                info!(low_power, "overlay: rebound protected UDP socket");
                Some(sock)
            }
            Err(e) => {
                warn!(%e, "overlay: UDP rebind failed (fail-closed); keeping DERP floor");
                None
            }
        };
        // Atomically advance generation AND replace the socket under `udp_socket.write()` so
        // `run_udp_loop` can never pair the new generation with the superseded socket.
        {
            let mut guard = self.udp_socket.write();
            let new_gen = self.udp_gen.fetch_add(1, Ordering::AcqRel) + 1;
            *guard = next_sock.map(|s| (new_gen, s));
        }
        // Clear proven direct-UDP liveness across peers so DERP floor activates immediately
        // during Wi-Fi <-> 5G handovers instead of black-holing until the 45s timer expires.
        {
            let routing = self.routing.read();
            for peer in routing.peers_by_pk.values() {
                peer.last_direct_rx_ms.store(0, Ordering::Relaxed);
                peer.last_direct_rx_gen.store(0, Ordering::Release);
            }
        }
        self.rebind_notify.notify_waiters();
    }

    /// Apply an authoritative full `rc:overlay.netmap`.
    pub fn apply_netmap(
        &self,
        self_ip: &str,
        network: &OverlayNetworkInfo,
        peers: &[NetmapPeer],
    ) -> Result<()> {
        let parsed_self: Ipv4Addr = self_ip.trim().parse().map_err(|e| {
            MobileError::Protocol(format!("invalid self_ip '{self_ip}' in netmap: {e}"))
        })?;

        let mut cidrs = Vec::new();
        if let Ok(c) = network.cidr.trim().parse::<IpNet>() {
            cidrs.push(c);
        }
        for raw in &network.cidrs {
            if let Ok(c) = raw.trim().parse::<IpNet>()
                && !cidrs.contains(&c)
            {
                cidrs.push(c);
            }
        }

        let local_priv = self.local_key.read().0;
        let mut routing = self.routing.write();
        routing.self_ip = Some(parsed_self);
        routing.self_name = network.self_name.clone();
        routing.magic_domain = network
            .magic_domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        routing.overlay_cidrs = cidrs;
        routing.central_relay_denied = network.central_relay_denied;
        if network.auth_revision > routing.applied_auth_revision {
            routing.applied_auth_revision = network.auth_revision;
        }

        // Preserve live Tunn state for peers whose pubkey did not change; teardown removed pubkeys.
        let mut next_peers: HashMap<[u8; 32], Arc<PeerEntry>> = HashMap::with_capacity(peers.len());
        for p in peers {
            if let Some(entry) = self.build_or_update_peer(p, &local_priv, &routing.peers_by_pk) {
                next_peers.insert(entry.wg_public_key, entry);
            }
        }
        routing.peers_by_pk = next_peers;
        routing.rebuild_indices();
        self.active_peer_pks
            .lock()
            .retain(|pk| routing.peers_by_pk.contains_key(pk));
        drop(routing);
        self.netstack().set_self_ip(Some(parsed_self));
        self.netmap_notify.notify_waiters();
        self.notify_netmap_updated();
        *self.last_error.write() = None;
        Ok(())
    }

    /// Apply an incremental `rc:overlay.netmap_delta` (monotonic `auth_revision` fenced,
    /// teardown keyed by pubkey).
    pub fn apply_netmap_delta(
        &self,
        auth_revision: u64,
        upserts: &[NetmapPeer],
        removes: &[String],
    ) {
        let local_priv = self.local_key.read().0;
        let mut routing = self.routing.write();
        if auth_revision > 0 && auth_revision < routing.applied_auth_revision {
            debug!(
                auth_revision,
                applied = routing.applied_auth_revision,
                "overlay: ignoring stale netmap_delta"
            );
            return;
        }
        if auth_revision > routing.applied_auth_revision {
            routing.applied_auth_revision = auth_revision;
        }

        // Remove peers by node_id -> pubkey (teardown keyed by pubkey, never IP).
        for rem_id in removes {
            if let Some(pk) = routing.pk_by_node_id.get(rem_id).copied() {
                routing.peers_by_pk.remove(&pk);
            }
        }

        // Apply upserts (if a node rotated its WG key, remove its old pubkey entry first).
        for p in upserts {
            let node_hex = p.node_id.to_hex();
            if let Ok(new_pk) = decode_wg_key(&p.wg_public_key) {
                if let Some(old_pk) = routing.pk_by_node_id.get(&node_hex).copied()
                    && old_pk != new_pk
                {
                    routing.peers_by_pk.remove(&old_pk);
                }
                if let Some(entry) = self.build_or_update_peer(p, &local_priv, &routing.peers_by_pk)
                {
                    routing.peers_by_pk.insert(entry.wg_public_key, entry);
                }
            }
        }

        routing.rebuild_indices();
        self.active_peer_pks
            .lock()
            .retain(|pk| routing.peers_by_pk.contains_key(pk));
        drop(routing);
        self.netmap_notify.notify_waiters();
        self.notify_netmap_updated();
    }

    fn build_or_update_peer(
        &self,
        p: &NetmapPeer,
        local_priv: &[u8; 32],
        existing_by_pk: &HashMap<[u8; 32], Arc<PeerEntry>>,
    ) -> Option<Arc<PeerEntry>> {
        let pk = decode_wg_key(&p.wg_public_key).ok()?;
        let overlay_ip: Ipv4Addr = p.overlay_ip.trim().parse().ok()?;
        let node_id = p.node_id.to_hex();

        let mut direct_endpoints = Vec::new();
        let mut seen = HashSet::new();
        for raw in p
            .lan_endpoints
            .iter()
            .chain(p.srflx_endpoints.iter())
            .chain(p.endpoints.iter())
        {
            if let Ok(sa) = raw.trim().parse::<SocketAddr>()
                && seen.insert(sa)
            {
                direct_endpoints.push(sa);
            }
        }

        let mut routes = Vec::new();
        let mut is_approved_exit = false;
        for raw in &p.routes {
            let trimmed = raw.trim();
            if trimmed == "0.0.0.0/0" {
                is_approved_exit = true;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                routes.push(net);
            }
        }
        let compiled_ingress_rules = compile_ingress_rules(&p.ingress_rules);

        // Reuse live `Arc<Mutex<Tunn>>` + index + dormancy state when pubkey is unchanged
        // (zero throwaway `Tunn::new()` / DH key derivation under the routing write lock!).
        if let Some(prev) = existing_by_pk.get(&pk) {
            {
                let mut active = prev.active_direct.lock();
                if active.is_none() {
                    *active = direct_endpoints
                        .iter()
                        .copied()
                        .find(SocketAddr::is_ipv4)
                        .or_else(|| direct_endpoints.first().copied());
                }
            }
            return Some(Arc::new(PeerEntry {
                node_id,
                name: p.name.clone(),
                overlay_ip,
                wg_public_key: pk,
                wg_public_key_b64: p.wg_public_key.clone(),
                tunn_index: prev.tunn_index,
                tunn: Arc::clone(&prev.tunn),
                direct_endpoints,
                active_direct: Arc::clone(&prev.active_direct),
                routes,
                is_approved_exit,
                reachable: p.reachable,
                supports_derp: p.supports_derp,
                supports_derp_floor: p.supports_derp_floor,
                force_derp_until: prev.force_derp_until,
                force_derp_url: prev.force_derp_url.clone(),
                // Strictly preserve `None` vs `Some([])` vs `Some(rules)`.
                ingress_rules: p.ingress_rules.clone(),
                compiled_ingress_rules,
                rtt_ms: prev.rtt_ms,
                last_rx_ms: Arc::clone(&prev.last_rx_ms),
                last_direct_rx_ms: Arc::clone(&prev.last_direct_rx_ms),
                last_direct_rx_gen: Arc::clone(&prev.last_direct_rx_gen),
                last_activity_ms: Arc::clone(&prev.last_activity_ms),
                timer_active: Arc::clone(&prev.timer_active),
            }));
        }

        let tunn_index = self.alloc_tunn_index();
        let tunn = Tunn::new(
            WgStaticSecret::from(*local_priv),
            WgPublicKey::from(pk),
            None,
            Some(WG_KEEPALIVE_SECS),
            tunn_index,
            None,
        );
        let initial_direct = direct_endpoints
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .or_else(|| direct_endpoints.first().copied());

        Some(Arc::new(PeerEntry {
            node_id,
            name: p.name.clone(),
            overlay_ip,
            wg_public_key: pk,
            wg_public_key_b64: p.wg_public_key.clone(),
            tunn_index,
            tunn: Arc::new(Mutex::new(tunn)),
            direct_endpoints,
            active_direct: Arc::new(Mutex::new(initial_direct)),
            routes,
            is_approved_exit,
            reachable: p.reachable,
            supports_derp: p.supports_derp,
            supports_derp_floor: p.supports_derp_floor,
            force_derp_until: None,
            force_derp_url: None,
            // Strictly preserve `None` vs `Some([])` vs `Some(rules)`.
            ingress_rules: p.ingress_rules.clone(),
            compiled_ingress_rules,
            rtt_ms: None,
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            last_direct_rx_ms: Arc::new(AtomicU64::new(0)),
            last_direct_rx_gen: Arc::new(AtomicU64::new(0)),
            last_activity_ms: Arc::new(AtomicU64::new(0)),
            timer_active: Arc::new(AtomicBool::new(false)),
        }))
    }

    /// Apply authoritative `rc:overlay.service_map`.
    /// NEVER synthesizes or stores service maps for temporary invite devices!
    pub fn apply_service_map(&self, revision: u64, services: &[NetmapService]) {
        let mut routing = self.routing.write();
        if routing.is_temporary {
            routing.services_by_vip.clear();
            routing.service_vip_by_name.clear();
            routing.service_revision = 0;
            return;
        }
        if revision > 0 && revision < routing.service_revision {
            return;
        }
        routing.service_revision = revision;
        routing.services_by_vip.clear();
        routing.service_vip_by_name.clear();

        for svc in services {
            let Ok(vip_v4) = svc.vip_v4.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            let mut gateway_pubkeys = Vec::new();
            let mut gateway_node_ids = Vec::new();
            for ep in &svc.endpoints {
                if !ep.enabled {
                    continue;
                }
                if let Ok(pk) = decode_wg_key(&ep.gateway_wg_public_key) {
                    gateway_pubkeys.push(pk);
                    gateway_node_ids.push(ep.gateway_node_id.to_hex());
                }
            }
            let name_lower = svc.name.trim().to_ascii_lowercase();
            if !name_lower.is_empty() {
                routing
                    .service_vip_by_name
                    .insert(name_lower.clone(), vip_v4);
            }
            routing.services_by_vip.insert(
                vip_v4,
                ServiceEntry {
                    name: name_lower,
                    vip_v4,
                    gateway_pubkeys,
                    gateway_node_ids,
                },
            );
        }
        drop(routing);
        self.netmap_notify.notify_waiters();
        self.notify_netmap_updated();
    }

    /// Cache a regional DERP admission ticket (`rc:relay.derp_ticket`).
    pub fn set_derp_ticket(&self, ticket: String, exp_unix: u64) {
        *self.derp_ticket.write() = Some(DerpTicket { ticket, exp_unix });
    }

    /// Apply a server `rc:overlay.force_derp` pin for a peer.
    pub fn apply_force_derp(
        self: &Arc<Self>,
        peer_node_id: &str,
        ttl_ms: u64,
        derp_url: Option<String>,
    ) {
        let deadline = Instant::now() + Duration::from_millis(ttl_ms.clamp(1_000, 3_600_000));

        {
            let mut routing = self.routing.write();
            if let Some(pk) = routing.pk_by_node_id.get(peer_node_id).copied()
                && let Some(prev) = routing.peers_by_pk.get(&pk).cloned()
            {
                let updated = Arc::new(PeerEntry {
                    node_id: prev.node_id.clone(),
                    name: prev.name.clone(),
                    overlay_ip: prev.overlay_ip,
                    wg_public_key: prev.wg_public_key,
                    wg_public_key_b64: prev.wg_public_key_b64.clone(),
                    tunn_index: prev.tunn_index,
                    tunn: Arc::clone(&prev.tunn),
                    direct_endpoints: prev.direct_endpoints.clone(),
                    active_direct: Arc::clone(&prev.active_direct),
                    routes: prev.routes.clone(),
                    is_approved_exit: prev.is_approved_exit,
                    reachable: prev.reachable,
                    supports_derp: prev.supports_derp,
                    supports_derp_floor: prev.supports_derp_floor,
                    force_derp_until: Some(deadline),
                    force_derp_url: derp_url.clone(),
                    ingress_rules: prev.ingress_rules.clone(),
                    compiled_ingress_rules: prev.compiled_ingress_rules.clone(),
                    rtt_ms: prev.rtt_ms,
                    last_rx_ms: Arc::clone(&prev.last_rx_ms),
                    last_direct_rx_ms: Arc::clone(&prev.last_direct_rx_ms),
                last_direct_rx_gen: Arc::clone(&prev.last_direct_rx_gen),
                    last_activity_ms: Arc::clone(&prev.last_activity_ms),
                    timer_active: Arc::clone(&prev.timer_active),
                });
                routing
                    .peers_by_tunn_idx
                    .insert(updated.tunn_index, Arc::clone(&updated));
                routing.peers_by_pk.insert(pk, updated);
            }
        }

        if let Some(url) = derp_url {
            self.ensure_regional_derp_task(url);
        }
    }

    fn ensure_regional_derp_task(self: &Arc<Self>, derp_url: String) {
        {
            let guard = self.regional_derp_tx.read();
            if let Some((ref current, _)) = *guard
                && current == &derp_url
            {
                return;
            }
        }
        let (tx, rx) = mpsc::channel(DERP_OUTBOUND_CAP);
        *self.regional_derp_tx.write() = Some((derp_url.clone(), tx));
        let engine = Arc::clone(self);
        let handle = tokio::spawn(async move {
            engine.run_regional_derp_loop(derp_url, rx).await;
        });
        self.tasks.lock().push(handle);
    }

    /// Snapshot live overlay telemetry for UI status cards.
    pub fn telemetry_snapshot(&self) -> OverlayTelemetry {
        let routing = self.routing.read();
        OverlayTelemetry {
            self_overlay_ip: routing.self_ip.map(|ip| ip.to_string()),
            mesh_peers_online: routing.peers_by_pk.values().filter(|p| p.reachable).count(),
            derp_connected: self.derp_connected.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            last_error: self.last_error.read().clone(),
        }
    }

    /// Record a control-plane or overlay error string for UI diagnostics.
    pub fn set_last_error(&self, err: Option<String>) {
        *self.last_error.write() = err;
    }

    /// Expose a peer's compiled `ingress_rules` (`None` vs `Some([])` vs `Some(...)`) for inspection/tests.
    pub fn peer_ingress_rules(&self, node_id: &str) -> Option<Option<Vec<OverlayRule>>> {
        let routing = self.routing.read();
        let pk = routing.pk_by_node_id.get(node_id)?;
        routing.peers_by_pk.get(pk).map(|p| p.ingress_rules.clone())
    }

    /// Select target peer for an outbound L3 packet following strict routing precedence:
    /// 1. Peer `/32` exact match
    /// 2. Service VIP gateway (permanent org nodes only)
    /// 3. Approved non-default subnet route (longest prefix match)
    /// 4. Approved Exit Node (ONLY when `exit_node_selector` is `Some(...)`; FAIL CLOSED if revoked/offline!)
    fn route_outbound_peer(
        &self,
        dst_ip: IpAddr,
        exit_node_selector: Option<&str>,
    ) -> Option<Arc<PeerEntry>> {
        let routing = self.routing.read();

        let effective_v4 = match dst_ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => embedded_v4_of_overlay_v6(v6),
        };

        // 1. Peer /32 exact match.
        if let Some(v4) = effective_v4
            && let Some(pk) = routing.pk_by_ip.get(&v4)
            && let Some(peer) = routing.peers_by_pk.get(pk)
        {
            return Some(Arc::clone(peer));
        }

        // 2. Service VIP gateway (never present for temporary invite devices).
        if !routing.is_temporary
            && let Some(v4) = effective_v4
            && let Some(svc) = routing.services_by_vip.get(&v4)
        {
            // Prefer first reachable gateway peer by pubkey, then by node_id.
            for pk in &svc.gateway_pubkeys {
                if let Some(peer) = routing.peers_by_pk.get(pk)
                    && peer.reachable
                {
                    return Some(Arc::clone(peer));
                }
            }
            for nid in &svc.gateway_node_ids {
                if let Some(pk) = routing.pk_by_node_id.get(nid)
                    && let Some(peer) = routing.peers_by_pk.get(pk)
                    && peer.reachable
                {
                    return Some(Arc::clone(peer));
                }
            }
            // Fallback to first known gateway even if reachability flag is warming up.
            for pk in &svc.gateway_pubkeys {
                if let Some(peer) = routing.peers_by_pk.get(pk) {
                    return Some(Arc::clone(peer));
                }
            }
            return None;
        }

        // 3. Approved non-default subnet route (longest-prefix-first).
        for (cidr, pk) in &routing.subnet_routes {
            if cidr.contains(&dst_ip)
                && let Some(peer) = routing.peers_by_pk.get(pk)
            {
                return Some(Arc::clone(peer));
            }
        }

        // 4. Approved Exit Node (O(1) lookup; fail closed if unapproved, revoked, or offline).
        if let Some(sel) = exit_node_selector.map(str::trim).filter(|s| !s.is_empty()) {
            let pk = routing
                .pk_by_node_id
                .get(sel)
                .copied()
                .or_else(|| {
                    sel.parse::<Ipv4Addr>()
                        .ok()
                        .and_then(|ip| routing.pk_by_ip.get(&ip).copied())
                })
                .or_else(|| routing.pk_by_name_lower.get(sel).copied())
                .or_else(|| {
                    let sel_lower = sel.to_ascii_lowercase();
                    routing
                        .pk_by_node_id_lower
                        .get(&sel_lower)
                        .or_else(|| routing.pk_by_name_lower.get(&sel_lower))
                        .copied()
                });
            return match pk.and_then(|k| routing.peers_by_pk.get(&k)) {
                Some(peer) if peer.is_approved_exit && peer.reachable => Some(Arc::clone(peer)),
                _ => None, // FAIL CLOSED: revoked, unapproved, offline, or missing exit node!
            };
        }

        None
    }

    fn dispatch_wg_ciphertext(&self, peer: &PeerEntry, wg_pkt: &[u8]) -> bool {
        let now = Instant::now();
        let forced_derp = peer.force_derp_until.is_some_and(|until| now < until);

        // If force_derp points to a regional relay and it is wired, use regional DERP.
        if forced_derp
            && let Some(ref url) = peer.force_derp_url
            && let Some((ref active_url, ref tx)) = *self.regional_derp_tx.read()
            && active_url == url
        {
            return enqueue_derp_frame(tx, &peer.wg_public_key, wg_pkt);
        }

        let mut sent_any = false;

        // Try direct UDP if not forced onto DERP and we have a candidate IPv4 address + bound socket.
        // Reserve channel capacity BEFORE copying ciphertext to avoid wasted allocs under backpressure.
        if !forced_derp
            && self.udp_socket.read().is_some()
            && let Some(direct_dst) = *peer.active_direct.lock()
            && direct_dst.is_ipv4()
            && let Ok(permit) = self.udp_tx.try_reserve()
        {
            permit.send((direct_dst, wg_pkt.to_vec()));
            sent_any = true;
        }

        // Always send over DERP floor if forced, no direct endpoint yet, or peer hasn't completed
        // recent *direct UDP* RX on the current socket generation (make-before-break floor
        // guarantees zero dark windows on NAT/CGNAT and across Wi-Fi <-> 5G handovers!).
        let cur_udp_gen = self.udp_gen.load(Ordering::Acquire);
        let last_direct_rx = peer.last_direct_rx_ms.load(Ordering::Relaxed);
        let direct_gen = peer.last_direct_rx_gen.load(Ordering::Acquire);
        let direct_recently_alive = direct_gen == cur_udp_gen
            && last_direct_rx != 0
            && self.now_ms().saturating_sub(last_direct_rx) < 45_000;
        let need_derp = forced_derp
            || !sent_any
            || (!direct_recently_alive && (peer.supports_derp || peer.supports_derp_floor));

        if need_derp && (peer.supports_derp || peer.supports_derp_floor || !sent_any) {
            if enqueue_derp_frame(&self.derp_tx, &peer.wg_public_key, wg_pkt) {
                sent_any = true;
            }
        }

        sent_any
    }

    fn handle_inbound_wg_packet(
        &self,
        peer: &PeerEntry,
        src_addr: Option<SocketAddr>,
        datagram: &[u8],
        from_derp: bool,
    ) -> bool {
        let sock_gen = if from_derp {
            None
        } else {
            Some(self.udp_gen.load(Ordering::Acquire))
        };
        self.handle_inbound_wg_packet_with_gen(peer, src_addr, datagram, from_derp, sock_gen)
    }

    fn handle_inbound_wg_packet_with_gen(
        &self,
        peer: &PeerEntry,
        src_addr: Option<SocketAddr>,
        datagram: &[u8],
        from_derp: bool,
        sock_gen: Option<u64>,
    ) -> bool {
        let mut out_buf = [0u8; WG_BUF_LEN];
        let out_base = out_buf.as_ptr() as usize;
        let mut to_send: Vec<Vec<u8>> = Vec::new();
        let mut decrypted: Option<(usize, usize, u8)> = None;

        {
            let mut tunn = peer.tunn.lock();
            match tunn.decapsulate(src_addr.map(|s| s.ip()), datagram, &mut out_buf) {
                TunnResult::Done => {}
                TunnResult::Err(e) => {
                    debug!(node = %peer.node_id, ?e, "overlay: wg decapsulate rejected packet");
                    return false;
                }
                TunnResult::WriteToNetwork(resp) => {
                    to_send.push(resp.to_vec());
                    // Flush any queued packets after handshake response completes!
                    loop {
                        match tunn.decapsulate(None, &[], &mut out_buf) {
                            TunnResult::WriteToNetwork(queued) => {
                                to_send.push(queued.to_vec());
                            }
                            _ => break,
                        }
                    }
                }
                TunnResult::WriteToTunnelV4(pkt, _) => {
                    let off = pkt.as_ptr() as usize - out_base;
                    decrypted = Some((off, pkt.len(), 4));
                }
                TunnResult::WriteToTunnelV6(pkt, _) => {
                    let off = pkt.as_ptr() as usize - out_base;
                    decrypted = Some((off, pkt.len(), 6));
                }
            }
        }

        // Authenticated WG packet received: update liveness & roam direct endpoint if from UDP.
        let now_ms = self.now_ms();
        peer.last_rx_ms.store(now_ms, Ordering::Relaxed);
        if !from_derp
            && let Some(rx_gen) = sock_gen
            && rx_gen == self.udp_gen.load(Ordering::Acquire)
        {
            let prev_gen = peer.last_direct_rx_gen.swap(rx_gen, Ordering::AcqRel);
            let prev_ms = peer.last_direct_rx_ms.swap(now_ms, Ordering::Relaxed);
            if prev_ms == 0 || prev_gen != rx_gen {
                // Wake any `wait_transport_ready` waiters immediately once direct UDP proves live.
                self.netmap_notify.notify_waiters();
            }
        }
        if decrypted.is_some() || !to_send.is_empty() {
            self.mark_peer_active(peer);
        }

        if !from_derp && let Some(sa) = src_addr {
            let roamed = {
                let mut active = peer.active_direct.lock();
                if *active != Some(sa) {
                    let prev = *active;
                    *active = Some(sa);
                    Some(prev)
                } else {
                    None
                }
            };
            if let Some(prev_opt) = roamed {
                let mut routing = self.routing.write();
                if let Some(prev_sa) = prev_opt
                    && routing.pk_by_endpoint.get(&prev_sa) == Some(&peer.wg_public_key)
                {
                    routing.pk_by_endpoint.remove(&prev_sa);
                }
                routing.pk_by_endpoint.insert(sa, peer.wg_public_key);
            }
        }

        for resp in to_send {
            if from_derp {
                let _ = enqueue_derp_frame(&self.derp_tx, &peer.wg_public_key, &resp);
            } else if let Some(sa) = src_addr {
                let _ = self.udp_tx.try_send((sa, resp));
            } else {
                self.dispatch_wg_ciphertext(peer, &resp);
            }
        }

        if let Some((off, len, ver)) = decrypted {
            let pkt = &out_buf[off..off + len];
            // Stateful return traffic for in-process userspace TCP connections we originated
            // (SSH/SFTP) is intercepted by exact 3-tuple before ingress ACL checks and before
            // the OS TUN device (preventing bogus kernel TCP RSTs when VPN is ON and working
            // cleanly under unidirectional `ingress_rules: Some([])`).
            if self.netstack().try_deliver_inbound(pkt) {
                self.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                return true;
            }
            if !compiled_ingress_rules_permit(&peer.compiled_ingress_rules, pkt) {
                debug!(
                    node = %peer.node_id,
                    len = pkt.len(),
                    "overlay: dropped inbound packet due to compiled ingress_rules"
                );
                return true;
            }
            self.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
            let cb = self.inbound_cb.read().clone();
            if let Some(ref f) = cb {
                f(pkt, ver);
            }
        }

        true
    }

    /// O(1) inbound UDP WireGuard packet dispatch using boringtun 24-bit `receiver_idx >> 8`,
    /// endpoint cache, and anonymous Noise static-key lookup for unknown/roamed `HandshakeInit`.
    #[cfg(test)]
    fn dispatch_inbound_udp(&self, from: SocketAddr, datagram: &[u8]) -> bool {
        let cur_gen = self.udp_gen.load(Ordering::Acquire);
        self.dispatch_inbound_udp_gen(from, datagram, cur_gen)
    }

    fn dispatch_inbound_udp_gen(&self, from: SocketAddr, datagram: &[u8], sock_gen: u64) -> bool {
        let Ok(parsed) = Tunn::parse_incoming_packet(datagram) else {
            return false;
        };
        match parsed {
            WgPacket::PacketData(p) => {
                let peer_idx = p.receiver_idx >> 8;
                let peer = self
                    .routing
                    .read()
                    .peers_by_tunn_idx
                    .get(&peer_idx)
                    .cloned();
                peer.is_some_and(|p| {
                    self.handle_inbound_wg_packet_with_gen(
                        &p,
                        Some(from),
                        datagram,
                        false,
                        Some(sock_gen),
                    )
                })
            }
            WgPacket::HandshakeResponse(p) => {
                let peer_idx = p.receiver_idx >> 8;
                let peer = self
                    .routing
                    .read()
                    .peers_by_tunn_idx
                    .get(&peer_idx)
                    .cloned();
                peer.is_some_and(|p| {
                    self.handle_inbound_wg_packet_with_gen(
                        &p,
                        Some(from),
                        datagram,
                        false,
                        Some(sock_gen),
                    )
                })
            }
            WgPacket::PacketCookieReply(p) => {
                let peer_idx = p.receiver_idx >> 8;
                let peer = self
                    .routing
                    .read()
                    .peers_by_tunn_idx
                    .get(&peer_idx)
                    .cloned();
                peer.is_some_and(|p| {
                    self.handle_inbound_wg_packet_with_gen(
                        &p,
                        Some(from),
                        datagram,
                        false,
                        Some(sock_gen),
                    )
                })
            }
            WgPacket::HandshakeInit(init) => {
                // Fast path 1: O(1) SocketAddr endpoint cache hit.
                let cached_peer = {
                    let routing = self.routing.read();
                    routing
                        .pk_by_endpoint
                        .get(&from)
                        .and_then(|pk| routing.peers_by_pk.get(pk))
                        .cloned()
                };
                if let Some(peer) = cached_peer
                    && self.handle_inbound_wg_packet_with_gen(
                        &peer,
                        Some(from),
                        datagram,
                        false,
                        Some(sock_gen),
                    )
                {
                    return true;
                }
                // Fast path 2: O(1) Noise static-key decryption for unknown/roamed UDP endpoint.
                let (local_priv, local_pub) = *self.local_key.read();
                let Ok(half) = boringtun::noise::handshake::parse_handshake_anon(
                    &WgStaticSecret::from(local_priv),
                    &WgPublicKey::from(local_pub),
                    &init,
                ) else {
                    return false;
                };
                let peer = self
                    .routing
                    .read()
                    .peers_by_pk
                    .get(&half.peer_static_public)
                    .cloned();
                peer.is_some_and(|p| {
                    self.handle_inbound_wg_packet_with_gen(
                        &p,
                        Some(from),
                        datagram,
                        false,
                        Some(sock_gen),
                    )
                })
            }
        }
    }

    async fn run_udp_loop(self: Arc<Self>, mut udp_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>) {
        let mut recv_buf = [0u8; WG_BUF_LEN];
        loop {
            // Read the atomically-paired `(sock_gen, sock)` tuple under `udp_socket.read()` so
            // any packet drained from an older socket carries that socket's exact generation.
            let Some((sock_gen, sock)) = self.udp_socket.read().clone() else {
                tokio::select! {
                    _ = self.rebind_notify.notified() => continue,
                    out = udp_rx.recv() => {
                        if out.is_none() { return; }
                    }
                }
                continue;
            };

            tokio::select! {
                _ = self.rebind_notify.notified() => {
                    continue;
                }
                out = udp_rx.recv() => {
                    let Some((dst, pkt)) = out else {
                        return;
                    };
                    if let Err(e) = sock.send_to(&pkt, dst).await {
                        debug!(%dst, %e, "overlay: UDP send_to failed");
                    }
                }
                res = sock.recv_from(&mut recv_buf) => {
                    match res {
                        Ok((n, from)) if n > 0 => {
                            self.dispatch_inbound_udp_gen(from, &recv_buf[..n], sock_gen);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            debug!(%e, "overlay: UDP recv_from error; waiting for rebind");
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                    }
                }
            }
        }
    }

    async fn run_central_derp_loop(
        self: Arc<Self>,
        mut outbound_rx: mpsc::Receiver<(Instant, Vec<u8>)>,
    ) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let creds = {
                let g = self.derp_creds.read();
                g.as_ref().map(|c| {
                    (
                        c.server_url.clone(),
                        c.agent_token.clone(),
                        c.tenant_id.clone(),
                    )
                })
            };
            let central_denied = self.routing.read().central_relay_denied;

            let Some((server_url, agent_token, tenant_id)) = creds else {
                self.derp_connected.store(false, Ordering::Relaxed);
                tokio::select! {
                    _ = self.rebind_notify.notified() => continue,
                    msg = outbound_rx.recv() => {
                        if msg.is_none() { return; }
                    }
                }
                continue;
            };

            if central_denied {
                self.derp_connected.store(false, Ordering::Relaxed);
                tokio::select! {
                    _ = self.rebind_notify.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => continue,
                }
            }

            let Ok(ws_base) = http_to_ws_base(&server_url) else {
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            };
            let derp_url = format!(
                "{ws_base}/derp?token={}&role=agent&tid={}",
                urlencoding::encode(&agent_token),
                urlencoding::encode(&tenant_id)
            );

            let connected = self
                .drive_derp_connection("central", &derp_url, true, &mut outbound_rx)
                .await;
            self.derp_connected.store(false, Ordering::Relaxed);

            if connected {
                backoff = Duration::from_secs(1);
            } else {
                tokio::select! {
                    _ = self.rebind_notify.notified() => {
                        backoff = Duration::from_secs(1);
                    }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(DERP_BACKOFF_MAX);
                    }
                }
            }
        }
    }

    async fn run_regional_derp_loop(
        self: Arc<Self>,
        base_url: String,
        mut outbound_rx: mpsc::Receiver<(Instant, Vec<u8>)>,
    ) {
        let mut backoff = Duration::from_secs(1);
        loop {
            // Stop if this regional DERP URL has been superseded.
            let still_active = self
                .regional_derp_tx
                .read()
                .as_ref()
                .is_some_and(|(u, _)| u == &base_url);
            if !still_active {
                return;
            }

            let ticket_and_tid = {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let t = self
                    .derp_ticket
                    .read()
                    .as_ref()
                    .filter(|t| t.exp_unix > now_unix + 30)
                    .map(|t| t.ticket.clone());
                let tid = self.derp_creds.read().as_ref().map(|c| c.tenant_id.clone());
                t.zip(tid)
            };

            let Some((ticket, tenant_id)) = ticket_and_tid else {
                tokio::select! {
                    _ = self.rebind_notify.notified() => continue,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                }
            };

            let sep = if base_url.contains('?') { '&' } else { '?' };
            let url = format!(
                "{base_url}{sep}ticket={}&tid={}",
                urlencoding::encode(&ticket),
                urlencoding::encode(&tenant_id)
            );

            let connected = self
                .drive_derp_connection("regional", &url, false, &mut outbound_rx)
                .await;
            if connected {
                backoff = Duration::from_secs(1);
            } else {
                tokio::select! {
                    _ = self.rebind_notify.notified() => backoff = Duration::from_secs(1),
                    _ = tokio::time::sleep(backoff) => backoff = (backoff * 2).min(DERP_BACKOFF_MAX),
                }
            }
        }
    }

    /// Connect and pump one DERP WebSocket session (32-byte pubkey registration, 25s ping, 80s RX deadline).
    async fn drive_derp_connection(
        &self,
        label: &str,
        url: &str,
        is_central: bool,
        outbound_rx: &mut mpsc::Receiver<(Instant, Vec<u8>)>,
    ) -> bool {
        let ws = match connect_protected_ws(url, &self.protector).await {
            Ok(ws) => ws,
            Err(e) => {
                debug!(label, %e, "overlay derp: connect failed");
                *self.last_error.write() = Some(format!("DERP connect: {e}"));
                return false;
            }
        };

        let (mut ws_tx, mut ws_rx) = ws.split();
        let reg_frame = self.public_key_bytes().to_vec();
        if let Err(e) = ws_tx.send(Message::Binary(reg_frame.into())).await {
            warn!(label, %e, "overlay derp: registration frame send failed");
            return false;
        }

        if is_central {
            self.derp_connected.store(true, Ordering::Relaxed);
            self.netmap_notify.notify_waiters();
        }
        info!(label, "overlay derp: connected + registered 32B pubkey");

        let mut keepalive = tokio::time::interval(DERP_KEEPALIVE);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await; // consume immediate first tick
        let mut last_rx = Instant::now();

        loop {
            tokio::select! {
                _ = self.rebind_notify.notified() => {
                    info!(label, "overlay derp: network rebind requested — reconnecting");
                    break;
                }
                _ = keepalive.tick() => {
                    let silent = last_rx.elapsed();
                    if silent > DERP_RX_DEADLINE {
                        warn!(label, silent_s = silent.as_secs(), "overlay derp: RX deadline exceeded (80s); reconnecting");
                        break;
                    }
                    // Suppress redundant WS ping when recent inbound traffic already proved liveness.
                    if silent >= Duration::from_secs(15) {
                        if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                            warn!(label, "overlay derp: keepalive ping failed; reconnecting");
                            break;
                        }
                    }
                }
                out = outbound_rx.recv() => {
                    let Some((queued_at, frame)) = out else {
                        break;
                    };
                    if queued_at.elapsed() > DERP_QUEUE_MAX_AGE {
                        continue; // shed stale WireGuard frame
                    }
                    if ws_tx.send(Message::Binary(frame.into())).await.is_err() {
                        warn!(label, "overlay derp: outbound frame write failed");
                        break;
                    }
                }
                inbound = ws_rx.next() => {
                    match inbound {
                        Some(Ok(Message::Binary(bytes))) => {
                            last_rx = Instant::now();
                            if bytes.len() > 32 {
                                let Ok(src_pk) = <[u8; 32]>::try_from(&bytes[..32]) else {
                                    continue;
                                };
                                let payload = &bytes[32..];
                                let peer = self.routing.read().peers_by_pk.get(&src_pk).cloned();
                                if let Some(peer) = peer {
                                    self.handle_inbound_wg_packet(&peer, None, payload, true);
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            last_rx = Instant::now();
                            let _ = ws_tx.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Text(_))) => {
                            last_rx = Instant::now();
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                            info!(label, "overlay derp: socket closed; reconnecting");
                            break;
                        }
                        Some(Ok(Message::Frame(_))) => {
                            last_rx = Instant::now();
                        }
                    }
                }
            }
        }

        true
    }

    async fn run_timer_loop(self: Arc<Self>) {
        let mut dst = [0u8; WG_BUF_LEN];
        let dst_base = dst.as_ptr() as usize;
        let mut active_peers: Vec<Arc<PeerEntry>> = Vec::new();
        loop {
            active_peers.clear();
            {
                // Enforce global lock order `routing -> active_peer_pks` matching
                // `apply_netmap` / `apply_netmap_delta` / `reset_for_account_switch`.
                let routing = self.routing.read();
                let mut active_pks = self.active_peer_pks.lock();
                if !active_pks.is_empty() {
                    active_pks.retain(|pk| {
                        if let Some(peer) = routing.peers_by_pk.get(pk) {
                            active_peers.push(Arc::clone(peer));
                            true
                        } else {
                            false
                        }
                    });
                }
            }

            // Park completely when no peer is awake (0 Hz idle CPU & 0 background keepalives!).
            if active_peers.is_empty() {
                self.timer_wake.notified().await;
                continue;
            }

            let interval = if self.low_power.load(Ordering::Relaxed) {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(250)
            };
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = self.rebind_notify.notified() => {}
            }

            let now_ms = self.now_ms();
            for peer in &active_peers {
                let mut pkt_slice: Option<(usize, usize)> = None;
                {
                    let mut tunn = peer.tunn.lock();
                    let last_act = peer.last_activity_ms.load(Ordering::SeqCst);
                    let idle_expired = last_act == 0
                        || now_ms.saturating_sub(last_act) >= PEER_DORMANT_IDLE_MS;

                    if idle_expired && !tunn.has_queued_packets() {
                        // Dekker-ordered retirement so concurrent `mark_peer_active` is never lost.
                        let mut active_set = self.active_peer_pks.lock();
                        peer.timer_active.store(false, Ordering::SeqCst);
                        let fresh_act = peer.last_activity_ms.load(Ordering::SeqCst);
                        if fresh_act != 0
                            && now_ms.saturating_sub(fresh_act) < PEER_DORMANT_IDLE_MS
                        {
                            peer.timer_active.store(true, Ordering::SeqCst);
                        } else {
                            active_set.remove(&peer.wg_public_key);
                            tunn.reset_sessions_preserving_replay_and_psk();
                            continue;
                        }
                    }

                    match tunn.update_timers(&mut dst) {
                        TunnResult::WriteToNetwork(pkt) => {
                            let off = pkt.as_ptr() as usize - dst_base;
                            pkt_slice = Some((off, pkt.len()));
                        }
                        TunnResult::Err(WireGuardError::ConnectionExpired)
                            if !tunn.has_queued_packets() =>
                        {
                            let mut active_set = self.active_peer_pks.lock();
                            peer.timer_active.store(false, Ordering::SeqCst);
                            let fresh_act = peer.last_activity_ms.load(Ordering::SeqCst);
                            if fresh_act > last_act {
                                peer.timer_active.store(true, Ordering::SeqCst);
                            } else {
                                active_set.remove(&peer.wg_public_key);
                                tunn.reset_sessions_preserving_replay_and_psk();
                            }
                        }
                        _ => {}
                    }
                }
                if let Some((off, len)) = pkt_slice {
                    self.dispatch_wg_ciphertext(peer, &dst[off..off + len]);
                }
            }
        }
    }
}

impl OverlayBridge for OverlayEngine {
    fn send_overlay_packet(&self, packet: &[u8], exit_node_selector: Option<&str>) -> bool {
        let Some(dst_ip) = packet_dst_ip(packet) else {
            return false;
        };
        let Some(peer) = self.route_outbound_peer(dst_ip, exit_node_selector) else {
            return false;
        };

        let mut dst = [0u8; WG_BUF_LEN];
        let dst_base = dst.as_ptr() as usize;
        if packet.len() + 64 > dst.len() {
            return false;
        }

        // Wake dormant peer timer BEFORE locking `tunn` so timer retirement never races this TX.
        self.mark_peer_active(&peer);

        let wg_slice = {
            let mut tunn = peer.tunn.lock();
            match tunn.encapsulate(packet, &mut dst) {
                TunnResult::WriteToNetwork(wg_pkt) => {
                    let off = wg_pkt.as_ptr() as usize - dst_base;
                    Some((off, wg_pkt.len()))
                }
                TunnResult::Done => {
                    // Accepted into boringtun's internal packet queue while handshake completes.
                    self.tx_bytes
                        .fetch_add(packet.len() as u64, Ordering::Relaxed);
                    return true;
                }
                TunnResult::Err(_) => return false,
                _ => return false,
            }
        };

        if let Some((off, len)) = wg_slice {
            self.tx_bytes
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
            self.dispatch_wg_ciphertext(&peer, &dst[off..off + len])
        } else {
            false
        }
    }

    fn resolve_mesh_dns(&self, fqdn: &str) -> Option<IpAddr> {
        let qname = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        if qname.is_empty() {
            return None;
        }
        let routing = self.routing.read();

        // 1. `<peer>.<magic_domain>` or `<svc>.svc.<magic_domain>`
        if let Some(ref domain) = routing.magic_domain {
            let suffix = format!(".{domain}");
            if let Some(label) = qname.strip_suffix(&suffix).filter(|s| !s.is_empty()) {
                if let Some(svc_name) = label
                    .strip_suffix(".svc")
                    .filter(|s| !s.is_empty() && !s.contains('.'))
                {
                    if routing.is_temporary {
                        return None;
                    }
                    return routing
                        .service_vip_by_name
                        .get(svc_name)
                        .copied()
                        .map(IpAddr::V4);
                }
                return routing.peer_ip_by_name.get(label).copied().map(IpAddr::V4);
            }
        }

        // 2. `<svc>.svc` (local short service zone)
        if let Some(svc_name) = qname
            .strip_suffix(".svc")
            .filter(|s| !s.is_empty() && !s.contains('.'))
        {
            if routing.is_temporary {
                return None;
            }
            return routing
                .service_vip_by_name
                .get(svc_name)
                .copied()
                .map(IpAddr::V4);
        }

        // 3. Bare single label: peer first (precedence on collision), then service VIP.
        if !qname.contains('.') {
            if let Some(ip) = routing.peer_ip_by_name.get(&qname).copied() {
                return Some(IpAddr::V4(ip));
            }
            if !routing.is_temporary
                && let Some(vip) = routing.service_vip_by_name.get(&qname).copied()
            {
                return Some(IpAddr::V4(vip));
            }
        }

        None
    }

    fn is_overlay_or_service_ip(&self, ip: IpAddr) -> bool {
        let routing = self.routing.read();
        let check_v4 = |v4: Ipv4Addr| -> bool {
            if routing.self_ip == Some(v4) {
                return true;
            }
            if routing.pk_by_ip.contains_key(&v4) {
                return true;
            }
            if !routing.is_temporary && routing.services_by_vip.contains_key(&v4) {
                return true;
            }
            let addr = IpAddr::V4(v4);
            if routing.overlay_cidrs.iter().any(|c| c.contains(&addr)) {
                return true;
            }
            routing
                .subnet_routes
                .iter()
                .any(|(cidr, _)| cidr.contains(&addr))
        };

        match ip {
            IpAddr::V4(v4) => check_v4(v4),
            IpAddr::V6(v6) => {
                if let Some(embedded) = embedded_v4_of_overlay_v6(v6)
                    && check_v4(embedded)
                {
                    return true;
                }
                routing
                    .subnet_routes
                    .iter()
                    .any(|(cidr, _)| cidr.contains(&ip))
            }
        }
    }

    fn list_approved_exit_nodes(&self) -> Vec<ExitNodeCandidate> {
        let routing = self.routing.read();
        let mut out: Vec<ExitNodeCandidate> = routing
            .peers_by_pk
            .values()
            .filter(|p| p.is_approved_exit)
            .map(|p| ExitNodeCandidate {
                node_id: p.node_id.clone(),
                name: p.name.clone(),
                overlay_ip: p.overlay_ip.to_string(),
                online: p.reachable,
                rtt_ms: p.rtt_ms,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.node_id.cmp(&b.node_id)));
        out
    }
}

fn enqueue_derp_frame(
    tx: &mpsc::Sender<(Instant, Vec<u8>)>,
    dst_pubkey: &[u8; 32],
    wg_pkt: &[u8],
) -> bool {
    let Ok(permit) = tx.try_reserve() else {
        return false;
    };
    let mut frame = Vec::with_capacity(32 + wg_pkt.len());
    frame.extend_from_slice(dst_pubkey);
    frame.extend_from_slice(wg_pkt);
    permit.send((Instant::now(), frame));
    true
}

/// Extract destination IP from a raw IPv4 or IPv6 L3 packet.
pub fn packet_dst_ip(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let raw: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(raw)))
        }
        _ => None,
    }
}

fn compiled_ingress_rules_permit(
    rules: &Option<Vec<CompiledIngressRule>>,
    packet: &[u8],
) -> bool {
    let Some(rules) = rules else {
        return true;
    };
    if rules.is_empty() {
        return false;
    }
    let Some(dst_ip) = packet_dst_ip(packet) else {
        return false;
    };
    let Some((proto, dst_port)) = parse_l4_proto_and_port(packet) else {
        return false;
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    for rule in rules {
        if let Some(exp_ms) = rule.expires_at_ms
            && now_ms >= exp_ms
        {
            continue;
        }
        let Some(cidr) = rule.cidr else {
            continue;
        };
        if !cidr.contains(&dst_ip) {
            continue;
        }
        let proto_ok = match rule.proto {
            ProtocolKind::Any => true,
            ProtocolKind::Tcp => proto == 6,
            ProtocolKind::Udp => proto == 17,
        };
        if !proto_ok {
            continue;
        }
        let narrows_ports = rule.low_port > 1 || rule.high_port < u16::MAX;
        let port_ok = match dst_port {
            Some(p) => p >= rule.low_port && p <= rule.high_port,
            None => !narrows_ports,
        };
        if port_ok {
            return true;
        }
    }
    false
}

/// Evaluate server-compiled `NetmapPeer.ingress_rules` preserving `None` vs `Some([])` semantics:
/// - `None`: no policy compiled (`acl_mode = off` or legacy server) -> PERMIT.
/// - `Some([])`: ACL compiled and granted this peer nothing -> DENY.
/// - `Some(rules)`: PERMIT iff at least one rule matches dst CIDR, protocol, and port range.
pub fn ingress_rules_permit(rules: &Option<Vec<OverlayRule>>, packet: &[u8]) -> bool {
    let Some(rules) = rules else {
        return true;
    };
    if rules.is_empty() {
        return false;
    }
    let Some(dst_ip) = packet_dst_ip(packet) else {
        return false;
    };
    let Some((proto, dst_port)) = parse_l4_proto_and_port(packet) else {
        return false;
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    for rule in rules {
        // Enforce absolute invitation deadline (`supports_invite_deadlines: true`).
        if let Some(exp_ms) = rule.expires_at_ms
            && now_ms >= exp_ms
        {
            continue;
        }
        let cidr_ok = rule
            .cidr
            .trim()
            .parse::<IpNet>()
            .map(|n| n.contains(&dst_ip))
            .unwrap_or(false);
        if !cidr_ok {
            continue;
        }
        let proto_ok = match rule.proto {
            ProtocolKind::Any => true,
            ProtocolKind::Tcp => proto == 6,
            ProtocolKind::Udp => proto == 17,
        };
        if !proto_ok {
            continue;
        }
        let narrows_ports = rule.port_range.low > 1 || rule.port_range.high < u16::MAX;
        let port_ok = match dst_port {
            Some(p) => p >= rule.port_range.low && p <= rule.port_range.high,
            None => !narrows_ports,
        };
        if port_ok {
            return true;
        }
    }
    false
}

fn parse_l4_proto_and_port(packet: &[u8]) -> Option<(u8, Option<u16>)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let proto = packet[9];
            let frag_off = (((packet[6] & 0x1f) as u16) << 8) | packet[7] as u16;
            let dst_port =
                if frag_off == 0 && (proto == 6 || proto == 17) && packet.len() >= ihl + 4 {
                    Some(u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]))
                } else {
                    None
                };
            Some((proto, dst_port))
        }
        6 if packet.len() >= 40 => {
            let proto = packet[6];
            let dst_port = if (proto == 6 || proto == 17) && packet.len() >= 44 {
                Some(u16::from_be_bytes([packet[42], packet[43]]))
            } else {
                None
            };
            Some((proto, dst_port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{NoopProtector, SocketProtector};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use meshharbor_id::ObjectId;
    use meshharbor_remote_control::models::PortRange;
    use meshharbor_remote_control::signaling::{NetmapServiceEndpoint, ServiceProto};

    struct DenyProtector;
    impl SocketProtector for DenyProtector {
        fn protect_fd(&self, _fd: i32) -> bool {
            false
        }
    }

    fn make_ipv4_tcp_packet(src: [u8; 4], dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // v4, IHL=5 (20 bytes)
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    fn make_peer(
        name: &str,
        ip: &str,
        routes: Vec<&str>,
        reachable: bool,
        ingress_rules: Option<Vec<OverlayRule>>,
    ) -> (NetmapPeer, [u8; 32]) {
        let priv_key: [u8; 32] = rand::random();
        let pub_key = derive_wg_public_key(&priv_key);
        let peer: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": ip,
            "name": name,
            "wg_public_key": BASE64.encode(pub_key),
            "reachable": reachable,
            "supports_derp": true,
            "supports_derp_floor": true,
            "routes": routes,
            "ingress_rules": ingress_rules,
        }))
        .unwrap();
        (peer, pub_key)
    }

    fn make_network(magic_domain: &str) -> OverlayNetworkInfo {
        serde_json::from_value(serde_json::json!({
            "cidr": "100.64.0.0/16",
            "cidrs": ["100.64.0.0/16"],
            "mtu": 1280,
            "magic_domain": magic_domain,
            "self_name": "pixel9",
            "auth_revision": 1
        }))
        .unwrap()
    }

    #[test]
    fn fail_closed_socket_protector_refuses_udp_bind() {
        let protector: SharedSocketProtector = Arc::new(DenyProtector);
        let err = bind_protected_udp(&protector).unwrap_err();
        assert!(matches!(err, MobileError::SocketProtectRefused));
    }

    #[test]
    fn split_dns_exit_nodes_and_fail_closed_exit_routing() {
        let engine = OverlayEngine::new(Arc::new(NoopProtector));
        let (peer_box, _) = make_peer("workstation", "100.64.0.2", vec![], true, None);
        let (peer_exit, _) = make_peer("hk-exit", "100.64.0.3", vec!["0.0.0.0/0"], true, None);
        let (peer_offline_exit, _) =
            make_peer("dead-exit", "100.64.0.4", vec!["0.0.0.0/0"], false, None);
        let (peer_gw, gw_pk) = make_peer("gw", "100.64.0.5", vec![], true, None);

        let net = make_network("acme.meshharbor.net");
        engine
            .apply_netmap(
                "100.64.0.10",
                &net,
                &[
                    peer_box.clone(),
                    peer_exit.clone(),
                    peer_offline_exit.clone(),
                    peer_gw.clone(),
                ],
            )
            .unwrap();

        let svc = NetmapService {
            service_id: ObjectId::new(),
            name: "grafana".into(),
            vip_v4: "100.64.250.1".into(),
            listen_port: 3000,
            proto: ServiceProto::Tcp,
            endpoints: vec![NetmapServiceEndpoint {
                gateway_node_id: peer_gw.node_id,
                gateway_wg_public_key: BASE64.encode(gw_pk),
                gateway_overlay_ip: "100.64.0.5".into(),
                target: None,
                enabled: true,
            }],
            allowed_source_ips: vec![],
            revision: 1,
        };
        engine.apply_service_map(1, &[svc]);

        // Split-DNS resolution checks.
        assert_eq!(
            engine.resolve_mesh_dns("workstation.acme.meshharbor.net"),
            Some("100.64.0.2".parse().unwrap())
        );
        assert_eq!(
            engine.resolve_mesh_dns("pixel9.acme.meshharbor.net"),
            Some("100.64.0.10".parse().unwrap())
        );
        assert_eq!(
            engine.resolve_mesh_dns("grafana.svc.acme.meshharbor.net"),
            Some("100.64.250.1".parse().unwrap())
        );
        assert_eq!(
            engine.resolve_mesh_dns("grafana.svc"),
            Some("100.64.250.1".parse().unwrap())
        );
        assert_eq!(
            engine.resolve_mesh_dns("workstation"),
            Some("100.64.0.2".parse().unwrap())
        );
        assert_eq!(
            engine.resolve_mesh_dns("grafana"),
            Some("100.64.250.1".parse().unwrap())
        );

        // Overlay & service IP checks (including derived IPv6 ULA).
        assert!(engine.is_overlay_or_service_ip("100.64.0.2".parse().unwrap()));
        assert!(engine.is_overlay_or_service_ip("100.64.250.1".parse().unwrap()));
        assert!(
            engine.is_overlay_or_service_ip(IpAddr::V6(derive_overlay_v6(
                "100.64.0.2".parse().unwrap()
            )))
        );
        assert!(!engine.is_overlay_or_service_ip("8.8.8.8".parse().unwrap()));

        // Only peers with "0.0.0.0/0" in `routes` are listed as approved exit nodes.
        let exits = engine.list_approved_exit_nodes();
        assert_eq!(exits.len(), 2);
        assert!(exits.iter().any(|e| e.name == "hk-exit" && e.online));
        assert!(exits.iter().any(|e| e.name == "dead-exit" && !e.online));
        assert!(!exits.iter().any(|e| e.name == "workstation"));

        // Internet packet routing via approved online exit node succeeds (enqueues WG handshake).
        let internet_pkt = make_ipv4_tcp_packet([100, 64, 0, 10], [1, 1, 1, 1], 443);
        assert!(engine.send_overlay_packet(&internet_pkt, Some("hk-exit")));

        // Fail-closed: selecting an unapproved peer or offline exit node returns false!
        assert!(!engine.send_overlay_packet(&internet_pkt, Some("workstation")));
        assert!(!engine.send_overlay_packet(&internet_pkt, Some("dead-exit")));
        assert!(!engine.send_overlay_packet(&internet_pkt, Some("nonexistent")));

        // Service VIP packet routes through gateway peer.
        let svc_pkt = make_ipv4_tcp_packet([100, 64, 0, 10], [100, 64, 250, 1], 3000);
        assert!(engine.send_overlay_packet(&svc_pkt, None));

        // Temporary invite devices must NEVER hold service maps.
        engine.set_identity(rand::random(), true);
        assert_eq!(engine.resolve_mesh_dns("grafana.svc"), None);
    }

    #[test]
    fn ingress_rules_preserves_none_vs_some_empty_semantics() {
        let pkt_ssh = make_ipv4_tcp_packet([100, 64, 0, 2], [100, 64, 0, 10], 22);
        let pkt_http = make_ipv4_tcp_packet([100, 64, 0, 2], [100, 64, 0, 10], 80);

        // `None` = no policy compiled -> permit.
        assert!(ingress_rules_permit(&None, &pkt_ssh));
        // `Some([])` = ACL compiled and denied all -> DENY!
        assert!(!ingress_rules_permit(&Some(vec![]), &pkt_ssh));

        // Explicit allow on :22 permits :22 and denies :80.
        let rules = Some(vec![OverlayRule {
            expires_at_ms: None,
            cidr: "100.64.0.0/16".into(),
            proto: ProtocolKind::Tcp,
            port_range: PortRange { low: 22, high: 22 },
        }]);
        assert!(ingress_rules_permit(&rules, &pkt_ssh));
        assert!(!ingress_rules_permit(&rules, &pkt_http));

        // Expired invite deadline must be denied fail-closed (`supports_invite_deadlines`).
        let expired_rules = Some(vec![OverlayRule {
            expires_at_ms: Some(1),
            cidr: "100.64.0.0/16".into(),
            proto: ProtocolKind::Tcp,
            port_range: PortRange { low: 22, high: 22 },
        }]);
        assert!(!ingress_rules_permit(&expired_rules, &pkt_ssh));
    }

    #[test]
    fn netmap_preserves_none_vs_some_empty_ingress_rules_per_peer() {
        let engine = OverlayEngine::new(Arc::new(NoopProtector));
        let (p_none, _) = make_peer("open-peer", "100.64.0.2", vec![], true, None);
        let (p_deny, _) = make_peer("deny-peer", "100.64.0.3", vec![], true, Some(vec![]));
        let net = make_network("org.meshharbor.net");

        engine
            .apply_netmap("100.64.0.10", &net, &[p_none.clone(), p_deny.clone()])
            .unwrap();

        assert_eq!(
            engine.peer_ingress_rules(&p_none.node_id.to_hex()),
            Some(None)
        );
        assert_eq!(
            engine.peer_ingress_rules(&p_deny.node_id.to_hex()),
            Some(Some(vec![]))
        );
    }

    #[test]
    fn peer_metadata_update_reuses_tunn_without_resetting_index() {
        let engine = OverlayEngine::new(Arc::new(NoopProtector));
        let (peer, pk) = make_peer("workstation", "100.64.0.2", vec![], true, None);
        let net = make_network("org.meshharbor.net");

        engine
            .apply_netmap("100.64.0.10", &net, std::slice::from_ref(&peer))
            .unwrap();
        let (idx_before, tunn_before) = {
            let r = engine.routing.read();
            let entry = r.peers_by_pk.get(&pk).unwrap();
            (entry.tunn_index, Arc::clone(&entry.tunn))
        };

        // Re-applying netmap and force_derp must keep exact Tunn handle + 24-bit index.
        engine
            .apply_netmap("100.64.0.10", &net, std::slice::from_ref(&peer))
            .unwrap();
        engine.apply_force_derp(&peer.node_id.to_hex(), 30_000, None);

        let r = engine.routing.read();
        let entry = r.peers_by_pk.get(&pk).unwrap();
        assert_eq!(entry.tunn_index, idx_before);
        assert!(Arc::ptr_eq(&entry.tunn, &tunn_before));
        assert!(r.peers_by_tunn_idx.contains_key(&idx_before));
    }

    #[test]
    fn udp_dispatch_routes_handshake_and_data_in_o1_including_roaming() {
        let engine = OverlayEngine::new(Arc::new(NoopProtector));
        let engine_priv: [u8; 32] = rand::random();
        let engine_pub = derive_wg_public_key(&engine_priv);
        engine.set_identity(engine_priv, false);

        // Install 40 decoy peers + 1 real remote peer with no pre-known UDP endpoint.
        let mut peers = Vec::new();
        for i in 0..40 {
            let (p, _) = make_peer(
                &format!("decoy-{i}"),
                &format!("100.64.1.{}", i + 1),
                vec![],
                true,
                None,
            );
            peers.push(p);
        }
        let remote_priv: [u8; 32] = rand::random();
        let remote_pub = derive_wg_public_key(&remote_priv);
        let remote_peer: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": "100.64.0.99",
            "name": "roamer",
            "wg_public_key": BASE64.encode(remote_pub),
            "reachable": true,
            "supports_derp": true,
            "supports_derp_floor": true,
            "routes": [],
            "ingress_rules": null,
        }))
        .unwrap();
        peers.push(remote_peer);

        let net = make_network("org.meshharbor.net");
        engine.apply_netmap("100.64.0.10", &net, &peers).unwrap();

        // All peers start dormant before any traffic.
        assert!(engine.active_peer_pks.lock().is_empty());

        // Remote initiates a WG handshake from a brand-new roamed UDP address.
        let mut remote_tunn = Tunn::new(
            WgStaticSecret::from(remote_priv),
            WgPublicKey::from(engine_pub),
            None,
            None,
            7,
            None,
        );
        let mut buf = [0u8; WG_BUF_LEN];
        let init_pkt = match remote_tunn.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };

        let roamed_addr: SocketAddr = "203.0.113.42:51820".parse().unwrap();
        assert!(engine.dispatch_inbound_udp(roamed_addr, &init_pkt));

        // Peer is now awake and cached under `roamed_addr`.
        assert!(engine.active_peer_pks.lock().contains(&remote_pub));
        assert_eq!(
            engine.routing.read().pk_by_endpoint.get(&roamed_addr),
            Some(&remote_pub)
        );

        // Drain handshake response sent via `udp_tx`, feed into remote, then send an IPv4 packet.
        let mut udp_rx = engine.udp_rx.lock().take().unwrap();
        let (dst_addr, resp_pkt) = udp_rx.try_recv().expect("handshake response queued");
        assert_eq!(dst_addr, roamed_addr);
        match remote_tunn.decapsulate(None, &resp_pkt, &mut buf) {
            TunnResult::WriteToNetwork(_) | TunnResult::Done => {}
            other => panic!("unexpected remote decapsulate: {other:?}"),
        }

        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let received_clone = Arc::clone(&received);
        engine.set_inbound_packet_cb(Some(Arc::new(move |pkt, _ver| {
            received_clone.lock().push(pkt.to_vec());
        })));

        let ip_pkt = make_ipv4_tcp_packet([100, 64, 0, 99], [100, 64, 0, 10], 22);
        let wg_data = match remote_tunn.encapsulate(&ip_pkt, &mut buf) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected WG data packet, got {other:?}"),
        };

        // Even from a SECOND roamed source port, PacketData dispatches in O(1) via receiver_idx >> 8!
        let roamed_addr_2: SocketAddr = "203.0.113.42:51821".parse().unwrap();
        assert!(engine.dispatch_inbound_udp(roamed_addr_2, &wg_data));
        assert_eq!(received.lock().as_slice(), &[ip_pkt]);
        assert_eq!(
            engine.routing.read().pk_by_endpoint.get(&roamed_addr_2),
            Some(&remote_pub)
        );
    }

    #[tokio::test]
    async fn userspace_tcp_dials_over_wireguard_without_os_tun_even_with_strict_ingress_acl() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Two full `OverlayEngine` instances wired together via their real BoringTun
        // WireGuard queues (simulating DERP/UDP transport with ZERO OS TUN devices).
        let phone = OverlayEngine::new(Arc::new(NoopProtector));
        let pc = OverlayEngine::new(Arc::new(NoopProtector));

        let phone_priv: [u8; 32] = rand::random();
        let phone_pub = derive_wg_public_key(&phone_priv);
        let pc_priv: [u8; 32] = rand::random();
        let pc_pub = derive_wg_public_key(&pc_priv);

        phone.set_identity(phone_priv, false);
        pc.set_identity(pc_priv, false);

        // Give phone a strict unidirectional `ingress_rules: Some([])` for the PC peer
        // to prove stateful TCP replies to our phone-initiated SSH dial still succeed!
        let peer_pc_on_phone: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": "100.65.0.5",
            "name": "surface-e2e",
            "wg_public_key": BASE64.encode(pc_pub),
            "reachable": true,
            "supports_derp": true,
            "supports_derp_floor": true,
            "routes": [],
            "ingress_rules": [],
        }))
        .unwrap();

        let peer_phone_on_pc: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": "100.65.0.6",
            "name": "s23-ultra-e2e",
            "wg_public_key": BASE64.encode(phone_pub),
            "reachable": true,
            "supports_derp": true,
            "supports_derp_floor": true,
            "routes": [],
            "ingress_rules": null,
        }))
        .unwrap();

        let net_phone = make_network("e2e.meshharbor.net");
        let net_pc = make_network("e2e.meshharbor.net");
        phone
            .apply_netmap("100.65.0.6", &net_phone, &[peer_pc_on_phone])
            .unwrap();
        pc.apply_netmap("100.65.0.5", &net_pc, &[peer_phone_on_pc])
            .unwrap();

        // Install a mock TUN callback on `phone` to verify our userspace SSH packets
        // NEVER leak into Android `tun0`!
        let tun_leaks = Arc::new(AtomicU32::new(0));
        let tun_leaks_cb = Arc::clone(&tun_leaks);
        phone.set_inbound_packet_cb(Some(Arc::new(move |_pkt, _ver| {
            tun_leaks_cb.fetch_add(1, Ordering::SeqCst);
        })));

        // Pump real DERP-framed WireGuard ciphertext between `phone` and `pc`.
        let mut phone_derp_rx = phone.derp_rx.lock().take().unwrap();
        let mut pc_derp_rx = pc.derp_rx.lock().take().unwrap();
        let pc_for_pump = Arc::clone(&pc);
        let pump_p2c = tokio::spawn(async move {
            while let Some((_at, frame)) = phone_derp_rx.recv().await {
                let payload = &frame[32..];
                let peer = pc_for_pump
                    .routing
                    .read()
                    .peers_by_pk
                    .get(&phone_pub)
                    .cloned()
                    .unwrap();
                pc_for_pump.handle_inbound_wg_packet(&peer, None, payload, true);
            }
        });
        let phone_for_pump = Arc::clone(&phone);
        let pump_c2p = tokio::spawn(async move {
            while let Some((_at, frame)) = pc_derp_rx.recv().await {
                let payload = &frame[32..];
                let peer = phone_for_pump
                    .routing
                    .read()
                    .peers_by_pk
                    .get(&pc_pub)
                    .cloned()
                    .unwrap();
                phone_for_pump.handle_inbound_wg_packet(&peer, None, payload, true);
            }
        });

        // Start a mock SSH echo server listening at `100.65.0.5:2222` on PC's netstack.
        let mut listener = pc.netstack().listen(2222).await.expect("listen :2222");
        let server = tokio::spawn(async move {
            let mut srv = listener.recv().await.expect("accept");
            srv.write_all(b"SSH-2.0-MeshHarbor_WG_Test\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let n = srv.read(&mut buf).await.unwrap();
            srv.write_all(&buf[..n]).await.unwrap();
            srv.shutdown().await.unwrap();
        });

        // Phone dials `100.65.0.5:2222` purely through `OverlayEngine::connect_tcp`!
        let mut stream = phone
            .connect_tcp(
                SocketAddr::from(([100, 65, 0, 5], 2222)),
                Duration::from_secs(5),
            )
            .await
            .expect("WireGuard + smoltcp TCP connect");

        let mut banner = [0u8; 28];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-MeshHarbor_WG_Test\r\n");

        stream.write_all(b"echo S23_SSH_OK\n").await.unwrap();
        let mut echoed = [0u8; 16];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"echo S23_SSH_OK\n");

        // Zero packets leaked to the OS TUN callback!
        assert_eq!(tun_leaks.load(Ordering::SeqCst), 0);

        server.await.unwrap();
        pump_p2c.abort();
        pump_c2p.abort();
    }

    #[tokio::test]
    async fn derp_rx_does_not_blackhole_tcp_to_unproven_direct_udp_endpoint() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Reproduce the exact S23 Ultra (5G) -> surface-e2e (LAN/NAT) scenario:
        // `phone` has a bound local UDP socket and `pc` advertises an unreachable LAN
        // endpoint (`192.168.31.253:43896`), so only DERP delivers packets both ways.
        let phone = OverlayEngine::new(Arc::new(NoopProtector));
        let pc = OverlayEngine::new(Arc::new(NoopProtector));

        let phone_priv: [u8; 32] = rand::random();
        let phone_pub = derive_wg_public_key(&phone_priv);
        let pc_priv: [u8; 32] = rand::random();
        let pc_pub = derive_wg_public_key(&pc_priv);

        phone.set_identity(phone_priv, false);
        pc.set_identity(pc_priv, false);

        // Bind a real UDP socket on `phone` (just like `start_transport` does) and drop
        // all outbound UDP datagrams to simulate an unreachable LAN/NAT endpoint.
        let g = phone.udp_gen.load(Ordering::Acquire);
        *phone.udp_socket.write() = Some((g, bind_protected_udp(&phone.protector).unwrap()));
        let mut phone_udp_rx = phone.udp_rx.lock().take().unwrap();
        let udp_blackhole = tokio::spawn(async move {
            while phone_udp_rx.recv().await.is_some() {}
        });

        let peer_pc_on_phone: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": "100.65.0.5",
            "name": "surface-e2e",
            "wg_public_key": BASE64.encode(pc_pub),
            "lan_endpoints": ["192.168.31.253:43896"],
            "srflx_endpoints": ["115.54.44.173:52297"],
            "reachable": true,
            "supports_derp": true,
            "supports_derp_floor": true,
            "routes": [],
            "ingress_rules": [],
        }))
        .unwrap();

        let peer_phone_on_pc: NetmapPeer = serde_json::from_value(serde_json::json!({
            "node_id": ObjectId::new().to_hex(),
            "overlay_ip": "100.65.0.6",
            "name": "s23-ultra-e2e",
            "wg_public_key": BASE64.encode(phone_pub),
            "reachable": true,
            "supports_derp": true,
            "supports_derp_floor": true,
            "routes": [],
            "ingress_rules": null,
        }))
        .unwrap();

        let net = make_network("e2e.meshharbor.net");
        phone
            .apply_netmap("100.65.0.6", &net, &[peer_pc_on_phone])
            .unwrap();
        pc.apply_netmap("100.65.0.5", &net, &[peer_phone_on_pc])
            .unwrap();

        // Unproven direct UDP candidate must NOT short-circuit `wait_transport_ready` while DERP is down.
        let t0 = Instant::now();
        phone
            .wait_transport_ready("100.65.0.5".parse().unwrap(), Duration::from_millis(80))
            .await;
        assert!(
            t0.elapsed() >= Duration::from_millis(60),
            "wait_transport_ready returned early on unproven direct UDP candidate ({:?})",
            t0.elapsed()
        );

        let mut phone_derp_rx = phone.derp_rx.lock().take().unwrap();
        let mut pc_derp_rx = pc.derp_rx.lock().take().unwrap();
        let pc_for_pump = Arc::clone(&pc);
        let pump_p2c = tokio::spawn(async move {
            while let Some((_at, frame)) = phone_derp_rx.recv().await {
                let payload = &frame[32..];
                let peer = pc_for_pump
                    .routing
                    .read()
                    .peers_by_pk
                    .get(&phone_pub)
                    .cloned()
                    .unwrap();
                pc_for_pump.handle_inbound_wg_packet(&peer, None, payload, true);
            }
        });
        let phone_for_pump = Arc::clone(&phone);
        let pump_c2p = tokio::spawn(async move {
            while let Some((_at, frame)) = pc_derp_rx.recv().await {
                let payload = &frame[32..];
                let peer = phone_for_pump
                    .routing
                    .read()
                    .peers_by_pk
                    .get(&pc_pub)
                    .cloned()
                    .unwrap();
                phone_for_pump.handle_inbound_wg_packet(&peer, None, payload, true);
            }
        });

        let mut listener = pc.netstack().listen(2222).await.expect("listen :2222");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut srv = listener.recv().await.expect("accept");
                srv.write_all(b"SSH-2.0-MeshHarbor_DERP\r\n")
                    .await
                    .unwrap();
                let mut buf = [0u8; 32];
                let n = srv.read(&mut buf).await.unwrap();
                srv.write_all(&buf[..n]).await.unwrap();
                srv.shutdown().await.unwrap();
            }
        });

        // Two consecutive TCP+SSH-like exchanges over DERP while UDP endpoint is black-holed.
        for round in 1..=2 {
            let mut stream = phone
                .connect_tcp(
                    SocketAddr::from(([100, 65, 0, 5], 2222)),
                    Duration::from_secs(3),
                )
                .await
                .unwrap_or_else(|e| panic!("round {round} connect_tcp failed: {e}"));

            let mut banner = [0u8; 25];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut banner))
                .await
                .unwrap_or_else(|_| panic!("round {round} banner timed out"))
                .unwrap();
            assert_eq!(&banner, b"SSH-2.0-MeshHarbor_DERP\r\n");

            let msg = format!("ROUND_{round}_OK\n");
            stream.write_all(msg.as_bytes()).await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut echoed))
                .await
                .unwrap_or_else(|_| panic!("round {round} echo timed out"))
                .unwrap();
            assert_eq!(echoed, msg.as_bytes());
        }

        server.await.unwrap();
        pump_p2c.abort();
        pump_c2p.abort();
        udp_blackhole.abort();
    }
}
